//! Joined sealer/cache system model, open-handle draining, project-quota
//! calculations, and IPC verb catalogs (`Terrane.Host.System`).

use std::collections::{BTreeMap, BTreeSet};

use terrane_core::base::Digest;
use terrane_core::ident::file_id;

use crate::cache::{CacheOp, CacheState, Entry, Place, apply_cache, measured};
use crate::evict::{QueueItem, Queues, plan};
use crate::recover::recover_fs;
use crate::seal::{SealFs, SealOp, apply_seal_with};

/// Unit size in bytes of Linux VFS `quotactl(Q_SETQUOTA)` `dqb_bhardlimit`
/// fields (1 KiB, not the 4 KiB filesystem block size).
pub const VFS_BLOCK_UNIT: u64 = 1024;

/// Standard filesystem block size in bytes (4 KiB on ext4/f2fs).
pub const DEFAULT_BLOCK_SIZE: u64 = 4096;

/// Unix-socket IPC verbs between `terrane-cached` and `terrane-seal`
/// (`Terrane.Host.System.SealerVerb`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SealerVerb {
    /// Receive an fd + claim, run the 9-step seal, and reply after `fsyncDir` and `unlink`.
    Seal,
    /// Atomically rename `sealed/<aa>/<hex>` to `pending/<hex>`.
    RenameToPending,
    /// Unlink `pending/<hex>`.
    UnlinkPending,
    /// Run startup recovery and report surviving sealed names.
    SyncRecover,
}

/// Unix-socket IPC verbs between local readers and `terrane-cached`
/// (`Terrane.Host.System.CacheVerb`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CacheVerb {
    /// Durably record a lease pinning keys until an expiry timestamp.
    AcquireLease,
    /// Extend an active lease's expiry so long-lived mounts stay pinned without teardown.
    RenewLease,
    /// Release a live lease, transitioning its keys into grace.
    ReleaseLease,
    /// Open a read-only descriptor of a sealed file and pass it via `SCM_RIGHTS`.
    OpenSealed,
    /// Release open-handle tracking (also triggered implicitly on connection EOF).
    CloseHandle,
    /// Serve a verified byte range from chunks or a sealed file.
    ReadRange,
    /// Return the kernel fs-verity digest (`FS_IOC_MEASURE_VERITY`) of a sealed file.
    MeasureVerity,
}

/// How a reader accesses a file's bytes (`Terrane.Host.System.Access`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Access {
    /// Through a mount requiring one descriptor for the whole file.
    Mount,
    /// Through byte-range reads served directly from chunks.
    Ranges,
}

impl Access {
    /// Returns whether an open seals the file if not already sealed.
    #[must_use]
    pub const fn seals_on_open(self) -> bool {
        matches!(self, Self::Mount)
    }
}

/// System calls denied by the seccomp allowlist of both `terrane-seal` and
/// `terrane-cached` (`Terrane.Host.System.Denied`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeniedCall {
    /// `quotactl(2)`.
    Quotactl,
    /// `quotactl_fd(2)`.
    QuotactlFd,
    /// `ioctl(2)` with `FS_IOC_FSSETXATTR`.
    IoctlFsSetXattr,
    /// `ioctl(2)` with `FS_IOC_SETFLAGS` or `FS_IOC32_SETFLAGS`.
    IoctlSetFlags,
    /// `file_setattr(2)`.
    FileSetattr,
    /// `io_uring_setup(2)`.
    IoUringSetup,
    /// `io_uring_enter(2)`.
    IoUringEnter,
    /// `io_uring_register(2)`.
    IoUringRegister,
}

/// Complete list of denied syscalls matching `Terrane.Host.System.deniedCalls`.
pub const DENIED_CALLS: &[DeniedCall] = &[
    DeniedCall::Quotactl,
    DeniedCall::QuotactlFd,
    DeniedCall::IoctlFsSetXattr,
    DeniedCall::IoctlSetFlags,
    DeniedCall::FileSetattr,
    DeniedCall::IoUringSetup,
    DeniedCall::IoUringEnter,
    DeniedCall::IoUringRegister,
];

/// Rounds `bytes` up to whole filesystem blocks (`Terrane.Host.System.blockAligned`).
///
/// Zero bytes remain zero; any positive size rounds up to a multiple of
/// `block_size`. When `block_size == 0`, returns `bytes` unchanged.
#[must_use]
pub const fn block_aligned(block_size: u64, bytes: u64) -> u64 {
    if block_size == 0 || bytes == 0 {
        return bytes;
    }
    let blocks = bytes.saturating_add(block_size - 1) / block_size;
    blocks.saturating_mul(block_size)
}

/// Conservative upper bound on the extra disk bytes occupied by an fs-verity
/// SHA-256 Merkle tree plus ext4's fs-verity descriptor block
/// (`Terrane.Host.System.verityOverhead`).
///
/// Even a 0-byte sealed file charges one descriptor block (`block_size`) so
/// many 0-byte sealed files cannot bypass `EDQUOT`.
#[must_use]
pub const fn verity_overhead(block_size: u64, bytes: u64) -> u64 {
    if bytes == 0 {
        return block_size;
    }
    let aligned = block_aligned(block_size, bytes);
    block_aligned(
        block_size,
        (aligned / 100).saturating_add(block_size.saturating_mul(2)),
    )
}

/// Total conservative on-disk quota charge for a sealed file of logical size
/// `bytes` (`Terrane.Host.System.sealedDiskCharge`): block-aligned data plus
/// fs-verity Merkle tree and descriptor overhead.
#[must_use]
pub const fn sealed_disk_charge(block_size: u64, bytes: u64) -> u64 {
    block_aligned(block_size, bytes).saturating_add(verity_overhead(block_size, bytes))
}

/// Per-domain project-quota configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainQuota {
    /// Nonzero ext4/f2fs project ID assigned to this domain's cache root.
    pub project_id: u32,
    /// Configured cache size ceiling in bytes.
    pub size_bytes: u64,
    /// Hard inode limit (`dqb_ihardlimit`).
    pub max_inodes: u64,
}

/// Project-quota setup across disclosure domains (`Terrane.Host.System.QuotaSetup`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaSetup<D: Ord> {
    /// Filesystem block size in bytes (typically [`DEFAULT_BLOCK_SIZE`], 4096).
    pub block_size: u64,
    /// Per-domain quota assignments.
    pub domains: BTreeMap<D, DomainQuota>,
}

impl<D: Ord> QuotaSetup<D> {
    /// Returns whether every domain has a nonzero, distinct project ID, a
    /// positive inode limit, and `block_size >= DEFAULT_BLOCK_SIZE` (4096) with
    /// `block_size % VFS_BLOCK_UNIT == 0` (`QuotaSetup.Valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if self.block_size < DEFAULT_BLOCK_SIZE || !self.block_size.is_multiple_of(VFS_BLOCK_UNIT) {
            return false;
        }
        let mut seen_projects = BTreeSet::new();
        for quota in self.domains.values() {
            if quota.project_id == 0
                || quota.max_inodes == 0
                || !seen_projects.insert(quota.project_id)
            {
                return false;
            }
        }
        true
    }

    /// Hard block limit in whole filesystem blocks, rounded down
    /// (`QuotaSetup.hardBlocks`).
    #[must_use]
    pub fn hard_blocks(&self, domain: &D) -> Option<u64> {
        if self.block_size == 0 {
            return None;
        }
        let q = self.domains.get(domain)?;
        Some(q.size_bytes / self.block_size)
    }

    /// Byte limit used by the cache ledger (`hard_blocks * block_size`), never
    /// exceeding the configured domain size (`QuotaSetup.cacheLimit`).
    #[must_use]
    pub fn cache_limit(&self, domain: &D) -> Option<u64> {
        Some(self.hard_blocks(domain)?.saturating_mul(self.block_size))
    }

    /// Hard block limit passed to Linux VFS `quotactl(Q_SETQUOTA)` in 1024-byte
    /// [`VFS_BLOCK_UNIT`] units (`QuotaSetup.vfsHardBlocks`).
    #[must_use]
    pub fn vfs_hard_blocks(&self, domain: &D) -> Option<u64> {
        Some(self.cache_limit(domain)? / VFS_BLOCK_UNIT)
    }
}

/// An open read-only file descriptor held by a reader (`Terrane.Host.System.Handle`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handle<I> {
    /// Handle identifier chosen by `terrane-cached`.
    pub id: u64,
    /// Content identifier the handle was opened for.
    pub name: I,
    /// Inode number referenced by the open descriptor.
    pub inode: u64,
}

/// Joined state of `terrane-seal` and `terrane-cached` (`Terrane.Host.System.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemState<I: Ord> {
    /// Sealer filesystem (`staging/`, `sealed/`, `pending/`).
    pub fs: SealFs<I>,
    /// Cache ledger, entries, reservations, leases, and quarantine.
    pub cache: CacheState<I>,
    /// Currently open read-only descriptors held by readers.
    pub handles: Vec<Handle<I>>,
    /// Unlinked inodes still charged to project quota while open: `(inode, bytes)`.
    pub draining: Vec<(u64, u64)>,
    /// Active staging files coupled to their owning reservation `(staging_name, res_id)`.
    pub staging_res: Vec<(u64, u64)>,
    /// Sealed files not yet recorded in `cache.entries`, coupled to their owning
    /// reservation `(name, res_id)`.
    pub unrecorded_res: Vec<(I, u64)>,
}

/// Sums bytes currently in the draining class (`Terrane.Host.System.drainingBytes`).
#[must_use]
pub fn draining_bytes(draining: &[(u64, u64)]) -> u64 {
    draining
        .iter()
        .fold(0u64, |acc, (_, bytes)| acc.saturating_add(*bytes))
}

fn staging_owner(name: u64, staging_res: &[(u64, u64)]) -> Option<u64> {
    staging_res
        .iter()
        .find(|&&(n, _)| n == name)
        .map(|&(_, r)| r)
}

impl<I: Ord> SystemState<I> {
    /// Creates an empty joined system state with `limit` bytes and `grace` period.
    #[must_use]
    pub fn empty(limit: u64, grace: u64) -> Self {
        Self {
            fs: SealFs::empty(),
            cache: CacheState::empty(limit, grace),
            handles: Vec::new(),
            draining: Vec::new(),
            staging_res: Vec::new(),
            unrecorded_res: Vec::new(),
        }
    }

    /// Total bytes charged against the limit: `ledger.total() + draining_bytes`
    /// (`Terrane.Host.System.State.charge`).
    #[must_use]
    pub fn charge(&self) -> u64 {
        self.cache
            .ledger
            .total()
            .saturating_add(draining_bytes(&self.draining))
    }

    /// Returns whether any open reader handle currently references `name`.
    #[must_use]
    pub fn has_open_handle(&self, name: &I) -> bool {
        self.handles.iter().any(|h| &h.name == name)
    }

    /// Returns whether `name` cannot be immediately reclaimed to satisfy a new
    /// reservation: either lease-pinned (live/in-grace) or held by an open
    /// reader descriptor whose unlink would only shift bytes into `draining`
    /// (`Terrane.Host.System.nonReclaimable`).
    #[must_use]
    pub fn non_reclaimable(&self, name: &I) -> bool {
        self.cache.pinned(name) || self.has_open_handle(name)
    }
}

/// Whether a cache operation is quiet (changes no entry and takes no space).
#[must_use]
pub const fn is_quiet<I>(op: &CacheOp<I>) -> bool {
    matches!(
        op,
        CacheOp::Cancel { .. }
            | CacheOp::Lease { .. }
            | CacheOp::RenewLease { .. }
            | CacheOp::Release { .. }
            | CacheOp::Reap
            | CacheOp::Tick { .. }
    )
}

/// One step of the joined host-cache system (`Terrane.Host.System.Op`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemOp<I> {
    /// One non-crash sealer filesystem operation.
    ///
    /// [`SealOp::Create`] must supply `res_id = Some(r)` for a free active
    /// reservation; [`SealOp::Write`] and [`SealOp::Link`] verify the owning
    /// reservation covers the size.
    Sealer {
        /// Underlying sealer filesystem operation.
        op: SealOp<I>,
        /// Owning reservation ID (required for [`SealOp::Create`]).
        res_id: Option<u64>,
    },
    /// Reserve space accounting for `charge()` (ledger + draining).
    Reserve {
        /// Reservation identifier.
        id: u64,
        /// Reserved byte count.
        amount: u64,
    },
    /// One quiet cache operation.
    Cache(CacheOp<I>),
    /// Record a durable sealed file and settle its owning reservation to its measured size.
    Record {
        /// Reservation identifier.
        reservation: u64,
        /// Sealed content identifier.
        name: I,
    },
    /// Open a read-only descriptor for a resident sealed file under a live lease.
    Open {
        /// Handle identifier.
        handle: u64,
        /// Lease identifier.
        lease: u64,
        /// Sealed content identifier.
        name: I,
    },
    /// Close an open handle, dropping any draining charge whose last handle closed.
    Close {
        /// Handle identifier.
        handle: u64,
    },
    /// Mark an unpinned resident entry for delete.
    Retire {
        /// Sealed content identifier.
        name: I,
    },
    /// Cancel a delete before the sealer has renamed the file to `pending/`.
    Restore {
        /// Sealed content identifier.
        name: I,
    },
    /// Sealer atomically renames `sealed/<id>` to `pending/<id>`.
    Rename {
        /// Sealed content identifier.
        name: I,
    },
    /// Sealer unlinks `pending/<id>` and cache releases or drains its charge.
    Unlink {
        /// Sealed content identifier.
        name: I,
    },
}

/// Applies one joined system step with explicit fan-out mapping and kernel
/// fs-verity digest function (`Terrane.Host.System.apply`).
#[must_use]
pub fn apply_system_with<I, F, Fan, V>(
    measure: &F,
    fanout_of: &Fan,
    verity_measure: &V,
    state: &SystemState<I>,
    op: &SystemOp<I>,
) -> Option<SystemState<I>>
where
    I: Clone + Ord,
    F: Fn(&[u8]) -> I,
    Fan: Fn(&I) -> String,
    V: Fn(&[u8]) -> Digest,
{
    match op {
        SystemOp::Sealer {
            op: seal_op,
            res_id,
        } => {
            if matches!(seal_op, SealOp::Crash { .. }) {
                return None;
            }
            match seal_op {
                SealOp::Create { name, inode } => {
                    let r = (*res_id)?;
                    let _amt = state.cache.reservation(r)?;
                    if state
                        .staging_res
                        .iter()
                        .any(|&(n, rid)| n == *name || rid == r)
                        || state.unrecorded_res.iter().any(|(_, rid)| *rid == r)
                    {
                        return None;
                    }
                    let fs = apply_seal_with(
                        measure,
                        fanout_of,
                        verity_measure,
                        &state.fs,
                        &SealOp::Create {
                            name: *name,
                            inode: *inode,
                        },
                    )?;
                    let mut next = state.clone();
                    next.fs = fs;
                    next.staging_res.insert(0, (*name, r));
                    Some(next)
                }
                SealOp::Write { name, bytes } => {
                    let r = staging_owner(*name, &state.staging_res)?;
                    let (_, file) = state.fs.file(*name)?;
                    let amt = state.cache.reservation(r)?;
                    let new_len = (file.content.len().checked_add(bytes.len())?) as u64;
                    if new_len > amt {
                        return None;
                    }
                    let fs =
                        apply_seal_with(measure, fanout_of, verity_measure, &state.fs, seal_op)?;
                    let mut next = state.clone();
                    next.fs = fs;
                    Some(next)
                }
                SealOp::Link { name, claim } => {
                    let r = staging_owner(*name, &state.staging_res)?;
                    let amt = state.cache.reservation(r)?;
                    if (claim.length as u64) > amt
                        || state.unrecorded_res.iter().any(|(_, rid)| *rid == r)
                    {
                        return None;
                    }
                    let fs =
                        apply_seal_with(measure, fanout_of, verity_measure, &state.fs, seal_op)?;
                    let mut next = state.clone();
                    next.fs = fs;
                    if !state.fs.sealed.contains_key(&claim.id) {
                        next.unrecorded_res.insert(0, (claim.id.clone(), r));
                    }
                    Some(next)
                }
                SealOp::Unlink { name } => {
                    let fs =
                        apply_seal_with(measure, fanout_of, verity_measure, &state.fs, seal_op)?;
                    let mut next = state.clone();
                    next.fs = fs;
                    next.staging_res.retain(|&(n, _)| n != *name);
                    Some(next)
                }
                other => {
                    let fs = apply_seal_with(measure, fanout_of, verity_measure, &state.fs, other)?;
                    let mut next = state.clone();
                    next.fs = fs;
                    Some(next)
                }
            }
        }
        SystemOp::Reserve { id, amount } => {
            if state.charge().checked_add(*amount)? > state.cache.limit {
                return None;
            }
            let cache = apply_cache(
                measure,
                &state.cache,
                &CacheOp::Reserve {
                    id: *id,
                    amount: *amount,
                },
            )?;
            let mut next = state.clone();
            next.cache = cache;
            Some(next)
        }
        SystemOp::Cache(cache_op) => {
            if !is_quiet(cache_op) {
                return None;
            }
            if let CacheOp::Cancel { id } = cache_op
                && (state.staging_res.iter().any(|(_, rid)| rid == id)
                    || state.unrecorded_res.iter().any(|(_, rid)| rid == id))
            {
                return None;
            }
            let cache = apply_cache(measure, &state.cache, cache_op)?;
            let mut next = state.clone();
            next.cache = cache;
            Some(next)
        }
        SystemOp::Record { reservation, name } => {
            let ino = *state.fs.sealed.get(name)?;
            let file = state.fs.inode.get(&ino)?;
            if !state.fs.is_durable(name)
                || !state
                    .unrecorded_res
                    .iter()
                    .any(|(n, rid)| n == name && rid == reservation)
                || state.staging_res.iter().any(|(_, rid)| rid == reservation)
            {
                return None;
            }
            let cache = apply_cache(
                measure,
                &state.cache,
                &CacheOp::Admit {
                    id: *reservation,
                    key: name.clone(),
                    body: file.content.clone(),
                },
            )?;
            let mut next = state.clone();
            next.cache = cache;
            next.unrecorded_res.retain(|(n, _)| n != name);
            Some(next)
        }
        SystemOp::Open {
            handle,
            lease,
            name,
        } => {
            let ino = *state.fs.sealed.get(name)?;
            if !state.cache.serves(measure, *lease, name)
                || state.handles.iter().any(|h| h.id == *handle)
            {
                return None;
            }
            let mut next = state.clone();
            next.handles.insert(
                0,
                Handle {
                    id: *handle,
                    name: name.clone(),
                    inode: ino,
                },
            );
            Some(next)
        }
        SystemOp::Close { handle } => {
            let mut next = state.clone();
            next.handles.retain(|h| h.id != *handle);
            let handles_ref = &next.handles;
            next.draining
                .retain(|(ino, _)| handles_ref.iter().any(|h| h.inode == *ino));
            Some(next)
        }
        SystemOp::Retire { name } => {
            let cache = apply_cache(
                measure,
                &state.cache,
                &CacheOp::Retire { key: name.clone() },
            )?;
            let mut next = state.clone();
            next.cache = cache;
            Some(next)
        }
        SystemOp::Restore { name } => {
            if state.fs.pending.contains_key(name) {
                return None;
            }
            let cache = apply_cache(
                measure,
                &state.cache,
                &CacheOp::Restore { key: name.clone() },
            )?;
            let mut next = state.clone();
            next.cache = cache;
            Some(next)
        }
        SystemOp::Rename { name } => {
            let ino = *state.fs.sealed.get(name)?;
            let entry = state.cache.find(name)?;
            if entry.place != Place::Pending || state.fs.pending.contains_key(name) {
                return None;
            }
            let mut next = state.clone();
            next.fs.sealed.remove(name);
            next.fs.pending.insert(name.clone(), ino);
            Some(next)
        }
        SystemOp::Unlink { name } => {
            let ino = *state.fs.pending.get(name)?;
            let entry = state.cache.find(name)?;
            let size = entry.size();
            let cache = apply_cache(
                measure,
                &state.cache,
                &CacheOp::Unlink { key: name.clone() },
            )?;
            let mut next = state.clone();
            next.fs.pending.remove(name);
            next.cache = cache;
            if state.handles.iter().any(|h| h.inode == ino) {
                next.draining.insert(0, (ino, size));
            }
            Some(next)
        }
    }
}

/// Applies one joined system step using the default empty fan-out and `file_id`
/// verity measurement (`Terrane.Host.System.apply`).
#[must_use]
pub fn apply_system<I, F>(
    measure: &F,
    state: &SystemState<I>,
    op: &SystemOp<I>,
) -> Option<SystemState<I>>
where
    I: Clone + Ord,
    F: Fn(&[u8]) -> I,
{
    apply_system_with(measure, &|_: &I| String::new(), &file_id, state, op)
}

/// Fast startup recovery of the joined system (`Terrane.Host.System.recover`).
#[must_use]
pub fn recover_system<I, V>(valid_name: &V, names: &[I], state: &SystemState<I>) -> SystemState<I>
where
    I: Clone + Ord,
    V: Fn(&I) -> bool,
{
    let fs = recover_fs(valid_name, &state.fs);
    let mut entries = Vec::new();
    for name in names {
        if let Some(&ino) = fs.sealed.get(name)
            && let Some(file) = fs.inode.get(&ino)
        {
            entries.push(Entry {
                key: name.clone(),
                body: file.content.clone(),
                place: Place::Resident,
            });
        }
    }
    let ledger = measured(&entries, &state.cache.quarantined, &[]);
    SystemState {
        fs,
        cache: CacheState {
            limit: state.cache.limit,
            grace: state.cache.grace,
            now: state.cache.now,
            entries,
            quarantined: state.cache.quarantined.clone(),
            next_quarantine: state.cache.next_quarantine,
            reservations: Vec::new(),
            leases: state.cache.leases.clone(),
            ledger,
        },
        handles: Vec::new(),
        draining: Vec::new(),
        staging_res: Vec::new(),
        unrecorded_res: Vec::new(),
    }
}

/// Evicts one sealed file via retire -> rename -> unlink
/// (`Terrane.Host.System.evictOne`).
#[must_use]
pub fn evict_one_system<I, F>(measure: &F, state: SystemState<I>, name: &I) -> SystemState<I>
where
    I: Clone + Ord,
    F: Fn(&[u8]) -> I,
{
    let Some(s1) = apply_system(measure, &state, &SystemOp::Retire { name: name.clone() }) else {
        return state;
    };
    let Some(s2) = apply_system(measure, &s1, &SystemOp::Rename { name: name.clone() }) else {
        return s1;
    };
    apply_system(measure, &s2, &SystemOp::Unlink { name: name.clone() }).unwrap_or(s2)
}

/// Evicts a list of victims in order in the joined system
/// (`Terrane.Host.System.evict`).
#[must_use]
pub fn evict_system<I, F>(
    measure: &F,
    mut state: SystemState<I>,
    victims: &[QueueItem<I>],
) -> SystemState<I>
where
    I: Clone + Ord,
    F: Fn(&[u8]) -> I,
{
    for victim in victims {
        state = evict_one_system(measure, state, &victim.key);
    }
    state
}

/// Reserves `amount` bytes under `id`, evicting only immediately reclaimable
/// entries (`!state.non_reclaimable(k)`) so eviction lowers `charge()` directly
/// instead of moving bytes to `draining` (`Terrane.Host.System.reserveEvicting`).
#[must_use]
pub fn reserve_evicting_system<I, F>(
    measure: &F,
    scan_limit: usize,
    state: &SystemState<I>,
    queues: &Queues<I>,
    id: u64,
    amount: u64,
) -> Option<(SystemState<I>, Queues<I>)>
where
    I: Clone + Ord,
    F: Fn(&[u8]) -> I,
{
    let need = state
        .charge()
        .saturating_add(amount)
        .saturating_sub(state.cache.limit);
    let p = plan(
        |k| state.non_reclaimable(k),
        scan_limit,
        queues.clone(),
        need,
    );
    if !p.satisfied {
        return None;
    }
    let evicted = evict_system(measure, state.clone(), &p.victims);
    let reserved = apply_system(measure, &evicted, &SystemOp::Reserve { id, amount })?;
    Some((reserved, p.queues))
}

/// Returns whether `chunk` is covered by at least one resident sealed file
/// (`Terrane.Host.System.covered`).
#[must_use]
pub fn covered<I, C, F>(chunks_of: F, state: &SystemState<I>, chunk: &C) -> bool
where
    I: Ord,
    C: Eq,
    F: Fn(&I) -> Vec<C>,
{
    state
        .cache
        .entries
        .iter()
        .any(|e| e.place == Place::Resident && chunks_of(&e.key).contains(chunk))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_calculations_match_lean_spec() {
        assert_eq!(block_aligned(4096, 0), 0);
        assert_eq!(block_aligned(4096, 1), 4096);
        assert_eq!(block_aligned(4096, 4096), 4096);
        assert_eq!(block_aligned(4096, 4097), 8192);

        assert_eq!(verity_overhead(4096, 0), 4096);
        assert_eq!(verity_overhead(4096, 1), 12288);
        assert_eq!(sealed_disk_charge(4096, 0), 4096);
        assert_eq!(sealed_disk_charge(4096, 1), 4096 + 12288);

        let mut domains = BTreeMap::new();
        domains.insert(
            "public",
            DomainQuota {
                project_id: 100,
                size_bytes: 10 * 4096 + 500,
                max_inodes: 1024,
            },
        );
        let setup = QuotaSetup {
            block_size: 4096,
            domains: domains.clone(),
        };
        assert!(setup.is_valid());
        assert_eq!(setup.hard_blocks(&"public"), Some(10));
        assert_eq!(setup.cache_limit(&"public"), Some(40960));
        assert_eq!(setup.vfs_hard_blocks(&"public"), Some(40));

        // Block size < 4096 or non-multiple of 1024 is invalid.
        assert!(
            !QuotaSetup {
                block_size: 2048,
                domains: domains.clone(),
            }
            .is_valid()
        );
        assert!(
            !QuotaSetup {
                block_size: 4500,
                domains,
            }
            .is_valid()
        );
    }

    #[test]
    fn non_reclaimable_excludes_open_handles_from_immediate_eviction() {
        let measure = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let mut sys = SystemState::<String>::empty(10, 0);
        // Reserve, seal, and record "aaaa" (4 bytes) and "bbbb" (4 bytes).
        for (name, ino, data) in [(1, 10, b"aaaa".as_slice()), (2, 11, b"bbbb".as_slice())] {
            let id = measure(data);
            sys = apply_system(
                &measure,
                &sys,
                &SystemOp::Reserve {
                    id: name,
                    amount: 4,
                },
            )
            .unwrap_or_else(|| panic!("reserve"));
            for op in crate::seal::seal_procedure(
                name,
                ino,
                data,
                crate::seal::Claim {
                    id: id.clone(),
                    length: data.len(),
                },
            ) {
                let res_id = matches!(op, SealOp::Create { .. }).then_some(name);
                sys = apply_system(&measure, &sys, &SystemOp::Sealer { op, res_id })
                    .unwrap_or_else(|| panic!("seal step failed"));
            }
            sys = apply_system(
                &measure,
                &sys,
                &SystemOp::Record {
                    reservation: name,
                    name: id,
                },
            )
            .unwrap_or_else(|| panic!("record"));
        }
        // Lease "aaaa", open handle 1 on "aaaa", then advance clock past expiry so
        // "aaaa" is NO LONGER lease-pinned, ONLY held by open handle 1!
        sys = apply_system(
            &measure,
            &sys,
            &SystemOp::Cache(CacheOp::Lease {
                id: 1,
                keys: vec!["aaaa".to_owned()],
                expiry: 5,
            }),
        )
        .unwrap_or_else(|| panic!("lease"));
        sys = apply_system(
            &measure,
            &sys,
            &SystemOp::Open {
                handle: 1,
                lease: 1,
                name: "aaaa".to_owned(),
            },
        )
        .unwrap_or_else(|| panic!("open"));
        sys = apply_system(&measure, &sys, &SystemOp::Cache(CacheOp::Tick { now: 10 }))
            .unwrap_or_else(|| panic!("tick"));

        assert!(!sys.cache.pinned(&"aaaa".to_owned()));
        assert!(sys.non_reclaimable(&"aaaa".to_owned()));
        assert!(!sys.non_reclaimable(&"bbbb".to_owned()));

        let queues = Queues::empty(10)
            .insert("aaaa".to_owned(), 4)
            .insert("bbbb".to_owned(), 4);
        // Reserve 5 bytes: must skip "aaaa" (open handle) and evict "bbbb" (4 bytes)
        let (next_sys, next_q) = reserve_evicting_system(&measure, 10, &sys, &queues, 99, 5)
            .unwrap_or_else(|| panic!("reserve_evicting_system must succeed"));
        assert!(next_sys.cache.find(&"aaaa".to_owned()).is_some());
        assert!(next_sys.cache.find(&"bbbb".to_owned()).is_none());
        assert!(next_sys.draining.is_empty());
        assert_eq!(next_sys.charge(), 9);
        assert_eq!(next_q.probation.len(), 1);
    }
}
