//! Startup recovery for `terrane-seal` and `terrane-cached` (`Terrane.Host.Recover`).
//!
//! Splits sealer verification into:
//! - [`RecoveryMode::Fast`]: O(N) metadata-only startup recovery
//!   ([`sealed_verdict`], [`recover_fs`]), unlinking `staging/` and `pending/`
//!   and checking sealed filenames, inode readability, `FS_VERITY_FL`, mode
//!   `0o440`, and `writers == 0` without re-hashing file bytes.
//! - [`RecoveryMode::Full`]: full content-measuring audit
//!   ([`full_audit_verdict`], [`full_audit_fs`]), additionally verifying
//!   `measure(file.content) == name`.

use std::collections::{BTreeMap, BTreeSet};

use terrane_core::base::Digest;

use crate::cache::{CacheState, Entry, Place, measured};
use crate::seal::{SEALED_MODE, SealFs};

pub use crate::seal::valid_sealed_hex;

/// Sealer startup verification mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryMode {
    /// Fast O(N) metadata-only startup recovery (`recoverFs`).
    Fast,
    /// Full content-measuring audit (`fullAuditFs`, `--verify-full`).
    Full,
}

/// Reason why startup recovery removed an entry (`Terrane.Host.Recover.Reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// File left in `staging/` by an interrupted seal.
    StagingResidue,
    /// File left in `pending/` by an interrupted sealed delete.
    PendingResidue,
    /// Sealed filename is not a valid 64-lowercase-hex content id.
    InvalidName,
    /// Sealed filename refers to an unreadable or missing inode.
    Unreadable,
    /// Sealed file does not have fs-verity enabled.
    VerityMissing,
    /// Sealed file mode is not `SEALED_MODE` (`0o440`).
    WrongMode,
    /// Sealed file still has an open writable descriptor.
    OpenWriter,
    /// Sealed file's kernel fs-verity digest (`FS_IOC_MEASURE_VERITY`) disagrees
    /// with the expected digest bound to the filename (or the filename is untracked).
    VerityDigestMismatch,
    /// Sealed file bytes do not measure to its filename (full audit).
    MeasurementMismatch,
    /// Active cache entry in `Pending` state: delete finished on startup.
    PendingDelete,
    /// Active resident cache body does not measure to its key.
    DigestMismatch,
}

impl Reason {
    /// Returns the canonical JSON name used by `Reference.Host.RecoverCommand`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StagingResidue => "stagingResidue",
            Self::PendingResidue => "pendingResidue",
            Self::InvalidName => "invalidName",
            Self::Unreadable => "unreadable",
            Self::VerityMissing => "verityMissing",
            Self::WrongMode => "wrongMode",
            Self::OpenWriter => "openWriter",
            Self::VerityDigestMismatch => "verityDigestMismatch",
            Self::MeasurementMismatch => "measurementMismatch",
            Self::PendingDelete => "pendingDelete",
            Self::DigestMismatch => "digestMismatch",
        }
    }
}

/// Fast O(N) startup verdict for one name in `sealed/` with optional fail-closed
/// kernel fs-verity digest verification (`Terrane.Host.Recover.sealedVerdict`).
///
/// When `expected_verity` is `Some(lookup)`, both a digest mismatch AND an
/// untracked filename (`lookup(name) == None`) are rejected with
/// `Some(Reason::VerityDigestMismatch)`.
#[must_use]
pub fn sealed_verdict_with_verity<I, V, L>(
    valid_name: &V,
    fs: &SealFs<I>,
    name: &I,
    inode: u64,
    expected_verity: Option<&L>,
) -> Option<Reason>
where
    I: Ord,
    V: Fn(&I) -> bool,
    L: Fn(&I) -> Option<Digest>,
{
    if !valid_name(name) {
        return Some(Reason::InvalidName);
    }
    let Some(file) = fs.inode.get(&inode) else {
        return Some(Reason::Unreadable);
    };
    if !file.verity {
        return Some(Reason::VerityMissing);
    }
    if file.mode != SEALED_MODE || !file.cache_group {
        return Some(Reason::WrongMode);
    }
    if file.writers != 0 {
        return Some(Reason::OpenWriter);
    }
    if let Some(lookup) = expected_verity {
        match lookup(name) {
            Some(expected) if file.verity_digest == Some(expected) => {}
            _ => return Some(Reason::VerityDigestMismatch),
        }
    }
    None
}

/// Fast O(N) startup verdict for one name in `sealed/` without an expected
/// verity digest table (`Terrane.Host.Recover.sealedVerdict`).
#[must_use]
pub fn sealed_verdict<I, V>(valid_name: &V, fs: &SealFs<I>, name: &I, inode: u64) -> Option<Reason>
where
    I: Ord,
    V: Fn(&I) -> bool,
{
    let no_lookup: Option<&fn(&I) -> Option<Digest>> = None;
    sealed_verdict_with_verity(valid_name, fs, name, inode, no_lookup)
}

/// Full content-measuring audit verdict for one name in `sealed/` with optional
/// fail-closed kernel fs-verity digest verification
/// (`Terrane.Host.Recover.fullAuditVerdict`).
#[must_use]
pub fn full_audit_verdict_with_verity<I, V, F, L>(
    valid_name: &V,
    measure: &F,
    fs: &SealFs<I>,
    name: &I,
    inode: u64,
    expected_verity: Option<&L>,
) -> Option<Reason>
where
    I: Ord,
    V: Fn(&I) -> bool,
    F: Fn(&[u8]) -> I,
    L: Fn(&I) -> Option<Digest>,
{
    if let Some(reason) = sealed_verdict_with_verity(valid_name, fs, name, inode, expected_verity) {
        return Some(reason);
    }
    let Some(file) = fs.inode.get(&inode) else {
        return Some(Reason::Unreadable);
    };
    if measure(&file.content) != *name {
        return Some(Reason::MeasurementMismatch);
    }
    None
}

/// Full content-measuring audit verdict for one name in `sealed/`
/// (`Terrane.Host.Recover.fullAuditVerdict`).
#[must_use]
pub fn full_audit_verdict<I, V, F>(
    valid_name: &V,
    measure: &F,
    fs: &SealFs<I>,
    name: &I,
    inode: u64,
) -> Option<Reason>
where
    I: Ord,
    V: Fn(&I) -> bool,
    F: Fn(&[u8]) -> I,
{
    let no_lookup: Option<&fn(&I) -> Option<Digest>> = None;
    full_audit_verdict_with_verity(valid_name, measure, fs, name, inode, no_lookup)
}

/// Fast startup recovery of the sealer's filesystem with optional fail-closed
/// kernel fs-verity digest verification (`Terrane.Host.Recover.recoverFs`).
#[must_use]
pub fn recover_fs_with_verity<I, V, L>(
    valid_name: &V,
    fs: &SealFs<I>,
    expected_verity: Option<&L>,
) -> SealFs<I>
where
    I: Clone + Ord,
    V: Fn(&I) -> bool,
    L: Fn(&I) -> Option<Digest>,
{
    let inode = fs
        .inode
        .iter()
        .map(|(&ino, f)| {
            let mut updated = f.clone();
            updated.writers = 0;
            updated.synced = true;
            (ino, updated)
        })
        .collect();

    let mut sealed = BTreeMap::new();
    let mut durable = BTreeSet::new();
    for (name, &ino) in &fs.sealed {
        if sealed_verdict_with_verity(valid_name, fs, name, ino, expected_verity).is_none() {
            sealed.insert(name.clone(), ino);
            durable.insert(name.clone());
        }
    }

    SealFs {
        inode,
        staging: BTreeMap::new(),
        sealed,
        durable,
        pending: BTreeMap::new(),
    }
}

/// Fast startup recovery of the sealer's filesystem (`Terrane.Host.Recover.recoverFs`).
#[must_use]
pub fn recover_fs<I, V>(valid_name: &V, fs: &SealFs<I>) -> SealFs<I>
where
    I: Clone + Ord,
    V: Fn(&I) -> bool,
{
    let no_lookup: Option<&fn(&I) -> Option<Digest>> = None;
    recover_fs_with_verity(valid_name, fs, no_lookup)
}

/// Full content-measuring audit of the sealer's filesystem with optional
/// fail-closed kernel fs-verity digest verification
/// (`Terrane.Host.Recover.fullAuditFs`).
#[must_use]
pub fn full_audit_fs_with_verity<I, V, F, L>(
    valid_name: &V,
    measure: &F,
    fs: &SealFs<I>,
    expected_verity: Option<&L>,
) -> SealFs<I>
where
    I: Clone + Ord,
    V: Fn(&I) -> bool,
    F: Fn(&[u8]) -> I,
    L: Fn(&I) -> Option<Digest>,
{
    let inode = fs
        .inode
        .iter()
        .map(|(&ino, f)| {
            let mut updated = f.clone();
            updated.writers = 0;
            updated.synced = true;
            (ino, updated)
        })
        .collect();

    let mut sealed = BTreeMap::new();
    let mut durable = BTreeSet::new();
    for (name, &ino) in &fs.sealed {
        if full_audit_verdict_with_verity(valid_name, measure, fs, name, ino, expected_verity)
            .is_none()
        {
            sealed.insert(name.clone(), ino);
            durable.insert(name.clone());
        }
    }

    SealFs {
        inode,
        staging: BTreeMap::new(),
        sealed,
        durable,
        pending: BTreeMap::new(),
    }
}

/// Full content-measuring audit of the sealer's filesystem
/// (`Terrane.Host.Recover.fullAuditFs`).
#[must_use]
pub fn full_audit_fs<I, V, F>(valid_name: &V, measure: &F, fs: &SealFs<I>) -> SealFs<I>
where
    I: Clone + Ord,
    V: Fn(&I) -> bool,
    F: Fn(&[u8]) -> I,
{
    let no_lookup: Option<&fn(&I) -> Option<Digest>> = None;
    full_audit_fs_with_verity(valid_name, measure, fs, no_lookup)
}

/// Verdict for one active cache entry during recovery
/// (`Terrane.Host.Recover.verdict`).
#[must_use]
pub fn verdict<K, F>(measure: &F, entry: &Entry<K>) -> Option<Reason>
where
    K: Eq,
    F: Fn(&[u8]) -> K,
{
    match entry.place {
        Place::Resident => {
            if measure(&entry.body) == entry.key {
                None
            } else {
                Some(Reason::DigestMismatch)
            }
        }
        Place::Pending => Some(Reason::PendingDelete),
    }
}

/// Returns the active entries retained by cache recovery (`Terrane.Host.Recover.survivors`).
#[must_use]
pub fn survivors<K, F>(measure: &F, entries: &[Entry<K>]) -> Vec<Entry<K>>
where
    K: Clone + Eq,
    F: Fn(&[u8]) -> K,
{
    entries
        .iter()
        .filter(|e| verdict(measure, e).is_none())
        .cloned()
        .collect()
}

/// Recovers the host cache state from disk (`Terrane.Host.Recover.recover`).
///
/// Retains intact resident entries, preserves quarantined objects and the
/// durable lease table untouched, discards transient reservations, and
/// rebuilds the ledger from what remains.
#[must_use]
pub fn recover<K, F>(measure: &F, state: &CacheState<K>) -> CacheState<K>
where
    K: Clone + Eq,
    F: Fn(&[u8]) -> K,
{
    let kept = survivors(measure, &state.entries);
    let ledger = measured(&kept, &state.quarantined, &[]);
    CacheState {
        limit: state.limit,
        grace: state.grace,
        now: state.now,
        entries: kept,
        quarantined: state.quarantined.clone(),
        next_quarantine: state.next_quarantine,
        reservations: Vec::new(),
        leases: state.leases.clone(),
        ledger,
    }
}

/// Lists the active entries removed by cache recovery and the reason for each
/// (`Terrane.Host.Recover.removals`).
#[must_use]
pub fn removals<K, F>(measure: &F, state: &CacheState<K>) -> Vec<(K, Reason)>
where
    K: Clone + Eq,
    F: Fn(&[u8]) -> K,
{
    state
        .entries
        .iter()
        .filter_map(|e| verdict(measure, e).map(|reason| (e.key.clone(), reason)))
        .collect()
}

/// Returns the keys pinned by active or in-grace leases that have no surviving
/// resident entry after recovery (`Terrane.Host.Recover.missing`).
#[must_use]
pub fn missing<K, F>(measure: &F, state: &CacheState<K>) -> Vec<K>
where
    K: Clone + Eq,
    F: Fn(&[u8]) -> K,
{
    let kept = survivors(measure, &state.entries);
    let mut out = Vec::new();
    for lease in &state.leases {
        if lease.pins(state.now) {
            for key in &lease.keys {
                let present = kept
                    .iter()
                    .any(|e| &e.key == key && e.place == Place::Resident);
                if !present {
                    out.push(key.clone());
                }
            }
        }
    }
    out
}
