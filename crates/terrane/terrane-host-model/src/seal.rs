//! Host cache directory layout and sealer state machine (`Terrane.Host.Seal`).
//!
//! Fixes the directory layout under a per-domain cache root:
//!
//! ```text
//! <cache-root>/
//!   chunks/<aa>/<64-hex>           mode 0o400  (written by terrane-cached)
//!   sealed/<aa>/<64-hex>           mode 0o440  (written by terrane-seal; dir mode 0o2750)
//!   staging/<nonce>                mode 0o600  (written by terrane-seal)
//!   pending/<64-hex>                           (written by terrane-seal)
//!   quarantine/<64-hex>-<qid>                  (written by terrane-cached)
//!   state/leases                               (written by terrane-cached)
//!   state/reservations                         (discarded on recovery)
//! ```

use std::collections::{BTreeMap, BTreeSet};

use terrane_core::base::Digest;
use terrane_core::ident::{file_id, hex_decode, hex_encode};

use crate::error::HostModelError;

/// Mode of the `sealed/` directory and its fan-out subdirectories: owned by
/// `terrane-seal`, group `terrane-cache`, setgid (`0o2750`).
pub const SEALED_DIR_MODE: u32 = 0o2750;

/// Mode of the `staging/` directory: owned by `terrane-seal`, group
/// `terrane-cache`, setgid (`0o2700`) so newly staged files inherit group
/// `terrane-cache` before `linkat` into `sealed/<aa>/<hex>`.
pub const STAGING_DIR_MODE: u32 = 0o2700;

/// Mode of a file in `staging/` while the sealer writes it (`0o600`).
pub const STAGING_MODE: u32 = 0o600;

/// Mode of a finalized file in `sealed/`: readable by `terrane-seal` and group
/// `terrane-cache`, writable by no one (`0o440`).
pub const SEALED_MODE: u32 = 0o440;

/// Mode of a verified chunk body in `chunks/` (`0o400`).
pub const CHUNK_MODE: u32 = 0o400;

/// Relative path of the durable lease table (`state/leases`).
pub const LEASE_TABLE_PATH: &str = "state/leases";

/// Relative path of the transient reservation journal (`state/reservations`).
pub const RESERVATIONS_PATH: &str = "state/reservations";

/// The two host programs that share a domain cache directory (`Terrane.Host.Program`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Program {
    /// `terrane-seal`: unprivileged, network-less sealer owning `sealed/`,
    /// `staging/`, and `pending/`.
    Seal,
    /// `terrane-cached`: network-facing cache owning `chunks/`, `quarantine/`,
    /// and `state/`.
    Cached,
}

/// The top-level directories under a domain cache root (`Terrane.Host.Dir`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dir {
    /// Verified chunk bodies (`chunks/`).
    Chunks,
    /// Whole verity-enabled sealed files (`sealed/`).
    Sealed,
    /// In-progress sealer staging files (`staging/`).
    Staging,
    /// Sealed files renamed out of `sealed/` awaiting unlink (`pending/`).
    Pending,
    /// Entries that failed verification on read (`quarantine/`).
    Quarantine,
    /// Lease table and transient reservation metadata (`state/`).
    State,
}

impl Dir {
    /// Returns the directory's name under the cache root.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Chunks => "chunks",
            Self::Sealed => "sealed",
            Self::Staging => "staging",
            Self::Pending => "pending",
            Self::Quarantine => "quarantine",
            Self::State => "state",
        }
    }

    /// Returns the sole program permitted to create, rename, or unlink names in
    /// this directory.
    #[must_use]
    pub const fn writer(self) -> Program {
        match self {
            Self::Chunks | Self::Quarantine | Self::State => Program::Cached,
            Self::Sealed | Self::Staging | Self::Pending => Program::Seal,
        }
    }
}

/// Returns whether `name` is exactly 64 lowercase hexadecimal digits (a 32-byte
/// digest with no `blake3:` prefix).
#[must_use]
pub fn valid_sealed_hex(name: &str) -> bool {
    name.len() == 64 && matches!(hex_decode(name), Ok(bytes) if bytes.len() == 32)
}

/// Computes the canonical 64 lowercase hex digits of `bytes`'s sealed content
/// id (`terrane_core::ident::file_id`, domain `"terrane-file-v1"`).
#[must_use]
pub fn sealed_id_hex(bytes: &[u8]) -> String {
    hex_encode(file_id(bytes).as_bytes())
}

/// Returns the 2-character fan-out prefix of a hex identifier.
#[must_use]
pub fn fanout(hex: &str) -> &str {
    if hex.len() >= 2 && hex.is_char_boundary(2) {
        &hex[..2]
    } else {
        hex
    }
}

fn validate_hex(hex: &str) -> Result<&str, HostModelError> {
    if valid_sealed_hex(hex) {
        Ok(hex)
    } else {
        Err(HostModelError::InvalidHexId {
            input: hex.to_owned(),
        })
    }
}

/// Returns the relative sealed path `sealed/<aa>/<hex>` after validating `hex`.
///
/// # Errors
///
/// Returns [`HostModelError::InvalidHexId`] if `hex` is not 64 lowercase hex digits.
pub fn sealed_path(hex: &str) -> Result<String, HostModelError> {
    let hex = validate_hex(hex)?;
    Ok(format!("{}/{}/{}", Dir::Sealed.name(), fanout(hex), hex))
}

/// Returns the relative sealed path `sealed/<aa>/<64-hex>` for `bytes`.
#[must_use]
pub fn sealed_path_of(bytes: &[u8]) -> String {
    let hex = sealed_id_hex(bytes);
    format!("{}/{}/{}", Dir::Sealed.name(), fanout(&hex), hex)
}

/// Returns the relative chunk path `chunks/<aa>/<hex>` after validating `hex`.
///
/// # Errors
///
/// Returns [`HostModelError::InvalidHexId`] if `hex` is not 64 lowercase hex digits.
pub fn chunk_path(hex: &str) -> Result<String, HostModelError> {
    let hex = validate_hex(hex)?;
    Ok(format!("{}/{}/{}", Dir::Chunks.name(), fanout(hex), hex))
}

/// Returns the temporary write path `chunks/<aa>/<hex>.tmp` after validating `hex`.
///
/// # Errors
///
/// Returns [`HostModelError::InvalidHexId`] if `hex` is not 64 lowercase hex digits.
pub fn chunk_temp_path(hex: &str) -> Result<String, HostModelError> {
    Ok(format!("{}.tmp", chunk_path(hex)?))
}

/// Returns the first-phase delete path `chunks/<aa>/<hex>.pending` after
/// validating `hex`.
///
/// # Errors
///
/// Returns [`HostModelError::InvalidHexId`] if `hex` is not 64 lowercase hex digits.
pub fn chunk_pending_path(hex: &str) -> Result<String, HostModelError> {
    Ok(format!("{}.pending", chunk_path(hex)?))
}

/// Returns the relative pending delete path `pending/<hex>` after validating `hex`.
///
/// # Errors
///
/// Returns [`HostModelError::InvalidHexId`] if `hex` is not 64 lowercase hex digits.
pub fn pending_path(hex: &str) -> Result<String, HostModelError> {
    let hex = validate_hex(hex)?;
    Ok(format!("{}/{}", Dir::Pending.name(), hex))
}

/// Returns the relative quarantine path `quarantine/<hex>-<qid>` after
/// validating `hex`.
///
/// # Errors
///
/// Returns [`HostModelError::InvalidHexId`] if `hex` is not 64 lowercase hex digits.
pub fn quarantine_path(hex: &str, qid: u64) -> Result<String, HostModelError> {
    let hex = validate_hex(hex)?;
    Ok(format!("{}/{}-{qid}", Dir::Quarantine.name(), hex))
}

/// One inode in the sealer filesystem model (`Terrane.Host.Seal.File`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// Raw file bytes.
    pub content: Vec<u8>,
    /// Number of currently open writable file descriptors.
    pub writers: u64,
    /// Whether fs-verity is enabled on this inode.
    pub verity: bool,
    /// POSIX file mode bits.
    pub mode: u32,
    /// Whether file content has been fsynced since its last write.
    pub synced: bool,
    /// Whether the inode's group is `terrane-cache` (inherited from setgid `0o2700` `staging/`).
    pub cache_group: bool,
    /// Kernel fs-verity digest (`FS_IOC_MEASURE_VERITY`), populated on [`SealOp::EnableVerity`].
    pub verity_digest: Option<Digest>,
}

impl File {
    /// Returns whether the kernel permits writing to this inode (only while
    /// fs-verity is disabled).
    #[must_use]
    pub const fn writable(&self) -> bool {
        !self.verity
    }

    /// Returns whether the kernel permits enabling fs-verity (no open writers
    /// and fs-verity not already enabled; `FS_IOC_ENABLE_VERITY` returns
    /// `EEXIST` on a second call).
    #[must_use]
    pub const fn verity_allowed(&self) -> bool {
        self.writers == 0 && !self.verity
    }
}

/// Claim supplied by `terrane-cached` to `terrane-seal` (`Terrane.Host.Seal.Claim`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim<I> {
    /// Claimed content identifier.
    pub id: I,
    /// Claimed file length in bytes.
    pub length: usize,
}

/// Filesystem state owned by the sealer (`Terrane.Host.Seal.Fs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealFs<I: Ord> {
    /// Inode table mapping inode number to file state.
    pub inode: BTreeMap<u64, File>,
    /// `staging/` entries mapping staging name to inode number.
    pub staging: BTreeMap<u64, u64>,
    /// `sealed/` entries mapping content id to inode number.
    pub sealed: BTreeMap<I, u64>,
    /// Sealed content ids made durable by `fsyncDir`.
    pub durable: BTreeSet<I>,
    /// `pending/` entries mapping content id to inode number.
    pub pending: BTreeMap<I, u64>,
}

impl<I: Ord> Default for SealFs<I> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<I: Ord> SealFs<I> {
    /// Creates an empty sealer filesystem state.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inode: BTreeMap::new(),
            staging: BTreeMap::new(),
            sealed: BTreeMap::new(),
            durable: BTreeSet::new(),
            pending: BTreeMap::new(),
        }
    }

    /// Resolves a staging name to its `(inode_number, &File)` pair.
    #[must_use]
    pub fn file(&self, name: u64) -> Option<(u64, &File)> {
        let ino = *self.staging.get(&name)?;
        let file = self.inode.get(&ino)?;
        Some((ino, file))
    }

    /// Returns whether `id` was made durable by a directory fsync.
    #[must_use]
    pub fn is_durable(&self, id: &I) -> bool {
        self.durable.contains(id)
    }
}

/// One sealer filesystem operation or crash (`Terrane.Host.Seal.Op`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealOp<I> {
    /// Create a fresh empty staging file with one open writer and `STAGING_MODE`.
    Create {
        /// Staging name.
        name: u64,
        /// Fresh inode number.
        inode: u64,
    },
    /// Append bytes to a staging file.
    Write {
        /// Staging name.
        name: u64,
        /// Bytes to append.
        bytes: Vec<u8>,
    },
    /// Close one writable descriptor on a staging file.
    Close {
        /// Staging name.
        name: u64,
    },
    /// Enable fs-verity on a staging file.
    EnableVerity {
        /// Staging name.
        name: u64,
    },
    /// Set mode `SEALED_MODE` on a staging file.
    Chmod {
        /// Staging name.
        name: u64,
    },
    /// Fsync a staging file.
    Fsync {
        /// Staging name.
        name: u64,
    },
    /// Measure a staging file and hard-link it under `claim.id` in `sealed/`.
    Link {
        /// Staging name.
        name: u64,
        /// Expected content id and length.
        claim: Claim<I>,
    },
    /// Fsync the fan-out subdirectory `sealed/<fan>/`, making durable ONLY
    /// sealed names whose fan-out subdirectory matches `fan`.
    FsyncDir {
        /// Target fan-out subdirectory name (empty string for single-dir models).
        fan: String,
    },
    /// Remove a staging name.
    Unlink {
        /// Staging name.
        name: u64,
    },
    /// Machine crash: drops all writers, replaces unsynced file content with
    /// `garbled[inode]` (clearing unsynced verity state), and drops non-durable
    /// sealed names unless listed in `keep`.
    Crash {
        /// Non-durable sealed names that happen to survive the crash.
        keep: BTreeSet<I>,
        /// Replacement content for unsynced inodes (defaults to empty bytes).
        garbled: BTreeMap<u64, Vec<u8>>,
    },
}

/// Returns whether `file` satisfies every precondition to be hard-linked into
/// `sealed/` under `claim` with an explicit kernel fs-verity digest function
/// (`Terrane.Host.Seal.linkable`).
#[must_use]
pub fn linkable_with<I, F, V>(
    measure: &F,
    verity_measure: &V,
    file: &File,
    claim: &Claim<I>,
) -> bool
where
    I: Eq,
    F: Fn(&[u8]) -> I,
    V: Fn(&[u8]) -> Digest,
{
    file.verity
        && file.mode == SEALED_MODE
        && file.cache_group
        && file.synced
        && file.writers == 0
        && measure(&file.content) == claim.id
        && file.content.len() == claim.length
        && file.verity_digest == Some(verity_measure(&file.content))
}

/// Returns whether `file` satisfies every precondition to be hard-linked into
/// `sealed/` under `claim` using default `file_id` verity measurement
/// (`Terrane.Host.Seal.linkable`).
#[must_use]
pub fn linkable<I, F>(measure: &F, file: &File, claim: &Claim<I>) -> bool
where
    I: Eq,
    F: Fn(&[u8]) -> I,
{
    linkable_with(measure, &file_id, file, claim)
}

/// Applies one sealer operation to `state` with explicit fan-out mapping and
/// kernel fs-verity digest function, returning `None` if refused
/// (`Terrane.Host.Seal.apply`).
#[must_use]
pub fn apply_seal_with<I, F, Fan, V>(
    measure: &F,
    fanout_of: &Fan,
    verity_measure: &V,
    state: &SealFs<I>,
    op: &SealOp<I>,
) -> Option<SealFs<I>>
where
    I: Clone + Ord,
    F: Fn(&[u8]) -> I,
    Fan: Fn(&I) -> String,
    V: Fn(&[u8]) -> Digest,
{
    match op {
        SealOp::Create { name, inode } => {
            if state.staging.contains_key(name) || state.inode.contains_key(inode) {
                return None;
            }
            let mut next = state.clone();
            next.inode.insert(
                *inode,
                File {
                    content: Vec::new(),
                    writers: 1,
                    verity: false,
                    mode: STAGING_MODE,
                    synced: false,
                    cache_group: true,
                    verity_digest: None,
                },
            );
            next.staging.insert(*name, *inode);
            Some(next)
        }
        SealOp::Write { name, bytes } => {
            let (ino, file) = state.file(*name)?;
            if !file.writable() || file.writers == 0 {
                return None;
            }
            let mut next = state.clone();
            let entry = next.inode.get_mut(&ino)?;
            entry.content.extend_from_slice(bytes);
            entry.synced = false;
            Some(next)
        }
        SealOp::Close { name } => {
            let (ino, file) = state.file(*name)?;
            if file.writers == 0 {
                return None;
            }
            let mut next = state.clone();
            let entry = next.inode.get_mut(&ino)?;
            entry.writers -= 1;
            Some(next)
        }
        SealOp::EnableVerity { name } => {
            let (ino, file) = state.file(*name)?;
            if !file.verity_allowed() {
                return None;
            }
            let mut next = state.clone();
            let entry = next.inode.get_mut(&ino)?;
            entry.verity = true;
            entry.verity_digest = Some(verity_measure(&entry.content));
            Some(next)
        }
        SealOp::Chmod { name } => {
            let (ino, _) = state.file(*name)?;
            let mut next = state.clone();
            let entry = next.inode.get_mut(&ino)?;
            entry.mode = SEALED_MODE;
            Some(next)
        }
        SealOp::Fsync { name } => {
            let (ino, _) = state.file(*name)?;
            let mut next = state.clone();
            let entry = next.inode.get_mut(&ino)?;
            entry.synced = true;
            Some(next)
        }
        SealOp::Link { name, claim } => {
            let (ino, file) = state.file(*name)?;
            if !linkable_with(measure, verity_measure, file, claim) {
                return None;
            }
            if state.sealed.contains_key(&claim.id) {
                return Some(state.clone());
            }
            let mut next = state.clone();
            next.sealed.insert(claim.id.clone(), ino);
            next.durable.remove(&claim.id);
            Some(next)
        }
        SealOp::FsyncDir { fan } => {
            let mut next = state.clone();
            next.durable
                .retain(|id| fanout_of(id) != *fan || next.sealed.contains_key(id));
            for id in next.sealed.keys() {
                if fanout_of(id) == *fan {
                    next.durable.insert(id.clone());
                }
            }
            Some(next)
        }
        SealOp::Unlink { name } => {
            if !state.staging.contains_key(name) {
                return None;
            }
            let mut next = state.clone();
            next.staging.remove(name);
            Some(next)
        }
        SealOp::Crash { keep, garbled } => {
            let mut next = state.clone();
            for (ino, file) in &mut next.inode {
                file.writers = 0;
                if !file.synced {
                    file.content = garbled.get(ino).cloned().unwrap_or_default();
                    file.verity = false;
                    file.verity_digest = None;
                }
            }
            next.sealed
                .retain(|id, _| state.durable.contains(id) || keep.contains(id));
            Some(next)
        }
    }
}

/// Applies one sealer operation to `state` using the default empty fan-out and
/// `file_id` verity measurement, returning `None` if refused
/// (`Terrane.Host.Seal.apply`).
#[must_use]
pub fn apply_seal<I, F>(measure: &F, state: &SealFs<I>, op: &SealOp<I>) -> Option<SealFs<I>>
where
    I: Clone + Ord,
    F: Fn(&[u8]) -> I,
{
    apply_seal_with(measure, &|_: &I| String::new(), &file_id, state, op)
}

/// Builder for the canonical 9-step sealing procedure (`Terrane.Host.Seal.procedure`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealProcedure<I> {
    /// Fresh staging name.
    pub name: u64,
    /// Fresh inode number.
    pub inode: u64,
    /// Source bytes read from the caller's descriptor.
    pub source: Vec<u8>,
    /// Claimed content identifier and byte length.
    pub claim: Claim<I>,
}

impl<I: Clone> SealProcedure<I> {
    /// Expands this sealing request into the exact 9 ordered [`SealOp`] steps,
    /// targeting fan-out subdirectory `fan`.
    #[must_use]
    pub fn into_ops_with_fan(self, fan: String) -> Vec<SealOp<I>> {
        let take_len = self.source.len().min(self.claim.length);
        let copied = self.source[..take_len].to_vec();
        vec![
            SealOp::Create {
                name: self.name,
                inode: self.inode,
            },
            SealOp::Write {
                name: self.name,
                bytes: copied,
            },
            SealOp::Close { name: self.name },
            SealOp::EnableVerity { name: self.name },
            SealOp::Chmod { name: self.name },
            SealOp::Fsync { name: self.name },
            SealOp::Link {
                name: self.name,
                claim: self.claim,
            },
            SealOp::FsyncDir { fan },
            SealOp::Unlink { name: self.name },
        ]
    }

    /// Expands this sealing request into the exact 9 ordered [`SealOp`] steps
    /// using the default empty fan-out subdirectory.
    #[must_use]
    pub fn into_ops(self) -> Vec<SealOp<I>> {
        self.into_ops_with_fan(String::new())
    }
}

/// Convenience helper producing the 9 ordered [`SealOp`] steps for one request.
#[must_use]
pub fn seal_procedure<I: Clone>(
    name: u64,
    inode: u64,
    source: &[u8],
    claim: Claim<I>,
) -> Vec<SealOp<I>> {
    SealProcedure {
        name,
        inode,
        source: source.to_vec(),
        claim,
    }
    .into_ops()
}

/// Convenience helper producing the 9 ordered [`SealOp`] steps targeting fan-out
/// subdirectory `fan`.
#[must_use]
pub fn seal_procedure_with_fan<I: Clone>(
    name: u64,
    inode: u64,
    source: &[u8],
    claim: Claim<I>,
    fan: String,
) -> Vec<SealOp<I>> {
    SealProcedure {
        name,
        inode,
        source: source.to_vec(),
        claim,
    }
    .into_ops_with_fan(fan)
}

/// Runs a sequence of [`SealOp`] operations with explicit fan-out mapping and
/// verity digest function (`Terrane.Host.Seal.run`).
#[must_use]
pub fn run_seal_with<I, F, Fan, V>(
    measure: &F,
    fanout_of: &Fan,
    verity_measure: &V,
    mut state: SealFs<I>,
    ops: &[SealOp<I>],
) -> (SealFs<I>, Vec<bool>)
where
    I: Clone + Ord,
    F: Fn(&[u8]) -> I,
    Fan: Fn(&I) -> String,
    V: Fn(&[u8]) -> Digest,
{
    let mut results = Vec::with_capacity(ops.len());
    for op in ops {
        match apply_seal_with(measure, fanout_of, verity_measure, &state, op) {
            Some(next) => {
                state = next;
                results.push(true);
            }
            None => results.push(false),
        }
    }
    (state, results)
}

/// Runs a sequence of [`SealOp`] operations, returning the final state and
/// whether each operation was accepted (`Terrane.Host.Seal.run`).
#[must_use]
pub fn run_seal<I, F>(measure: &F, state: SealFs<I>, ops: &[SealOp<I>]) -> (SealFs<I>, Vec<bool>)
where
    I: Clone + Ord,
    F: Fn(&[u8]) -> I,
{
    run_seal_with(measure, &|_: &I| String::new(), &file_id, state, ops)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_paths_validate_strict_64_hex() {
        let hex = sealed_id_hex(b"abc");
        assert_eq!(
            hex,
            "e8d65b40ccb9964f51f3de7ef0a8bda8e834724bb927b69b641b034e4f876a66"
        );
        assert!(valid_sealed_hex(&hex));
        assert_eq!(sealed_path(&hex), Ok(format!("sealed/e8/{hex}")));
        assert_eq!(sealed_path_of(b"abc"), format!("sealed/e8/{hex}"));
        assert_eq!(chunk_path(&hex), Ok(format!("chunks/e8/{hex}")));
        assert_eq!(chunk_temp_path(&hex), Ok(format!("chunks/e8/{hex}.tmp")));
        assert_eq!(
            chunk_pending_path(&hex),
            Ok(format!("chunks/e8/{hex}.pending"))
        );
        assert_eq!(pending_path(&hex), Ok(format!("pending/{hex}")));
        assert_eq!(quarantine_path(&hex, 7), Ok(format!("quarantine/{hex}-7")));

        assert!(!valid_sealed_hex(&hex.to_uppercase()));
        assert!(!valid_sealed_hex("not-hex"));
        assert!(sealed_path("short").is_err());
    }
}
