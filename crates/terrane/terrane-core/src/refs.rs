//! Mutable ref names, compare-and-swap validation, retirement tracking, and lost-reply recovery
//! (`Terrane.Refs`).
//!
//! Refs are the only mutable state in Terrane. Every ref name has the form
//! `heads/<path>`, `tags/<path>`, or `jobs/<path>` where `<path>` consists of
//! one or more [`Utf8Name`] components separated by `/`. All mutations pass
//! through [`check`] (a whole-record compare-and-swap with monotonic `seq`,
//! monotonic `epoch`, tag immutability, and deduplicated `retired` commit
//! retention).

use std::fmt;
use std::str::FromStr;

use terrane_cbor::{CborError, CborValue, decode as cbor_decode, encode as cbor_encode};
use thiserror::Error;

use crate::base::{Digest, Utf8Name};

/// Catalog namespace for Git/tree refs in the unified WAL + L1 multimap
/// (`Terrane.Refs.refsNamespace`).
pub const REFS_NAMESPACE: &[u8] = b"refs";

/// Domain-separation tag for canonical ref operation metadata
/// (`Terrane.Refs.refOpMetaDomain`).
pub const REF_OP_META_DOMAIN: &[u8] = b"terrane-ref-op-v1";

/// Default retirement retention window in seconds (8 hours).
pub const DEFAULT_RETIRE_DELAY_SECS: u64 = 28_800;

/// Error returned when constructing, parsing, or coding a ref name or [`RefOp`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RefError {
    /// The ref name text or component list is not a valid `heads/`, `tags/`, or `jobs/` ref name.
    #[error("invalid Terrane ref name")]
    InvalidRefName,

    /// Canonical CBOR ref operation payload is malformed.
    #[error("invalid Terrane ref operation layout")]
    InvalidRefOp,

    /// Canonical CBOR encoding or decoding failed.
    #[error(transparent)]
    Cbor(#[from] CborError),
}

/// An immutable WAL ref operation stored as `ns = "refs"` entry metadata
/// (`Terrane.Refs.RefOp`).
///
/// # Wire layout
///
/// ```text
/// refOp = [uint 0, bytes(32) commit_id, [bytes(32) parent, ...]]   -- Advance
///       | [uint 1, [bytes(32) target, ...]]                        -- Delete
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefOp {
    /// Advance the ref to `commit_id`, declaring direct parent commits `parents`.
    Advance {
        /// Target commit digest.
        commit_id: Digest,
        /// Direct parent commit digests declared by the writer.
        parents: Vec<Digest>,
    },
    /// Delete/suppress every commit digest in `supersedes` from active heads.
    Delete {
        /// Commit digests suppressed by this deletion.
        supersedes: Vec<Digest>,
    },
}

impl RefOp {
    /// Returns whether this ref operation is well-formed and representable in
    /// canonical CBOR (`Terrane.Refs.RefOp.wellFormed`).
    #[must_use]
    pub const fn is_well_formed(&self) -> bool {
        true
    }

    /// Converts this operation into its canonical [`CborValue`] (`Terrane.Refs.refOpLayout`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        match self {
            Self::Advance { commit_id, parents } => CborValue::Array(vec![
                CborValue::Uint(0),
                CborValue::Bytes(commit_id.as_bytes().to_vec()),
                CborValue::Array(
                    parents
                        .iter()
                        .map(|d| CborValue::Bytes(d.as_bytes().to_vec()))
                        .collect(),
                ),
            ]),
            Self::Delete { supersedes } => CborValue::Array(vec![
                CborValue::Uint(1),
                CborValue::Array(
                    supersedes
                        .iter()
                        .map(|d| CborValue::Bytes(d.as_bytes().to_vec()))
                        .collect(),
                ),
            ]),
        }
    }

    /// Decodes a [`RefOp`] from canonical CBOR (`Terrane.Refs.refOpLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`RefError::InvalidRefOp`] if the CBOR structure, tag, or any
    /// 32-byte digest is invalid.
    pub fn from_cbor(value: &CborValue) -> Result<Self, RefError> {
        let items = value.as_array().ok_or(RefError::InvalidRefOp)?;
        match items {
            [CborValue::Uint(0), cid_v, CborValue::Array(parent_vs)] => {
                let commit_id = read_digest(cid_v)?;
                let mut parents = Vec::with_capacity(parent_vs.len());
                for pv in parent_vs {
                    parents.push(read_digest(pv)?);
                }
                Ok(Self::Advance { commit_id, parents })
            }
            [CborValue::Uint(1), CborValue::Array(sup_vs)] => {
                let mut supersedes = Vec::with_capacity(sup_vs.len());
                for sv in sup_vs {
                    supersedes.push(read_digest(sv)?);
                }
                Ok(Self::Delete { supersedes })
            }
            _ => Err(RefError::InvalidRefOp),
        }
    }
}

fn read_digest(val: &CborValue) -> Result<Digest, RefError> {
    let bytes = val.as_bytes().ok_or(RefError::InvalidRefOp)?;
    Digest::try_from(bytes).map_err(|_| RefError::InvalidRefOp)
}

/// Encodes a [`RefOp`] into canonical CBOR bytes (`Terrane.Refs.encodeRefOp`).
///
/// # Errors
///
/// Returns [`RefError::Cbor`] on CBOR encoding failure.
pub fn encode_ref_op(op: &RefOp) -> Result<Vec<u8>, RefError> {
    Ok(cbor_encode(&op.to_cbor())?)
}

/// Decodes a [`RefOp`] from canonical CBOR bytes (`Terrane.Refs.decodeRefOp`).
///
/// # Errors
///
/// Returns [`RefError`] on malformed CBOR or invalid [`RefOp`] layout.
pub fn decode_ref_op(bytes: &[u8]) -> Result<RefOp, RefError> {
    let val = cbor_decode(bytes)?;
    RefOp::from_cbor(&val)
}

/// Top-level namespace of a Terrane ref (`Terrane.Refs.Space`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RefSpace {
    /// Mutable branches: `heads/<path>`.
    Heads,
    /// Immutable tags: `tags/<path>`. Written once when absent and never updated.
    Tags,
    /// Tree-job progress refs: `jobs/<path>`.
    Jobs,
}

impl RefSpace {
    /// Returns the canonical ASCII prefix for this namespace.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Heads => "heads",
            Self::Tags => "tags",
            Self::Jobs => "jobs",
        }
    }

    /// Parses a namespace prefix (`heads`, `tags`, or `jobs`).
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        match bytes {
            b"heads" => Some(Self::Heads),
            b"tags" => Some(Self::Tags),
            b"jobs" => Some(Self::Jobs),
            _ => None,
        }
    }
}

/// A validated Terrane ref name (`Terrane.Refs.Name`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefName {
    space: RefSpace,
    path: Vec<Utf8Name>,
}

impl RefName {
    /// Constructs a validated [`RefName`] from a namespace and non-empty path components.
    ///
    /// # Errors
    ///
    /// Returns [`RefError::InvalidRefName`] if `path` is empty.
    pub fn new(space: RefSpace, path: Vec<Utf8Name>) -> Result<Self, RefError> {
        if path.is_empty() {
            return Err(RefError::InvalidRefName);
        }
        Ok(Self { space, path })
    }

    /// Parses a canonical ref name from UTF-8 text (`Terrane.Refs.Name.parse`).
    ///
    /// # Errors
    ///
    /// Returns [`RefError::InvalidRefName`] if the namespace is unrecognized,
    /// there are no path components, or any component fails
    /// [`crate::base::valid_utf8_name`].
    pub fn parse(text: &str) -> Result<Self, RefError> {
        Self::parse_bytes(text.as_bytes())
    }

    /// Parses a canonical ref name from raw bytes (`Terrane.Refs.Name.parse`).
    ///
    /// # Errors
    ///
    /// Returns [`RefError::InvalidRefName`] on invalid namespace, empty path,
    /// or invalid component bytes.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, RefError> {
        let mut parts = bytes.split(|&b| b == b'/');
        let first = parts.next().ok_or(RefError::InvalidRefName)?;
        let space = RefSpace::parse(first).ok_or(RefError::InvalidRefName)?;

        let mut path = Vec::new();
        for part in parts {
            let component = Utf8Name::from_bytes(part).map_err(|_| RefError::InvalidRefName)?;
            path.push(component);
        }

        Self::new(space, path)
    }

    /// Returns the ref namespace (`heads`, `tags`, or `jobs`).
    #[must_use]
    pub const fn space(&self) -> RefSpace {
        self.space
    }

    /// Returns the validated path components after the namespace prefix.
    #[must_use]
    pub fn path(&self) -> &[Utf8Name] {
        &self.path
    }

    /// Renders the canonical ref name text (`<space>/<comp1>/...`) (`Terrane.Refs.Name.render`).
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::from(self.space.as_str());
        for component in &self.path {
            out.push('/');
            out.push_str(component.as_str());
        }
        out
    }
}

impl fmt::Display for RefName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

impl FromStr for RefName {
    type Err = RefError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Target of a ref record (`Terrane.Refs.Target`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefTarget<D = Digest> {
    /// Points to a commit identifier.
    Commit(D),
    /// Branch tombstone; the record remains so `seq` and `epoch` stay monotonic.
    Deleted,
}

/// Stored value under a ref name (`Terrane.Refs.Record`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefRecord<D = Digest> {
    /// Target commit or deleted tombstone.
    pub target: RefTarget<D>,
    /// Strictly increasing write sequence number starting at 1.
    pub seq: u64,
    /// Monotonically non-decreasing writer fencing epoch.
    pub epoch: u64,
    /// Commits retired within the retention window, `(commit_id, retired_at)`, newest first.
    pub retired: Vec<(D, u64)>,
}

/// One attempted compare-and-swap write to a ref (`Terrane.Refs.Write`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefWrite<D = Digest> {
    /// Validated ref name to update.
    pub name: RefName,
    /// Record the writer observed previously (`None` when creating a new ref).
    pub expected: Option<RefRecord<D>>,
    /// New record to store atomically.
    pub new: RefRecord<D>,
    /// Optional fencing epoch asserted by the writer's token caveat.
    pub fence: Option<u64>,
    /// Claim that `new.target` descends from the replaced commit (ignored on delete).
    pub descends: bool,
    /// Store wall-clock time of the write, in seconds.
    pub now: u64,
}

/// Result of evaluating a compare-and-swap ref write (`Terrane.Refs.Outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefOutcome {
    /// The write succeeded and stored `write.new`.
    Written,
    /// The ref name was invalid.
    BadName,
    /// The writer's fencing epoch did not match the current record's epoch.
    Fenced,
    /// The current record did not equal `write.expected`.
    Conflict,
    /// The new record violated `seq`, `epoch`, tag immutability, or `retired_after` rules.
    Invalid,
}

/// Conclusion drawn from re-reading a ref after a lost write reply (`Terrane.Refs.Conclusion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conclude {
    /// The ref still holds `write.expected`, so the write was never applied and may be retried.
    NotApplied,
    /// The ref holds `write.new`, so the intended state is established.
    Holds,
    /// The ref holds some other record; the in-flight write can no longer apply.
    MovedOn,
}

/// Returns the `epoch` of an optional record (`0` when absent).
#[must_use]
pub fn epoch_of<D>(record: Option<&RefRecord<D>>) -> u64 {
    record.map_or(0, |r| r.epoch)
}

/// Returns whether `new` is allowed to replace `current` for `name` (`Terrane.Refs.allowed`).
#[must_use]
pub fn allowed<D>(name: &RefName, current: Option<&RefRecord<D>>, new: &RefRecord<D>) -> bool {
    match current {
        None => new.seq == 1 && !matches!(new.target, RefTarget::Deleted),
        Some(old) => {
            name.space() != RefSpace::Tags
                && old.seq.checked_add(1) == Some(new.seq)
                && old.epoch <= new.epoch
        }
    }
}

/// Computes the exact `retired` list that `write` must store (`Terrane.Refs.retiredAfter`).
///
/// Prunes entries whose age has reached `delay` (`!(write.now < entry_time + delay)`),
/// and prepends `(old_commit, write.now)` when an existing commit is replaced
/// without descending (or deleted), deduplicating any older entry for the same
/// commit ID so each commit appears at most once with its latest timestamp.
#[must_use]
pub fn retired_after<D: Clone + PartialEq>(
    delay: u64,
    current: Option<&RefRecord<D>>,
    write: &RefWrite<D>,
) -> Vec<(D, u64)> {
    let Some(old) = current else {
        return Vec::new();
    };

    // Use u128 addition so `entry_time + delay` can never overflow u64.
    let now = u128::from(write.now);
    let delay_u128 = u128::from(delay);
    let kept: Vec<(D, u64)> = old
        .retired
        .iter()
        .filter(|(_, retired_at)| now < u128::from(*retired_at) + delay_u128)
        .cloned()
        .collect();

    match &old.target {
        RefTarget::Commit(old_id) => {
            if write.descends && !matches!(write.new.target, RefTarget::Deleted) {
                kept
            } else {
                let mut result = Vec::with_capacity(kept.len() + 1);
                result.push((old_id.clone(), write.now));
                for entry in kept {
                    if entry.0 != *old_id {
                        result.push(entry);
                    }
                }
                result
            }
        }
        RefTarget::Deleted => kept,
    }
}

/// Evaluates an attempted compare-and-swap ref write (`Terrane.Refs.check`).
///
/// Checks run in the exact priority order specified by `Terrane.Refs`:
/// valid name -> fence epoch -> expected record match -> record transition
/// rules -> required retired list.
#[must_use]
pub fn check<D: Clone + PartialEq>(
    delay: u64,
    current: Option<&RefRecord<D>>,
    write: &RefWrite<D>,
) -> RefOutcome {
    if write.name.path().is_empty() {
        return RefOutcome::BadName;
    }
    if let Some(fence_epoch) = write.fence
        && fence_epoch != epoch_of(current)
    {
        return RefOutcome::Fenced;
    }
    if write.expected.as_ref() != current {
        return RefOutcome::Conflict;
    }
    if !allowed(&write.name, current, &write.new) {
        return RefOutcome::Invalid;
    }
    if write.new.retired != retired_after(delay, current, write) {
        return RefOutcome::Invalid;
    }
    RefOutcome::Written
}

/// Determines the outcome of a write whose reply was lost by comparing `reread`
/// against `write` (`Terrane.Refs.conclude`).
#[must_use]
pub fn conclude<D: PartialEq>(write: &RefWrite<D>, reread: Option<&RefRecord<D>>) -> Conclude {
    if reread == write.expected.as_ref() {
        Conclude::NotApplied
    } else if reread == Some(&write.new) {
        Conclude::Holds
    } else {
        Conclude::MovedOn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ref_name_parse_render_round_trip() {
        let Ok(name) = RefName::parse("heads/pr/12") else {
            panic!("valid ref name");
        };
        assert_eq!(name.space(), RefSpace::Heads);
        assert_eq!(name.render(), "heads/pr/12");

        assert!(RefName::parse("main").is_err());
        assert!(RefName::parse("heads").is_err());
        assert!(RefName::parse("heads/").is_err());
        assert!(RefName::parse("heads/a//b").is_err());
        assert!(RefName::parse("heads/..").is_err());
        assert!(RefName::parse("heads/bad\x1fname").is_err());
        assert!(RefName::parse("heads/bad\x7fname").is_err());
        assert!(RefName::parse("heads/café").is_ok());
    }

    #[test]
    fn conclude_distinguishes_lost_reply_cases() {
        let Ok(name) = RefName::parse("heads/main") else {
            panic!("valid ref");
        };
        let r1 = RefRecord {
            target: RefTarget::Commit(Digest::new([1u8; 32])),
            seq: 1,
            epoch: 0,
            retired: vec![],
        };
        let r2 = RefRecord {
            target: RefTarget::Commit(Digest::new([2u8; 32])),
            seq: 2,
            epoch: 0,
            retired: vec![],
        };
        let r3 = RefRecord {
            target: RefTarget::Commit(Digest::new([3u8; 32])),
            seq: 3,
            epoch: 0,
            retired: vec![],
        };
        let write = RefWrite {
            name,
            expected: Some(r1.clone()),
            new: r2.clone(),
            fence: None,
            descends: true,
            now: 0,
        };

        assert_eq!(conclude(&write, Some(&r1)), Conclude::NotApplied);
        assert_eq!(conclude(&write, Some(&r2)), Conclude::Holds);
        assert_eq!(conclude(&write, Some(&r3)), Conclude::MovedOn);
    }
}
