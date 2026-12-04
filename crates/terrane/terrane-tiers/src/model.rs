//! Pure formal model of tiered content reads and writes (`Terrane.Tiers`).
//!
//! Every function in this module mirrors `formal/terrane/Terrane/Tiers.lean`:
//! - [`read_through`]: queries cache tiers in order, verifying every blob with
//!   `hash(kind, bytes) == id`, treating misses and mismatches identically,
//!   and repairing/filling passed writable tiers (never mutating read-only
//!   tiers).
//! - [`read`] / [`read_fill`]: read value and filled stack state.
//! - [`write()`]: writes to the home store first; cache tiers are filled only
//!   when the home store accepts the write.
//! - [`read_ref`] / [`swap_ref`]: refs live strictly at the home store.

use std::collections::BTreeMap;

use terrane_core::base::Kind;
use terrane_core::ident::object_id;

/// Hash function parameterizing verified content lookups (`Terrane.Base.Hash`).
pub trait DigestHash {
    /// Computes the object identifier bytes for `(kind, bytes)`.
    fn hash(&self, kind: Kind, bytes: &[u8]) -> Vec<u8>;
}

/// Production BLAKE3-256 domain-separated object hash (`terrane_core::ident::object_id`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Blake3Hash;

impl DigestHash for Blake3Hash {
    fn hash(&self, kind: Kind, bytes: &[u8]) -> Vec<u8> {
        object_id(kind, bytes).as_bytes().to_vec()
    }
}

/// Transparent specification digest (`Terrane.Store.plain`): one kind-tag byte
/// (`00` chunk, `01` manifest, `02` node, `03` commit, `04` pack, `05` token)
/// followed by the raw bytes themselves. Used by the `tiers` conformance suite.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlainHash;

impl DigestHash for PlainHash {
    fn hash(&self, kind: Kind, bytes: &[u8]) -> Vec<u8> {
        let tag: u8 = match kind {
            Kind::Chunk => 0,
            Kind::Manifest => 1,
            Kind::Node => 2,
            Kind::Commit => 3,
            Kind::Pack => 4,
            Kind::Token => 5,
        };
        let mut out = Vec::with_capacity(1 + bytes.len());
        out.push(tag);
        out.extend_from_slice(bytes);
        out
    }
}

/// Returns `Some(bytes)` only if `answer` is `Some` and `hash(kind, bytes) == id`
/// (`Terrane.Store.verified`).
#[must_use]
pub fn verified<H: DigestHash>(
    hash: &H,
    kind: Kind,
    id: &[u8],
    answer: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let bytes = answer?;
    if hash.hash(kind, bytes) == id {
        Some(bytes.to_vec())
    } else {
        None
    }
}

/// One untrusted cache tier in front of the home store (`Terrane.Tiers.Tier`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier {
    /// Whether this instance may read from the tier.
    pub readable: bool,
    /// Whether this instance may write to the tier (read-only shared
    /// directories have `writable = false`).
    pub writable: bool,
    /// Untrusted mapping from object identifier bytes to stored blob bytes.
    pub blobs: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Tier {
    /// Creates an empty tier with explicit `readable` and `writable` flags.
    #[must_use]
    pub fn new(readable: bool, writable: bool) -> Self {
        Self {
            readable,
            writable,
            blobs: BTreeMap::new(),
        }
    }

    /// Returns the tier after storing `(id, bytes)` (`Terrane.Tiers.Tier.store`).
    ///
    /// A read-only tier (`writable == false`) is returned unchanged.
    #[must_use]
    pub fn store(&self, id: &[u8], bytes: &[u8]) -> Self {
        if !self.writable {
            return self.clone();
        }
        let mut next = self.clone();
        next.blobs.insert(id.to_vec(), bytes.to_vec());
        next
    }

    /// Returns the tier after a read that passed it found `found` further down
    /// (`Terrane.Tiers.Tier.fill`).
    #[must_use]
    pub fn fill(&self, id: &[u8], found: Option<&[u8]>) -> Self {
        match found {
            Some(bytes) => self.store(id, bytes),
            None => self.clone(),
        }
    }
}

/// Complete state of a tiered stack (`Terrane.Tiers.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierState<R = String, V = Vec<u8>> {
    /// Ordered cache tiers queried before the home store.
    pub caches: Vec<Tier>,
    /// Authoritative home store blob mapping.
    pub home: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Refs live strictly at the home store; cache tiers hold no refs.
    pub refs: BTreeMap<R, V>,
    /// Acknowledged writes as `(kind, bytes)`.
    pub acked: Vec<(Kind, Vec<u8>)>,
}

impl<R, V> Default for TierState<R, V> {
    fn default() -> Self {
        Self {
            caches: Vec::new(),
            home: BTreeMap::new(),
            refs: BTreeMap::new(),
            acked: Vec::new(),
        }
    }
}

/// Reads `id` through `caches` and then `home`, returning the first verified
/// answer and the updated cache stack with every passed writable tier filled
/// or repaired (`Terrane.Tiers.readThrough`).
#[must_use]
pub fn read_through<H: DigestHash>(
    hash: &H,
    kind: Kind,
    id: &[u8],
    home: &BTreeMap<Vec<u8>, Vec<u8>>,
    caches: &[Tier],
) -> (Option<Vec<u8>>, Vec<Tier>) {
    let Some((first, rest)) = caches.split_first() else {
        let found = verified(hash, kind, id, home.get(id).map(Vec::as_slice));
        return (found, Vec::new());
    };

    if first.readable
        && let Some(bytes) = verified(hash, kind, id, first.blobs.get(id).map(Vec::as_slice))
    {
        return (Some(bytes), caches.to_vec());
    }

    let (found, rest_after) = read_through(hash, kind, id, home, rest);
    let mut updated = Vec::with_capacity(1 + rest_after.len());
    updated.push(first.fill(id, found.as_deref()));
    updated.extend(rest_after);
    (found, updated)
}

/// Returns the verified bytes for `(kind, id)` without mutating state
/// (`Terrane.Tiers.read`).
#[must_use]
pub fn read<H: DigestHash, R, V>(
    hash: &H,
    state: &TierState<R, V>,
    kind: Kind,
    id: &[u8],
) -> Option<Vec<u8>> {
    read_through(hash, kind, id, &state.home, &state.caches).0
}

/// Returns the stack state after a read fills passed writable tiers
/// (`Terrane.Tiers.readFill`).
#[must_use]
pub fn read_fill<H: DigestHash, R: Clone, V: Clone>(
    hash: &H,
    state: &TierState<R, V>,
    kind: Kind,
    id: &[u8],
) -> TierState<R, V> {
    let (_, caches) = read_through(hash, kind, id, &state.home, &state.caches);
    TierState {
        caches,
        home: state.home.clone(),
        refs: state.refs.clone(),
        acked: state.acked.clone(),
    }
}

/// Inserts `(kind, bytes)` into the home store if it does not already hold
/// verified bytes under its identifier (`Terrane.Tiers.homePut`).
#[must_use]
pub fn home_put<H: DigestHash>(
    hash: &H,
    home: &BTreeMap<Vec<u8>, Vec<u8>>,
    kind: Kind,
    bytes: &[u8],
) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let id = hash.hash(kind, bytes);
    if verified(hash, kind, &id, home.get(&id).map(Vec::as_slice)).is_some() {
        return home.clone();
    }
    let mut next = home.clone();
    next.insert(id, bytes.to_vec());
    next
}

/// Writes `(kind, bytes)` home-first (`Terrane.Tiers.write`).
///
/// If `home_accepts` is `false`, nothing is acknowledged and no cache tier is
/// modified. If `home_accepts` is `true`, the home store is updated first,
/// writable cache tiers are filled afterwards, and `(kind, bytes)` is recorded
/// in `acked`.
#[must_use]
pub fn write<H: DigestHash, R: Clone, V: Clone>(
    hash: &H,
    state: &TierState<R, V>,
    kind: Kind,
    bytes: &[u8],
    home_accepts: bool,
) -> (bool, TierState<R, V>) {
    if !home_accepts {
        return (false, state.clone());
    }
    let id = hash.hash(kind, bytes);
    let home = home_put(hash, &state.home, kind, bytes);
    let caches = state.caches.iter().map(|t| t.store(&id, bytes)).collect();
    let mut acked = Vec::with_capacity(1 + state.acked.len());
    acked.push((kind, bytes.to_vec()));
    acked.extend(state.acked.iter().cloned());
    (
        true,
        TierState {
            caches,
            home,
            refs: state.refs.clone(),
            acked,
        },
    )
}

/// Reads a ref strictly from the home store (`Terrane.Tiers.readRef`).
#[must_use]
pub fn read_ref<'a, R: Ord, V>(state: &'a TierState<R, V>, name: &R) -> Option<&'a V> {
    state.refs.get(name)
}

/// Compare-and-swaps a ref strictly at the home store (`Terrane.Tiers.swapRef`),
/// leaving all cache tiers untouched.
#[must_use]
pub fn swap_ref<R: Ord + Clone, V: Eq + Clone>(
    state: &TierState<R, V>,
    name: R,
    expect: Option<&V>,
    value: V,
) -> TierState<R, V> {
    if state.refs.get(&name) != expect {
        return state.clone();
    }
    let mut next = state.clone();
    next.refs.insert(name, value);
    next
}
