//! Unified GitHub Actions Cache v2 surface over the WAL, L1 labeled multimap
//! (`ns = "actions"`), provenance-based branch isolation, and compaction
//! retention (`Terrane.Cache.Actions`, `Terrane.Cache.Actions.Key`,
//! `Terrane.Cache.Actions.Order`).
//!
//! # Multimap key layout (`ns = "actions"`)
//!
//! ```text
//! <64-hex-version>/<escNul(normalizeKey key)>   metadata = [contentRef]
//! ```

use std::collections::{BTreeMap, BTreeSet};

use terrane_cache_core::layout::valid_hash;
use terrane_catalog::multimap::{
    EntryValue, Record, RecordKey, normalize_records, prefix_scan, sort_labels,
};
use terrane_catalog::provenance::{ScopedLabel, Selector, Tier, TrustScope, Variant};
use terrane_catalog::recall::{FreshnessMode, RecallSet, is_recalled};
use terrane_catalog::retention::{
    AccessTouch, NsRetention, RetentionPlan, RetentionPolicy, plan_compaction_retention,
};
use terrane_catalog::wal::{
    EntryKind, GENESIS_HASH, MicroBatch, WalEntry, compute_unsigned_payload_hash,
    compute_variant_id,
};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::blake3_hash;
use terrane_format::domain::Domain;
use terrane_format::manifest::store_file;
use terrane_format::node::{content_from_cbor, content_to_cbor};
use thiserror::Error;

/// Multimap namespace for the unified GitHub Actions cache
/// (`Terrane.Cache.Actions.actionsNamespace`).
pub const ACTIONS_NAMESPACE: &[u8] = b"actions";

/// Domain separation tag for GitHub Actions archive `contentId` digests
/// (`Terrane.Cache.Actions.actionsArchiveDomain`).
pub const ACTIONS_ARCHIVE_DOMAIN: &[u8] = b"terrane-actions-archive-v1";

/// Maximum unescaped cache key length in bytes.
pub const MAX_KEY_LEN: usize = 512;

/// Issuer-signed origin label key identifying the source Git branch
/// (`Terrane.Cache.Actions.originBranchKey`).
pub const ORIGIN_BRANCH_KEY: &[u8] = b"origin.branch";

/// Computes the domain-separated BLAKE3 `contentId` for a GitHub Actions cache
/// archive (`Terrane.Cache.Actions.actionsArchiveContentId`).
#[must_use]
pub fn actions_archive_content_id(archive: &[u8]) -> Digest {
    let mut preimage = Vec::with_capacity(ACTIONS_ARCHIVE_DOMAIN.len() + 1 + archive.len());
    preimage.extend_from_slice(ACTIONS_ARCHIVE_DOMAIN);
    preimage.push(0x00);
    preimage.extend_from_slice(archive);
    Digest::new(blake3_hash(&preimage))
}

/// Namespace wrapper for GitHub Actions key normalization and flat multimap key
/// codecs (`Terrane.Cache.Actions.Key`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ActionsKey;

impl ActionsKey {
    /// Lowercases ASCII `A`-`Z`.
    #[must_use]
    pub fn normalize_key(key: &[u8]) -> Vec<u8> {
        normalize_key(key)
    }

    /// Validates a key (`1..=512` bytes, no `,`).
    #[must_use]
    pub fn valid_key(key: &[u8]) -> bool {
        valid_key(key)
    }

    /// Escapes `0x00`, `%`, and `/` (`%00`, `%25`, `%2F`).
    #[must_use]
    pub fn esc_nul(bytes: &[u8]) -> Vec<u8> {
        esc_nul(bytes)
    }

    /// Strictly unescapes [`esc_nul`] bytes.
    #[must_use]
    pub fn unesc_nul(bytes: &[u8]) -> Option<Vec<u8>> {
        unesc_nul(bytes)
    }

    /// Encodes `(version, key)` as `<version>/<esc_nul(normalize_key(key))>`.
    #[must_use]
    pub fn actions_key(version: &[u8], key: &[u8]) -> Vec<u8> {
        actions_key(version, key)
    }

    /// Decodes a flat `ns = "actions"` multimap key into `(version, norm_key)`.
    #[must_use]
    pub fn decode_actions_key(raw: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        decode_actions_key(raw)
    }
}

/// Namespace wrapper for GitHub Actions restore-key candidate ordering
/// (`Terrane.Cache.Actions.Order`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ActionsOrder;

impl ActionsOrder {
    /// Returns whether candidate `a` beats candidate `b`.
    #[must_use]
    pub fn beats<F: Fn(&[u8]) -> u64>(stamp_fn: &F, a: &[u8], b: &[u8]) -> bool {
        beats(stamp_fn, a, b)
    }

    /// Selects the winning candidate from `keys`.
    #[must_use]
    pub fn best<F: Fn(&[u8]) -> u64>(stamp_fn: &F, keys: &[Vec<u8>]) -> Option<Vec<u8>> {
        best(stamp_fn, keys)
    }

    /// Filters `keys` to case-insensitive prefix matches of `stem`.
    #[must_use]
    pub fn candidates(keys: &[Vec<u8>], stem: &[u8]) -> Vec<Vec<u8>> {
        candidates(keys, stem)
    }

    /// Selects the winner across ordered restore keys `stems`.
    #[must_use]
    pub fn restore<F: Fn(&[u8]) -> u64>(
        stamp_fn: &F,
        keys: &[Vec<u8>],
        stems: &[Vec<u8>],
    ) -> Option<Vec<u8>> {
        restore(stamp_fn, keys, stems)
    }
}

/// Escapes `0x00 -> "%00"`, `0x25 ('%') -> "%25"`, and `0x2F ('/') -> "%2F"`
/// (uppercase hex per `Terrane.Cache.Actions.escNul`).
#[must_use]
pub fn esc_nul(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            0x00 => out.extend_from_slice(b"%00"),
            b'%' => out.extend_from_slice(b"%25"),
            b'/' => out.extend_from_slice(b"%2F"),
            other => out.push(other),
        }
    }
    out
}

/// Strictly decodes [`esc_nul`]-escaped bytes, failing closed on raw `0x00`,
/// raw `/`, truncated escapes, or unknown `%XX` sequences
/// (`Terrane.Cache.Actions.unescNul`).
#[must_use]
pub fn unesc_nul(bytes: &[u8]) -> Option<Vec<u8>> {
    enum State {
        Plain,
        Pct,
        Pct0,
        Pct2,
    }
    let mut state = State::Plain;
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match state {
            State::Plain => {
                if b == 0x00 || b == b'/' {
                    return None;
                } else if b == b'%' {
                    state = State::Pct;
                } else {
                    out.push(b);
                }
            }
            State::Pct => match b {
                b'0' => state = State::Pct0,
                b'2' => state = State::Pct2,
                _ => return None,
            },
            State::Pct0 => {
                if b == b'0' {
                    out.push(0x00);
                    state = State::Plain;
                } else {
                    return None;
                }
            }
            State::Pct2 => match b {
                b'5' => {
                    out.push(b'%');
                    state = State::Plain;
                }
                b'F' => {
                    out.push(b'/');
                    state = State::Plain;
                }
                _ => return None,
            },
        }
    }
    if matches!(state, State::Plain) {
        Some(out)
    } else {
        None
    }
}

/// Lowercases an ASCII uppercase byte (`A`-`Z` -> `a`-`z`)
/// (`Terrane.Cache.Actions.lowerAscii`).
#[must_use]
pub const fn lower_ascii(b: u8) -> u8 {
    if b'A' <= b && b <= b'Z' { b + 0x20 } else { b }
}

/// Normalizes a cache key or restore key by lowercasing ASCII `A`-`Z`
/// (`Terrane.Cache.Actions.normalizeKey`).
#[must_use]
pub fn normalize_key(key: &[u8]) -> Vec<u8> {
    key.iter().copied().map(lower_ascii).collect()
}

/// Returns whether `key` is valid: 1 to 512 bytes and containing no comma (`,`)
/// (`Terrane.Cache.Actions.validKey`).
#[must_use]
pub fn valid_key(key: &[u8]) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_LEN && !key.contains(&b',')
}

/// Encodes `(version, key)` as `<version>/<esc_nul(normalize_key(key))>`
/// (`Terrane.Cache.Actions.actionsKey`).
#[must_use]
pub fn actions_key(version: &[u8], key: &[u8]) -> Vec<u8> {
    let escaped = esc_nul(&normalize_key(key));
    let mut out = Vec::with_capacity(version.len() + 1 + escaped.len());
    out.extend_from_slice(version);
    out.push(b'/');
    out.extend_from_slice(&escaped);
    out
}

/// Prefix for native [`prefix_scan`] matching restore-key `stem` under
/// `version` (`Terrane.Cache.Actions.actionsRestorePrefix`).
#[must_use]
pub fn actions_restore_prefix(version: &[u8], stem: &[u8]) -> Vec<u8> {
    actions_key(version, stem)
}

/// Decodes a flat `ns = "actions"` multimap key into `(version, norm_key)`,
/// failing closed on invalid version, missing `/`, or corrupt escape
/// (`Terrane.Cache.Actions.decodeActionsKey`).
#[must_use]
pub fn decode_actions_key(raw: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if raw.len() < 65 || raw[64] != b'/' {
        return None;
    }
    let version = &raw[..64];
    let rest = &raw[65..];
    if !valid_hash(version) {
        return None;
    }
    let key = unesc_nul(rest)?;
    if valid_key(&key) && normalize_key(&key) == key {
        Some((version.to_vec(), key))
    } else {
        None
    }
}

/// Encodes `ns = "actions"` archive `metadata` (`[contentValue(ref)]`)
/// (`Terrane.Cache.Actions.actionsMetaLayout`).
#[must_use]
pub fn encode_actions_meta(content_ref: &ContentRef) -> Option<Vec<u8>> {
    cbor_encode(&CborValue::Array(vec![content_to_cbor(content_ref)])).ok()
}

/// Encodes `ns = "actions"` archive `metadata` carrying its archive byte length
/// (`[contentValue(ref), uint(size)]`).
#[must_use]
pub fn encode_actions_meta_with_size(content_ref: &ContentRef, size: u64) -> Option<Vec<u8>> {
    cbor_encode(&CborValue::Array(vec![
        content_to_cbor(content_ref),
        CborValue::Uint(size),
    ]))
    .ok()
}

/// Decodes `ns = "actions"` archive `metadata` along with its optional archive
/// byte length (accepting both 1-element legacy and 2-element sized layouts).
#[must_use]
pub fn decode_actions_meta_with_size(bytes: &[u8]) -> Option<(ContentRef, Option<u64>)> {
    let val = cbor_decode(bytes).ok()?;
    let items = val.as_array()?;
    if !matches!(items.len(), 1..=2) {
        return None;
    }
    let cref = content_from_cbor(&items[0]).ok()?;
    let size = if items.len() == 2 {
        Some(items[1].as_uint()?)
    } else {
        None
    };
    Some((cref, size))
}

/// Decodes `ns = "actions"` archive `metadata` (`[contentValue(ref)]` or
/// `[contentValue(ref), uint(size)]`) (`Terrane.Cache.Actions.actionsMetaLayout`).
#[must_use]
pub fn decode_actions_meta(bytes: &[u8]) -> Option<ContentRef> {
    decode_actions_meta_with_size(bytes).map(|(cref, _)| cref)
}

/// Returns whether candidate `a` beats candidate `b`: strictly newer stamp, or
/// equal stamp with lexicographically lesser key (`Terrane.Cache.Actions.beats`).
#[must_use]
pub fn beats<F: Fn(&[u8]) -> u64>(stamp_fn: &F, a: &[u8], b: &[u8]) -> bool {
    let sa = stamp_fn(a);
    let sb = stamp_fn(b);
    sb < sa || (sa == sb && a < b)
}

/// Selects the preferred candidate from `keys` (`Terrane.Cache.Actions.best`).
#[must_use]
pub fn best<F: Fn(&[u8]) -> u64>(stamp_fn: &F, keys: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut winner: Option<&Vec<u8>> = None;
    for key in keys {
        winner = match winner {
            None => Some(key),
            Some(current) => {
                if beats(stamp_fn, key, current) {
                    Some(key)
                } else {
                    Some(current)
                }
            }
        };
    }
    winner.cloned()
}

/// Filters `keys` to those whose normalized form starts with `normalize_key(stem)`
/// (`Terrane.Cache.Actions.candidates`).
#[must_use]
pub fn candidates(keys: &[Vec<u8>], stem: &[u8]) -> Vec<Vec<u8>> {
    let norm_stem = normalize_key(stem);
    keys.iter()
        .filter(|key| normalize_key(key).starts_with(&norm_stem))
        .cloned()
        .collect()
}

/// Selects the winning key across ordered restore keys `stems`
/// (`Terrane.Cache.Actions.restore`).
#[must_use]
pub fn restore<F: Fn(&[u8]) -> u64>(
    stamp_fn: &F,
    keys: &[Vec<u8>],
    stems: &[Vec<u8>],
) -> Option<Vec<u8>> {
    for stem in stems {
        let matched = candidates(keys, stem);
        if let Some(winner) = best(stamp_fn, &matched) {
            return Some(winner);
        }
    }
    None
}

/// One GitHub Actions cache write operation (`Terrane.Cache.Actions.Op`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Bind a completed upload to `(version, key)`.
    Commit {
        /// 64-hex version string.
        version: Vec<u8>,
        /// Unnormalized cache key.
        key: Vec<u8>,
        /// Raw archive bytes.
        archive: Vec<u8>,
    },
    /// Remove an existing entry.
    Evict {
        /// 64-hex version string.
        version: Vec<u8>,
        /// Unnormalized cache key.
        key: Vec<u8>,
    },
}

/// Reason a GitHub Actions cache write was refused (`Terrane.Cache.Actions.Error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ActionsError {
    /// Version was not 64 lowercase hexadecimal digits.
    #[error("invalid cache version")]
    InvalidVersion,

    /// Key was empty, longer than 512 bytes, or contained `,`.
    #[error("invalid cache key")]
    InvalidKey,

    /// Entry for `(version, normalize_key(key))` already exists.
    #[error("cache entry already exists")]
    AlreadyExists,

    /// Entry to evict was not present.
    #[error("cache entry not found")]
    NotFound,
}

impl ActionsError {
    /// Returns the canonical error name used in conformance vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidVersion => "invalidVersion",
            Self::InvalidKey => "invalidKey",
            Self::AlreadyExists => "alreadyExists",
            Self::NotFound => "notFound",
        }
    }
}

/// Key-value label pair used in origin claims.
pub type Label = (Vec<u8>, Vec<u8>);

/// Per-entry provenance attribution for a GitHub Actions cache record in
/// `ns = "actions"` (`Terrane.Cache.Actions.ActionsAttribution`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionsAttribution {
    /// Writer token identifier.
    pub writer_token_id: Digest,
    /// Origin claims from the writer's issuer-signed root token.
    pub origin_claims: Vec<Label>,
}

impl Default for ActionsAttribution {
    fn default() -> Self {
        Self {
            writer_token_id: GENESIS_HASH,
            origin_claims: Vec::new(),
        }
    }
}

/// Composite key `(version, normalized_key)` for Actions cache entries.
pub type ActionsEntryKey = (Vec<u8>, Vec<u8>);

/// Committed Actions cache entry value `(archive_bytes, attested_at)`.
pub type ActionsEntryValue = (Vec<u8>, u64);

/// Unified GitHub Actions cache state over `ns = "actions"` + [`MicroBatch`]
/// (`Terrane.Cache.Actions.CatalogState`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogState {
    /// Disclosure domain governing canonical WAL hashing and `variantId` derivation.
    pub domain: Domain,
    /// Committed entries keyed by `(version, normalized_key)` with `(archive, attested_at)`.
    pub entries: BTreeMap<ActionsEntryKey, ActionsEntryValue>,
    /// Per-`(version, normalized_key)` provenance attribution.
    pub attributions: BTreeMap<ActionsEntryKey, ActionsAttribution>,
    /// Active recall/quarantine set enforced fail-closed across all Actions read endpoints.
    pub recalls: RecallSet,
    /// Pending WAL micro-batch staging `ns = "actions"` entries.
    pub batch: MicroBatch,
}

impl Default for CatalogState {
    fn default() -> Self {
        Self::empty()
    }
}

impl CatalogState {
    /// Creates an empty GitHub Actions [`CatalogState`]
    /// (`Terrane.Cache.Actions.CatalogState.empty`).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            domain: Domain::Public,
            entries: BTreeMap::new(),
            attributions: BTreeMap::new(),
            recalls: RecallSet::default(),
            batch: MicroBatch::empty(256, 65_536, 16),
        }
    }

    /// Looks up the per-key provenance attribution for `(version, norm_key)`.
    #[must_use]
    pub fn attr_of(&self, version: &[u8], norm_key: &[u8]) -> ActionsAttribution {
        self.attributions
            .get(&(version.to_vec(), norm_key.to_vec()))
            .cloned()
            .unwrap_or_default()
    }

    /// Projects this catalog state to its canonical L1+L0 multimap in `ns = "actions"`
    /// (`Terrane.Cache.Actions.CatalogState.toMultimap`).
    #[must_use]
    pub fn to_multimap(&self) -> Vec<Record> {
        let recs: Vec<Record> = self
            .entries
            .iter()
            .map(|((v, k), (arch, ts))| {
                mk_actions_record(&self.domain, v, k, arch, *ts, &self.attr_of(v, k))
            })
            .collect();
        normalize_records(&recs)
    }

    /// Reads `(archive, attested_at)` for `(version, normalize_key(key))`
    /// (`CatalogState.getEntry`).
    #[must_use]
    pub fn get_entry(&self, version: &[u8], key: &[u8]) -> Option<(Vec<u8>, u64)> {
        self.entries
            .get(&(version.to_vec(), normalize_key(key)))
            .cloned()
    }

    /// Reads archive bytes for `(version, normalize_key(key))`
    /// (`CatalogState.getArchive`).
    #[must_use]
    pub fn get_archive(&self, version: &[u8], key: &[u8]) -> Option<Vec<u8>> {
        self.get_entry(version, key).map(|(arch, _)| arch)
    }

    /// Reads the native `attested_at` stamp for `(version, norm_key)` (`0` when absent).
    #[must_use]
    pub fn stamp_of(&self, version: &[u8], norm_key: &[u8]) -> u64 {
        self.entries
            .get(&(version.to_vec(), norm_key.to_vec()))
            .map_or(0, |(_, ts)| *ts)
    }
}

/// Builds one live [`WalEntry`] in `ns = "actions"` encoding the archive's
/// `TRNPACK` [`ContentRef`] via [`encode_actions_meta`]
/// (`Terrane.Cache.Actions.mkActionsWalEntry`).
#[must_use]
pub fn mk_actions_wal_entry(
    version: &[u8],
    norm_key: &[u8],
    archive: &[u8],
    attested_at: u64,
) -> WalEntry {
    let metadata = store_file(archive)
        .ok()
        .and_then(|(cref, _)| encode_actions_meta(&cref))
        .unwrap_or_default();
    WalEntry {
        ns: ACTIONS_NAMESPACE.to_vec(),
        key: actions_key(version, norm_key),
        content_id: actions_archive_content_id(archive),
        metadata,
        attested_at,
        kind: EntryKind::Live,
    }
}

/// Builds one tombstone [`WalEntry`] in `ns = "actions"`
/// (`Terrane.Cache.Actions.mkActionsTombstoneEntry`).
#[must_use]
pub fn mk_actions_tombstone_entry(version: &[u8], norm_key: &[u8], attested_at: u64) -> WalEntry {
    WalEntry {
        ns: ACTIONS_NAMESPACE.to_vec(),
        key: actions_key(version, norm_key),
        content_id: GENESIS_HASH,
        metadata: Vec::new(),
        attested_at,
        kind: EntryKind::Tombstone,
    }
}

/// Builds one canonical [`Record`] in `ns = "actions"`
/// (`Terrane.Cache.Actions.mkActionsRecord`).
#[must_use]
pub fn mk_actions_record(
    domain: &Domain,
    version: &[u8],
    norm_key: &[u8],
    archive: &[u8],
    attested_at: u64,
    attr: &ActionsAttribution,
) -> Record {
    let e = mk_actions_wal_entry(version, norm_key, archive, attested_at);
    let vid = compute_variant_id(domain, attr.writer_token_id, &e).unwrap_or(GENESIS_HASH);
    let uph = compute_unsigned_payload_hash(domain, &e).unwrap_or(GENESIS_HASH);
    Record {
        rkey: RecordKey {
            ns: ACTIONS_NAMESPACE.to_vec(),
            key: e.key,
            variant_id: vid,
        },
        val: EntryValue {
            content_id: e.content_id,
            unsigned_payload_hash: uph,
            writer_token_id: attr.writer_token_id,
            metadata: e.metadata,
            origin_claims: sort_labels(&attr.origin_claims),
            attested_at,
            kind: EntryKind::Live,
        },
    }
}

/// Projects a canonical `ns = "actions"` [`Record`] to its [`Variant`]
/// (`Terrane.Cache.Actions.actionsRecordToVariant`).
#[must_use]
pub fn actions_record_to_variant(rec: &Record) -> Variant {
    Variant {
        ns: rec.rkey.ns.clone(),
        key: rec.rkey.key.clone(),
        variant_id: rec.rkey.variant_id,
        content_id: rec.val.content_id,
        unsigned_payload_hash: rec.val.unsigned_payload_hash,
        writer_token_id: rec.val.writer_token_id,
        raw_signature: Vec::new(),
        labels: rec
            .val
            .origin_claims
            .iter()
            .map(|(k, v)| ScopedLabel {
                scope: TrustScope::Origin,
                key: k.clone(),
                value: v.clone(),
            })
            .collect(),
        attested_at: rec.val.attested_at,
        metadata: rec.val.metadata.clone(),
        kind: rec.val.kind,
    }
}

/// Returns whether an Actions multimap record is recalled under `st.recalls`
/// (`Terrane.Cache.Actions.isActionsRecordRecalled`).
#[must_use]
pub fn is_actions_record_recalled(st: &CatalogState, rec: &Record) -> bool {
    is_recalled(&st.recalls, &actions_record_to_variant(rec))
}

/// Write-once commit of `(version, key, archive)` at `attested_at`
/// (`Terrane.Cache.Actions.commit`).
///
/// # Errors
///
/// Returns [`ActionsError::InvalidVersion`], [`ActionsError::InvalidKey`], or
/// [`ActionsError::AlreadyExists`].
pub fn commit(
    version: &[u8],
    key: &[u8],
    archive: &[u8],
    attested_at: u64,
    st: &CatalogState,
    writer_token_id: Digest,
    origin_claims: &[Label],
) -> Result<CatalogState, ActionsError> {
    if !valid_hash(version) {
        return Err(ActionsError::InvalidVersion);
    }
    if !valid_key(key) {
        return Err(ActionsError::InvalidKey);
    }
    let norm = normalize_key(key);
    let pair = (version.to_vec(), norm.clone());
    if st.entries.contains_key(&pair) {
        return Err(ActionsError::AlreadyExists);
    }
    let entry = mk_actions_wal_entry(version, &norm, archive, attested_at);
    let attr = ActionsAttribution {
        writer_token_id,
        origin_claims: sort_labels(origin_claims),
    };
    let mut next = st.clone();
    next.entries
        .insert(pair.clone(), (archive.to_vec(), attested_at));
    next.attributions.insert(pair, attr);
    next.batch.stage_entry(entry, &[]);
    Ok(next)
}

/// Removes an existing entry `(version, normalize_key(key))` and stages a
/// tombstone WAL entry (`Terrane.Cache.Actions.evict`).
///
/// # Errors
///
/// Returns [`ActionsError::NotFound`] if the entry does not exist.
pub fn evict(
    version: &[u8],
    key: &[u8],
    st: &CatalogState,
    attested_at: u64,
) -> Result<CatalogState, ActionsError> {
    let norm = normalize_key(key);
    let pair = (version.to_vec(), norm.clone());
    if !st.entries.contains_key(&pair) {
        return Err(ActionsError::NotFound);
    }
    let tomb = mk_actions_tombstone_entry(version, &norm, attested_at);
    let mut next = st.clone();
    next.entries.remove(&pair);
    next.attributions.remove(&pair);
    next.batch.stage_entry(tomb, &[]);
    Ok(next)
}

/// Applies an [`Op`] at timestamp `attested_at` (`Terrane.Cache.Actions.apply`).
///
/// # Errors
///
/// Propagates errors from [`commit`] or [`evict`].
pub fn apply(
    op: &Op,
    attested_at: u64,
    st: &CatalogState,
    writer_token_id: Digest,
    origin_claims: &[Label],
) -> Result<CatalogState, ActionsError> {
    match op {
        Op::Commit {
            version,
            key,
            archive,
        } => commit(
            version,
            key,
            archive,
            attested_at,
            st,
            writer_token_id,
            origin_claims,
        ),
        Op::Evict { version, key } => evict(version, key, st, attested_at),
    }
}

/// An upload in progress (Actions Cache v2 / Azure BlockBlob model)
/// (`Terrane.Cache.Actions.Upload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// The version the upload was reserved under.
    pub version: Vec<u8>,
    /// The key the upload was reserved for.
    pub key: Vec<u8>,
    /// Staged blocks as `(block_id, data)` pairs, newest write first.
    pub blocks: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Opens a new block-staged upload (`Terrane.Cache.Actions.reserve`).
///
/// # Errors
///
/// Returns [`ActionsError::InvalidVersion`], [`ActionsError::InvalidKey`], or
/// [`ActionsError::AlreadyExists`].
pub fn reserve(st: &CatalogState, version: &[u8], key: &[u8]) -> Result<Upload, ActionsError> {
    if !valid_hash(version) {
        return Err(ActionsError::InvalidVersion);
    }
    if !valid_key(key) {
        return Err(ActionsError::InvalidKey);
    }
    let norm = normalize_key(key);
    if st.entries.contains_key(&(version.to_vec(), norm)) {
        return Err(ActionsError::AlreadyExists);
    }
    Ok(Upload {
        version: version.to_vec(),
        key: key.to_vec(),
        blocks: Vec::new(),
    })
}

/// Assembles blocks in `block_list` order, rejecting duplicate block IDs,
/// missing blocks, or cumulative sizes exceeding `max_bytes` before allocating
/// the assembled archive buffer.
#[must_use]
pub fn assemble_blocks_bounded(
    blocks: &[(Vec<u8>, Vec<u8>)],
    block_list: &[Vec<u8>],
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
    let mut resolved: Vec<&[u8]> = Vec::with_capacity(block_list.len());
    let mut total: usize = 0;

    for block_id in block_list {
        if !seen.insert(block_id.as_slice()) {
            return None;
        }
        let (_, data) = blocks.iter().find(|(id, _)| id == block_id)?;
        total = total.checked_add(data.len())?;
        if total > max_bytes {
            return None;
        }
        resolved.push(data.as_slice());
    }

    let mut out = Vec::with_capacity(total);
    for data in resolved {
        out.extend_from_slice(data);
    }
    Some(out)
}

/// Assembles blocks in `block_list` order, using the newest staged data for
/// each unique `block_id` (`Terrane.Cache.Actions.assembleBlocks`).
#[must_use]
pub fn assemble_blocks(blocks: &[(Vec<u8>, Vec<u8>)], block_list: &[Vec<u8>]) -> Option<Vec<u8>> {
    assemble_blocks_bounded(blocks, block_list, usize::MAX)
}

impl Upload {
    /// Stages a block under `block_id` in place (last write wins), replacing
    /// any previously staged bytes for the same `block_id`.
    pub fn stage_block_in_place(&mut self, block_id: Vec<u8>, data: Vec<u8>) {
        self.blocks.retain(|(id, _)| id != &block_id);
        self.blocks.insert(0, (block_id, data));
    }

    /// Stages a block under `block_id` (last write wins), replacing any prior
    /// staged bytes for the same `block_id` (`Upload.stageBlock`).
    #[must_use]
    pub fn stage_block(mut self, block_id: Vec<u8>, data: Vec<u8>) -> Self {
        self.stage_block_in_place(block_id, data);
        self
    }

    /// Stages a sequence of `(block_id, data)` pairs in order (`Upload.stageAll`).
    #[must_use]
    pub fn stage_all(mut self, staged: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>) -> Self {
        for (block_id, data) in staged {
            self.stage_block_in_place(block_id, data);
        }
        self
    }

    /// Assembles staged blocks in `block_list` order (`Upload.assemble`).
    #[must_use]
    pub fn assemble(&self, block_list: &[Vec<u8>]) -> Option<Vec<u8>> {
        assemble_blocks(&self.blocks, block_list)
    }

    /// Assembles staged blocks in `block_list` order while enforcing
    /// `assembled_len <= max_bytes` before allocating.
    #[must_use]
    pub fn assemble_bounded(&self, block_list: &[Vec<u8>], max_bytes: usize) -> Option<Vec<u8>> {
        assemble_blocks_bounded(&self.blocks, block_list, max_bytes)
    }

    /// Completes a block-staged upload (`Upload.commitBlocks`).
    #[must_use]
    pub fn commit_blocks(&self, block_list: &[Vec<u8>]) -> Option<Op> {
        self.commit_blocks_bounded(block_list, usize::MAX)
    }

    /// Completes a block-staged upload while enforcing `assembled_len <= max_bytes`
    /// before allocating.
    #[must_use]
    pub fn commit_blocks_bounded(&self, block_list: &[Vec<u8>], max_bytes: usize) -> Option<Op> {
        self.assemble_bounded(block_list, max_bytes)
            .map(|archive| Op::Commit {
                version: self.version.clone(),
                key: self.key.clone(),
                archive,
            })
    }

    /// Completes a block-staged upload and verifies declared byte size
    /// (`Upload.commitBlocksSized`).
    #[must_use]
    pub fn commit_blocks_sized(&self, block_list: &[Vec<u8>], size: u64) -> Option<Op> {
        self.commit_blocks_sized_bounded(block_list, size, usize::MAX)
    }

    /// Completes a block-staged upload, verifying both declared `size` and the
    /// hard `max_bytes` cap before allocating the assembled archive.
    #[must_use]
    pub fn commit_blocks_sized_bounded(
        &self,
        block_list: &[Vec<u8>],
        size: u64,
        max_bytes: usize,
    ) -> Option<Op> {
        let declared = usize::try_from(size).ok()?;
        if declared > max_bytes {
            return None;
        }
        let archive = self.assemble_bounded(block_list, declared)?;
        if archive.len() == declared {
            Some(Op::Commit {
                version: self.version.clone(),
                key: self.key.clone(),
                archive,
            })
        } else {
            None
        }
    }
}

/// Looks up a non-recalled entry `(version, norm_key)`
/// (`Terrane.Cache.Actions.liveEntry`).
#[must_use]
pub fn live_entry(st: &CatalogState, version: &[u8], norm_key: &[u8]) -> Option<(Vec<u8>, u64)> {
    let (arch, ts) = st.entries.get(&(version.to_vec(), norm_key.to_vec()))?;
    let rec = mk_actions_record(
        &st.domain,
        version,
        norm_key,
        arch,
        *ts,
        &st.attr_of(version, norm_key),
    );
    if is_actions_record_recalled(st, &rec) {
        None
    } else {
        Some((arch.clone(), *ts))
    }
}

/// Scans all non-recalled normalized keys under `version` matching non-empty
/// restore prefix `stem` via native [`prefix_scan`]
/// (`Terrane.Cache.Actions.scanRestoreCandidates`).
#[must_use]
pub fn scan_restore_candidates(
    st: &CatalogState,
    version: &[u8],
    stem: &[u8],
) -> Vec<(Vec<u8>, u64)> {
    if !valid_hash(version) || stem.is_empty() {
        return Vec::new();
    }
    let mm = st.to_multimap();
    let scanned = prefix_scan(
        &mm,
        ACTIONS_NAMESPACE,
        &actions_restore_prefix(version, stem),
    );
    scanned
        .into_iter()
        .filter_map(|rec| {
            if rec.val.kind != EntryKind::Live || is_actions_record_recalled(st, &rec) {
                return None;
            }
            let (v, k) = decode_actions_key(&rec.rkey.key)?;
            if v == version {
                Some((k, rec.val.attested_at))
            } else {
                None
            }
        })
        .collect()
}

/// Selects the winning non-recalled candidate for a single restore-key stem
/// (`Terrane.Cache.Actions.restoreOne`).
#[must_use]
pub fn restore_one(st: &CatalogState, version: &[u8], stem: &[u8]) -> Option<Vec<u8>> {
    let cands = scan_restore_candidates(st, version, stem);
    let keys: Vec<Vec<u8>> = cands.iter().map(|(k, _)| k.clone()).collect();
    let stamp_fn = |k: &[u8]| {
        cands
            .iter()
            .find(|(ck, _)| ck.as_slice() == k)
            .map_or(0, |(_, ts)| *ts)
    };
    best(&stamp_fn, &keys)
}

/// Selects the matched non-recalled normalized key for
/// `(version, key, restore_keys)` (`Terrane.Cache.Actions.matchKey`).
#[must_use]
pub fn match_key(
    st: &CatalogState,
    version: &[u8],
    key: &[u8],
    restore_keys: &[Vec<u8>],
) -> Option<Vec<u8>> {
    if !valid_hash(version) || !valid_key(key) {
        return None;
    }
    let norm = normalize_key(key);
    if live_entry(st, version, &norm).is_some() {
        return Some(norm);
    }
    for stem in restore_keys {
        if let Some(found) = restore_one(st, version, stem) {
            return Some(found);
        }
    }
    None
}

/// Full Actions cache lookup returning `(matched_normalized_key, archive)`,
/// enforcing `st.recalls` fail-closed across exact and restore-key hits
/// (`Terrane.Cache.Actions.lookup`).
#[must_use]
pub fn lookup(
    st: &CatalogState,
    version: &[u8],
    key: &[u8],
    restore_keys: &[Vec<u8>],
) -> Option<(Vec<u8>, Vec<u8>)> {
    let found = match_key(st, version, key, restore_keys)?;
    let (arch, _) = live_entry(st, version, &found)?;
    Some((found, arch))
}

/// Selector for a baseline branch job (e.g. `main`)
/// (`Terrane.Cache.Actions.baselineSelector`).
#[must_use]
pub fn baseline_selector(baseline_branch: &[u8]) -> Selector {
    Selector {
        tiers: vec![Tier {
            name: b"baseline".to_vec(),
            priority: 10,
            required_labels: vec![ScopedLabel {
                scope: TrustScope::Origin,
                key: ORIGIN_BRANCH_KEY.to_vec(),
                value: baseline_branch.to_vec(),
            }],
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        }],
        required_local: Vec::new(),
        freshness: FreshnessMode::Monotonic,
        local_floor_seq: 0,
    }
}

/// Selector for a PR / feature branch job falling back on miss to
/// `baseline_branch` (`Terrane.Cache.Actions.prSelector`).
#[must_use]
pub fn pr_selector(pr_branch: &[u8], baseline_branch: &[u8]) -> Selector {
    Selector {
        tiers: vec![
            Tier {
                name: b"pr-branch".to_vec(),
                priority: 20,
                required_labels: vec![ScopedLabel {
                    scope: TrustScope::Origin,
                    key: ORIGIN_BRANCH_KEY.to_vec(),
                    value: pr_branch.to_vec(),
                }],
                allow_fallback_on_miss: true,
                allow_fallback_on_recall: false,
            },
            Tier {
                name: b"baseline".to_vec(),
                priority: 10,
                required_labels: vec![ScopedLabel {
                    scope: TrustScope::Origin,
                    key: ORIGIN_BRANCH_KEY.to_vec(),
                    value: baseline_branch.to_vec(),
                }],
                allow_fallback_on_miss: false,
                allow_fallback_on_recall: false,
            },
        ],
        required_local: Vec::new(),
        freshness: FreshnessMode::Monotonic,
        local_floor_seq: 0,
    }
}

/// Returns whether variant `v` carries issuer-signed
/// `origin.branch = baseline_branch` (`Terrane.Cache.Actions.isBaselineVariant`).
#[must_use]
pub fn is_baseline_variant(baseline_branch: &[u8], v: &Variant) -> bool {
    let target = ScopedLabel {
        scope: TrustScope::Origin,
        key: ORIGIN_BRANCH_KEY.to_vec(),
        value: baseline_branch.to_vec(),
    };
    v.labels.contains(&target)
}

/// Evaluates [`plan_compaction_retention`] under Actions' compaction retention
/// policy (`Terrane.Cache.Actions.actionsRetentionPolicy`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn plan_actions_retention<S>(
    ret: NsRetention,
    size_of: &S,
    baseline_branch: Option<&[u8]>,
    recalls: &RecallSet,
    touches: &[AccessTouch],
    now: u64,
    variants: &[Variant],
) -> RetentionPlan
where
    S: Fn(&Variant) -> u64,
{
    let by_ns = |ns: &[u8]| {
        if ns == ACTIONS_NAMESPACE {
            ret
        } else {
            NsRetention::default()
        }
    };
    let ns_rank = |ns: &[u8]| u64::from(ns != ACTIONS_NAMESPACE);
    let eff_size = |v: &Variant| {
        if v.kind == EntryKind::Tombstone {
            0
        } else {
            size_of(v)
        }
    };
    let protected = |_live: &[Variant], _v: &Variant| false;
    let prio = |v: &Variant| match baseline_branch {
        None => 0,
        Some(b) => u64::from(is_baseline_variant(b, v)),
    };

    let pol = RetentionPolicy {
        by_ns: &by_ns,
        ns_rank: &ns_rank,
        size_of: &eff_size,
        protected_by_live: &protected,
        eviction_priority: &prio,
    };
    plan_compaction_retention(&pol, recalls, touches, now, variants)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esc_nul_and_actions_key_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let ver = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let raw_key = b"Linux/Cargo%25\x00v1";
        let encoded = actions_key(ver, raw_key);
        assert!(!encoded.contains(&0x00));
        assert_eq!(
            decode_actions_key(&encoded),
            Some((ver.to_vec(), normalize_key(raw_key)))
        );
        assert!(unesc_nul(b"bad%2f").is_none());
        assert!(unesc_nul(b"raw/slash").is_none());
        Ok(())
    }

    #[test]
    fn commit_lookup_restore_and_evict_stage_wal() -> Result<(), Box<dyn std::error::Error>> {
        let ver = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let st = CatalogState::empty();
        let st = commit(ver, b"Linux-v1", b"arch1", 10, &st, GENESIS_HASH, &[])?;
        let st = commit(ver, b"Linux-v2", b"arch2", 20, &st, GENESIS_HASH, &[])?;
        assert_eq!(st.batch.entries.len(), 2);
        assert!(decode_actions_meta(&st.batch.entries[0].metadata).is_some());

        assert_eq!(
            lookup(&st, ver, b"linux-v1", &[]),
            Some((b"linux-v1".to_vec(), b"arch1".to_vec()))
        );
        assert_eq!(
            lookup(&st, ver, b"linux-v3", &[b"Linux-".to_vec()]),
            Some((b"linux-v2".to_vec(), b"arch2".to_vec()))
        );

        let st = evict(ver, b"Linux-v2", &st, 30)?;
        assert_eq!(st.batch.entries.len(), 3);
        assert_eq!(st.batch.entries[2].kind, EntryKind::Tombstone);
        assert_eq!(
            lookup(&st, ver, b"linux-v3", &[b"Linux-".to_vec()]),
            Some((b"linux-v1".to_vec(), b"arch1".to_vec()))
        );
        Ok(())
    }

    #[test]
    fn upload_deduplicates_overwrites_and_rejects_duplicate_or_oversized_block_list()
    -> Result<(), Box<dyn std::error::Error>> {
        let ver = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let st = CatalogState::empty();
        let mut upload = reserve(&st, ver, b"k1")?;

        // Overwriting the same block_id must replace the prior entry rather than leaking it.
        upload.stage_block_in_place(b"b1".to_vec(), b"old-data-12345".to_vec());
        upload.stage_block_in_place(b"b1".to_vec(), b"new1".to_vec());
        upload.stage_block_in_place(b"b2".to_vec(), b"part2".to_vec());
        assert_eq!(upload.blocks.len(), 2);
        assert_eq!(
            upload.assemble(&[b"b1".to_vec(), b"b2".to_vec()]),
            Some(b"new1part2".to_vec())
        );

        // Duplicate block_id in BlockList (OOM amplification vector) must be rejected.
        assert_eq!(upload.assemble(&[b"b1".to_vec(), b"b1".to_vec()]), None);
        assert_eq!(
            upload.commit_blocks_sized(&[b"b1".to_vec(), b"b1".to_vec()], 8),
            None
        );

        // Exceeding max_bytes must be rejected before allocating.
        assert_eq!(
            upload.assemble_bounded(&[b"b1".to_vec(), b"b2".to_vec()], 8),
            None
        );
        assert_eq!(
            upload.assemble_bounded(&[b"b1".to_vec(), b"b2".to_vec()], 9),
            Some(b"new1part2".to_vec())
        );
        assert_eq!(
            upload.commit_blocks_sized_bounded(&[b"b1".to_vec(), b"b2".to_vec()], 9, 8),
            None
        );
        assert!(
            upload
                .commit_blocks_sized_bounded(&[b"b1".to_vec(), b"b2".to_vec()], 9, 9)
                .is_some()
        );
        Ok(())
    }
}
