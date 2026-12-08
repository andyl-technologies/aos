//! GitHub Actions Cache v2 surface, prefix-free key path encoding, restore-key
//! ordering, block-addressed upload staging, and retention
//! (`Terrane.Cache.Actions.{Key,Order}`, `Terrane.Cache.Actions`,
//! `Terrane.Cache.Retention.Actions`).
//!
//! # Tree layout
//!
//! ```text
//! <version>/<piece_1>/.../<piece_k>.    one saved cache archive
//! ```
//!
//! Keys are case-folded across ASCII `A`-`Z` ([`normalize_key`]), escaped
//! (`/`, `%`, NUL, `.`, `\n` -> `%2f`, `%25`, `%00`, `%2e`, `%0a`), and split
//! into 200-byte pieces with a trailing `.` on the final piece so no key's path
//! is ever a prefix of another key's path.

use std::collections::BTreeMap;

use terrane_cache_core::layout::{
    CacheContents, dir_at, file_at, files_metadata, place, unplace, valid_hash,
};
use terrane_cache_core::retention::{Forgets, retain};
use terrane_cache_core::side::{EntryPath, Side, expired, side_of, squash_tree, stamp};
use terrane_core::tree::Node;
use thiserror::Error;

/// Number of escaped bytes per non-final path component (`Terrane.Cache.Actions.pieceSize`).
pub const PIECE_SIZE: usize = 200;

/// Maximum unescaped cache key length in bytes.
pub const MAX_KEY_LEN: usize = 512;

/// Maximum path depth below `<version>/` for any valid key (`Terrane.Cache.Actions.maxNames`).
pub const MAX_NAMES: usize = 8;

/// Namespace wrapper for GitHub Actions key normalization and path codecs
/// (`Terrane.Cache.Actions.Key`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ActionsKey;

impl ActionsKey {
    /// Normalizes a key by lowercasing ASCII `A`-`Z`.
    #[must_use]
    pub fn normalize_key(key: &[u8]) -> Vec<u8> {
        normalize_key(key)
    }

    /// Validates a key (`1..=512` bytes, no `,`).
    #[must_use]
    pub fn valid_key(key: &[u8]) -> bool {
        valid_key(key)
    }

    /// Computes the prefix-free path components below `<version>/`.
    #[must_use]
    pub fn key_path(key: &[u8]) -> EntryPath {
        key_path(key)
    }

    /// Recovers a key from its path components below `<version>/`.
    #[must_use]
    pub fn decode_key(path: &[Vec<u8>]) -> Option<Vec<u8>> {
        decode_key(path)
    }

    /// Computes the full entry path `[version, ...key_path(normalize_key(key))]`.
    #[must_use]
    pub fn entry_path(version: &[u8], key: &[u8]) -> EntryPath {
        entry_path(version, key)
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

/// Escapes `/`, `%`, NUL, `.`, and `\n` into lowercase `%xx` sequences
/// (`Terrane.Cache.Actions.escape`).
#[must_use]
pub fn escape(key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len());
    for &b in key {
        match b {
            b'/' => out.extend_from_slice(b"%2f"),
            b'%' => out.extend_from_slice(b"%25"),
            0x00 => out.extend_from_slice(b"%00"),
            b'.' => out.extend_from_slice(b"%2e"),
            b'\n' => out.extend_from_slice(b"%0a"),
            other => out.push(other),
        }
    }
    out
}

/// Strictly unescapes text produced by [`escape`]
/// (`Terrane.Cache.Actions.unescape`).
#[must_use]
pub fn unescape(text: &[u8]) -> Option<Vec<u8>> {
    enum Reading {
        Plain,
        Percent,
        Digit(u8),
    }

    let mut state = Reading::Plain;
    let mut out = Vec::with_capacity(text.len());

    for &b in text {
        match state {
            Reading::Plain => {
                if b == b'%' {
                    state = Reading::Percent;
                } else if matches!(b, b'/' | 0x00 | b'.' | b'\n') {
                    return None;
                } else {
                    out.push(b);
                }
            }
            Reading::Percent => {
                state = Reading::Digit(b);
            }
            Reading::Digit(high) => {
                let decoded = match (high, b) {
                    (b'2', b'f') => b'/',
                    (b'2', b'5') => b'%',
                    (b'0', b'0') => 0x00,
                    (b'2', b'e') => b'.',
                    (b'0', b'a') => b'\n',
                    _ => return None,
                };
                out.push(decoded);
                state = Reading::Plain;
            }
        }
    }

    if matches!(state, Reading::Plain) {
        Some(out)
    } else {
        None
    }
}

/// Splits escaped text into 200-byte pieces, appending `.` to the final piece
/// (`Terrane.Cache.Actions.keyNames`).
#[must_use]
pub fn key_names(mut text: &[u8]) -> EntryPath {
    let mut names = Vec::new();
    while text.len() > PIECE_SIZE {
        names.push(text[..PIECE_SIZE].to_vec());
        text = &text[PIECE_SIZE..];
    }
    let mut last = Vec::with_capacity(text.len() + 1);
    last.extend_from_slice(text);
    last.push(b'.');
    names.push(last);
    names
}

/// Rejoins path pieces into escaped text, stripping the final component's
/// trailing `.` (`Terrane.Cache.Actions.readNames`).
#[must_use]
pub fn read_names(path: &[Vec<u8>]) -> Option<Vec<u8>> {
    let (last, init) = path.split_last()?;
    let trimmed = last.strip_suffix(b".")?;
    let mut out = Vec::new();
    for piece in init {
        out.extend_from_slice(piece);
    }
    out.extend_from_slice(trimmed);
    Some(out)
}

/// Computes the path below `<version>/` for `key` (`Terrane.Cache.Actions.keyPath`).
#[must_use]
pub fn key_path(key: &[u8]) -> EntryPath {
    key_names(&escape(key))
}

/// Recovers a key from its path below `<version>/` (`Terrane.Cache.Actions.decodeKey`).
#[must_use]
pub fn decode_key(path: &[Vec<u8>]) -> Option<Vec<u8>> {
    let escaped = read_names(path)?;
    unescape(&escaped)
}

/// Computes the full canonical tree path `[version, ...key_path(normalize_key(key))]`
/// (`Terrane.Cache.Actions.entryPath`).
#[must_use]
pub fn entry_path(version: &[u8], key: &[u8]) -> EntryPath {
    let normalized = normalize_key(key);
    let mut parts = key_path(&normalized);
    let mut full = Vec::with_capacity(parts.len() + 1);
    full.push(version.to_vec());
    full.append(&mut parts);
    full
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

/// Surface write operation for GitHub Actions Cache (`Terrane.Cache.Actions.Op`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Write-once commit of a completed upload archive under `(version, key)`.
    Commit {
        /// 64-char lowercase hex version digest.
        version: Vec<u8>,
        /// Cache key (normalized via [`normalize_key`] on storage).
        key: Vec<u8>,
        /// Complete archive bytes.
        archive: Vec<u8>,
    },
    /// Evict `(version, key)`.
    Evict {
        /// 64-char lowercase hex version digest.
        version: Vec<u8>,
        /// Cache key (normalized via [`normalize_key`]).
        key: Vec<u8>,
    },
}

/// Reason a GitHub Actions Cache operation was refused
/// (`Terrane.Cache.Actions.Error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ActionsError {
    /// Version was not 64 lowercase hexadecimal digits.
    #[error("invalid cache version")]
    InvalidVersion,

    /// Key was empty, longer than 512 bytes, or contained `,`.
    #[error("invalid cache key")]
    InvalidKey,

    /// An entry for `(version, normalize_key(key))` already exists.
    #[error("cache entry already exists")]
    AlreadyExists,

    /// Target entry to evict does not exist.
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

fn entry_exists<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    version: &[u8],
    normalized_key: &[u8],
) -> bool {
    if !(valid_hash(version)
        && valid_key(normalized_key)
        && normalize_key(normalized_key) == normalized_key)
    {
        return false;
    }
    let path = entry_path(version, normalized_key);
    match tree.lookup(&path) {
        Some(Node::File { content, .. }) => contents.exists(content),
        _ => false,
    }
}

/// Projects one `(version, normalized_key)` entry from `tree`
/// (`Terrane.Cache.Actions.project`).
#[must_use]
pub fn project_entry<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    version: &[u8],
    key: &[u8],
) -> Option<Vec<u8>> {
    if valid_hash(version) && valid_key(key) && normalize_key(key) == key {
        file_at(contents, tree, &entry_path(version, key))
    } else {
        None
    }
}

/// Applies one GitHub Actions Cache write to `tree`
/// (`Terrane.Cache.Actions.apply`).
///
/// # Errors
///
/// Returns [`ActionsError`] on invalid version/key, write-once collision, or
/// missing eviction target.
pub fn apply<C: CacheContents + ?Sized>(
    contents: &mut C,
    op: &Op,
    tree: &Node,
) -> Result<Node, ActionsError> {
    match op {
        Op::Commit {
            version,
            key,
            archive,
        } => {
            if !valid_hash(version) {
                return Err(ActionsError::InvalidVersion);
            }
            if !valid_key(key) {
                return Err(ActionsError::InvalidKey);
            }
            let norm = normalize_key(key);
            if entry_exists(contents, tree, version, &norm) {
                return Err(ActionsError::AlreadyExists);
            }
            let path = entry_path(version, &norm);
            let file_node = contents.file(archive);
            Ok(place(&path, file_node, tree))
        }
        Op::Evict { version, key } => {
            let norm = normalize_key(key);
            if entry_exists(contents, tree, version, &norm) {
                Ok(unplace(&entry_path(version, &norm), tree))
            } else {
                Err(ActionsError::NotFound)
            }
        }
    }
}

/// In-progress Actions Cache v2 block-addressed upload
/// (`Terrane.Cache.Actions.Upload`).
///
/// Blocks may be staged in any order via [`Self::stage_block`] or
/// [`Self::stage_all`] with Azure BlockBlob last-write-wins semantics per
/// `block_id`, then assembled in caller-specified `block_list` order via
/// [`Self::commit_blocks`] or [`Self::commit_blocks_sized`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// The 64-char hex version this upload was reserved under.
    pub version: Vec<u8>,
    /// The cache key this upload was reserved for.
    pub key: Vec<u8>,
    /// Staged blocks keyed by `block_id` for `O(log N)` overwrite with zero leaks.
    blocks: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// Reserves a new block-addressed upload if `version` and `key` are valid and
/// `(version, normalize_key(key))` does not already exist
/// (`Terrane.Cache.Actions.reserve`).
///
/// # Errors
///
/// Returns [`ActionsError::InvalidVersion`], [`ActionsError::InvalidKey`], or
/// [`ActionsError::AlreadyExists`].
pub fn reserve<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    version: &[u8],
    key: &[u8],
) -> Result<Upload, ActionsError> {
    if !valid_hash(version) {
        return Err(ActionsError::InvalidVersion);
    }
    if !valid_key(key) {
        return Err(ActionsError::InvalidKey);
    }
    let norm = normalize_key(key);
    if entry_exists(contents, tree, version, &norm) {
        return Err(ActionsError::AlreadyExists);
    }
    Ok(Upload {
        version: version.to_vec(),
        key: key.to_vec(),
        blocks: BTreeMap::new(),
    })
}

impl Upload {
    /// Stages a block under `block_id` (`comp=block`). Re-staging the same
    /// `block_id` overwrites its previous bytes in `O(log N)` time
    /// (`Terrane.Cache.Actions.Upload.stageBlock`).
    pub fn stage_block(&mut self, block_id: Vec<u8>, data: Vec<u8>) {
        self.blocks.insert(block_id, data);
    }

    /// Stages a sequence of `(block_id, data)` pairs in order
    /// (`Terrane.Cache.Actions.Upload.stageAll`).
    pub fn stage_all(&mut self, staged: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>) {
        for (block_id, data) in staged {
            self.stage_block(block_id, data);
        }
    }

    /// Looks up the latest staged bytes for `block_id`.
    #[must_use]
    pub fn block(&self, block_id: &[u8]) -> Option<&[u8]> {
        self.blocks.get(block_id).map(Vec::as_slice)
    }

    /// Returns the number of distinct staged block IDs.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// Assembles staged blocks in `block_list` order (`comp=blocklist`),
    /// returning `None` if any listed `block_id` was not staged
    /// (`Terrane.Cache.Actions.Upload.assemble`).
    #[must_use]
    pub fn assemble(&self, block_list: &[Vec<u8>]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for block_id in block_list {
            let chunk = self.block(block_id)?;
            out.extend_from_slice(chunk);
        }
        Some(out)
    }

    /// Assembles blocks in `block_list` order and produces the write-once
    /// [`Op::Commit`], or `None` if any listed `block_id` is missing
    /// (`Terrane.Cache.Actions.Upload.commitBlocks`).
    #[must_use]
    pub fn commit_blocks(&self, block_list: &[Vec<u8>]) -> Option<Op> {
        let archive = self.assemble(block_list)?;
        Some(Op::Commit {
            version: self.version.clone(),
            key: self.key.clone(),
            archive,
        })
    }

    /// Assembles blocks in `block_list` order, checks that the total byte
    /// length equals `size`, and produces [`Op::Commit`]
    /// (`Terrane.Cache.Actions.Upload.commitBlocksSized`).
    #[must_use]
    pub fn commit_blocks_sized(&self, block_list: &[Vec<u8>], size: usize) -> Option<Op> {
        let archive = self.assemble(block_list)?;
        if archive.len() == size {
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

/// Enumerates all valid normalized keys stored under `version` without reading
/// full archive payloads (`Terrane.Cache.Actions.keys`).
#[must_use]
pub fn keys<C: CacheContents + ?Sized>(contents: &C, tree: &Node, version: &[u8]) -> Vec<Vec<u8>> {
    if !valid_hash(version) {
        return Vec::new();
    }
    let version_dir = Node::Dir(dir_at(tree, &[version]).to_vec());
    files_metadata(MAX_NAMES, &version_dir)
        .into_iter()
        .filter(|meta| contents.exists(&meta.content))
        .filter_map(|meta| {
            let key = decode_key(&meta.path)?;
            if valid_key(&key) && normalize_key(&key) == key && key_path(&key) == meta.path {
                Some(key)
            } else {
                None
            }
        })
        .collect()
}

/// Selects the matching normalized key for `(version, key, restore_keys)`
/// (`Terrane.Cache.Actions.matchKey`).
#[must_use]
pub fn match_key<C, F>(
    contents: &C,
    tree: &Node,
    stamp_fn: &F,
    version: &[u8],
    key: &[u8],
    restore_keys: &[Vec<u8>],
) -> Option<Vec<u8>>
where
    C: CacheContents + ?Sized,
    F: Fn(&[u8]) -> u64,
{
    let norm = normalize_key(key);
    if entry_exists(contents, tree, version, &norm) {
        return Some(norm);
    }
    let version_keys = keys(contents, tree, version);
    restore(stamp_fn, &version_keys, restore_keys)
}

/// Looks up `(version, key, restore_keys)` case-insensitively, returning
/// `(matched_normalized_key, archive_bytes)` (`Terrane.Cache.Actions.lookup`).
#[must_use]
pub fn lookup<C, F>(
    contents: &C,
    tree: &Node,
    stamp_fn: &F,
    version: &[u8],
    key: &[u8],
    restore_keys: &[Vec<u8>],
) -> Option<(Vec<u8>, Vec<u8>)>
where
    C: CacheContents + ?Sized,
    F: Fn(&[u8]) -> u64,
{
    let found = match_key(contents, tree, stamp_fn, version, key, restore_keys)?;
    let archive = project_entry(contents, tree, version, &found)?;
    Some((found, archive))
}

/// An Actions cache entry subject to retention (`Terrane.Cache.Retention.ActionsEntry`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ActionsEntry {
    /// 64-char hex version hash.
    pub version: Vec<u8>,
    /// Normalized (lowercase ASCII) cache key.
    pub key: Vec<u8>,
}

impl ActionsEntry {
    /// Returns this entry's canonical tree path (`Terrane.Cache.Retention.actionsPath`).
    #[must_use]
    pub fn path(&self) -> EntryPath {
        entry_path(&self.version, &self.key)
    }

    /// Returns the eviction operation that removes this entry.
    #[must_use]
    pub fn delete_op(&self) -> Op {
        Op::Evict {
            version: self.version.clone(),
            key: self.key.clone(),
        }
    }
}

/// Enumerates all Actions cache entries across every top-level version
/// directory (`Terrane.Cache.Retention.actionsEntries`).
#[must_use]
pub fn actions_entries<C: CacheContents + ?Sized>(contents: &C, tree: &Node) -> Vec<ActionsEntry> {
    let mut out = Vec::new();
    for (version, _) in dir_at::<&[u8]>(tree, &[]) {
        for key in keys(contents, tree, version) {
            if normalize_key(&key) == key {
                out.push(ActionsEntry {
                    version: version.clone(),
                    key,
                });
            }
        }
    }
    out
}

/// Computes the stamp function for `version` combining `.terrane/used` and
/// history `added` (`Terrane.Cache.Retention.stampOf`).
pub fn stamp_of<C, F>(contents: &C, tree: &Node, added: &F, version: &[u8], key: &[u8]) -> u64
where
    C: CacheContents + ?Sized,
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    let side = side_of(contents, tree).unwrap_or_default();
    stamp(&side, added, &entry_path(version, key))
}

/// Retention adapter for the GitHub Actions cache surface implementing [`Forgets`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ActionsRetention;

impl<C: CacheContents + ?Sized> Forgets<C> for ActionsRetention {
    type Key = ActionsEntry;
    type Op = Op;
    type Error = ActionsError;

    fn delete_op(&self, key: &Self::Key) -> Self::Op {
        key.delete_op()
    }

    fn rank(&self, _contents: &C, _tree: &Node, _key: &Self::Key) -> usize {
        0
    }

    fn candidates(&self, contents: &C, tree: &Node) -> Vec<Self::Key> {
        actions_entries(contents, tree)
    }

    fn entry_path(&self, key: &Self::Key) -> EntryPath {
        key.path()
    }

    fn apply(&self, contents: &mut C, op: Self::Op, tree: &Node) -> Result<Node, Self::Error> {
        apply(contents, &op, tree)
    }
}

/// Sweeps expired Actions cache entries (`Terrane.Cache.Retention.actionsRetain`).
pub fn actions_retain<C, F>(
    contents: &mut C,
    age: u64,
    now: u64,
    side: &Side,
    added: &F,
    tree: &Node,
) -> (Vec<ActionsEntry>, Node)
where
    C: CacheContents + ?Sized,
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    let candidates = actions_entries(contents, tree);
    retain(
        |op, current| apply(contents, &op, current),
        ActionsEntry::delete_op,
        |entry| expired(age, now, side, added, &entry.path()),
        &candidates,
        tree,
    )
}

/// Runs a complete Actions cache retention commit, failing closed (`None`) if
/// `.terrane/used` is corrupt (`Terrane.Cache.Retention.actionsCommit`).
pub fn actions_commit<C, F>(
    contents: &mut C,
    age: u64,
    now: u64,
    added: &F,
    tree: &Node,
) -> Option<(Vec<ActionsEntry>, Node)>
where
    C: CacheContents + ?Sized,
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    let side = side_of(contents, tree)?;
    let (removed, swept) = actions_retain(contents, age, now, &side, added, tree);
    let survivor_paths: Vec<EntryPath> = actions_entries(contents, &swept)
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    let published = squash_tree(contents, &side, added, &survivor_paths, &swept);
    Some((removed, published))
}
