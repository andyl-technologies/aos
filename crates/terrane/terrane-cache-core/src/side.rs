//! The retention side file `.terrane/used` (`Terrane.Cache.Retention.Side`).
//!
//! # On-disk format
//!
//! Each line encodes one carried written time (`c`) or last-used mark (`u`),
//! separated by single ASCII spaces (`0x20`) and terminated by `\n` (`0x0A`):
//!
//! ```text
//! c 1700000000 cas/sha256/2cf24d...
//! u 1700003600 cas/sha256/2cf24d...
//! ```
//!
//! Rows are kept in ascending path order with a path's `c` row before its `u`
//! row. [`side_of`] returns `Some(vec![])` when `.terrane/used` is absent, and
//! **fails closed** (`None`) whenever `.terrane/used` is present but corrupt or
//! unreadable so retention never treats every entry's timestamp as `0`.

use std::collections::BTreeMap;

use terrane_core::tree::Node;

use crate::layout::{CacheContents, lines, set_entry, unlines};

/// Top-level side-file directory name (`.terrane`).
pub const SIDE_DIR: &[u8] = b".terrane";

/// Side-file entry name inside `.terrane/` (`used`).
pub const USED_FILE: &[u8] = b"used";

/// A raw cache entry path (sequence of component byte vectors).
pub type EntryPath = Vec<Vec<u8>>;

/// One row of `.terrane/used` (`Terrane.Cache.Retention.Row`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Row {
    /// `true` for a carried written time (`c`), `false` for a last-used mark (`u`).
    pub carried: bool,
    /// The cache entry's path inside the tree.
    pub path: EntryPath,
    /// Timestamp in seconds since the Unix epoch.
    pub time: u64,
}

/// Ordered rows of `.terrane/used` (`Terrane.Cache.Retention.Side`).
pub type Side = Vec<Row>;

/// Returns the maximum recorded timestamp for `(carried, entry)`, or `0` if
/// absent (`Terrane.Cache.Retention.timeOf`).
#[must_use]
pub fn time_of(carried: bool, side: &[Row], entry: &[Vec<u8>]) -> u64 {
    side.iter()
        .filter(|row| row.carried == carried && row.path.as_slice() == entry)
        .map(|row| row.time)
        .max()
        .unwrap_or(0)
}

/// Returns when `entry` was last recorded as used, or `0` if never marked
/// (`Terrane.Cache.Retention.usedAt`).
#[must_use]
pub fn used_at(side: &[Row], entry: &[Vec<u8>]) -> u64 {
    time_of(false, side, entry)
}

/// Canonical map key ordering: ascending `path`, with carried (`c`, `!carried == false`)
/// strictly before last-used (`u`, `!carried == true`).
fn merge_into(
    map: &mut BTreeMap<(EntryPath, bool), u64>,
    carried: bool,
    path: EntryPath,
    time: u64,
) {
    map.entry((path, !carried))
        .and_modify(|existing| *existing = (*existing).max(time))
        .or_insert(time);
}

fn map_to_side(map: BTreeMap<(EntryPath, bool), u64>) -> Side {
    map.into_iter()
        .map(|((path, is_used), time)| Row {
            carried: !is_used,
            path,
            time,
        })
        .collect()
}

/// Inserts or updates one row while preserving canonical ordering and keeping
/// the maximum timestamp on duplicate `(carried, path)` keys
/// (`Terrane.Cache.Retention.put`).
#[must_use]
pub fn put(carried: bool, path: EntryPath, time: u64, side: &[Row]) -> Side {
    let mut merged: BTreeMap<(EntryPath, bool), u64> = BTreeMap::new();
    for row in side {
        merge_into(&mut merged, row.carried, row.path.clone(), row.time);
    }
    merge_into(&mut merged, carried, path, time);
    map_to_side(merged)
}

/// Merges a batch of `(path, timestamp)` use marks into `side` in
/// `O((|side| + |batch|) log (|side| + |batch|))` time
/// (`Terrane.Cache.Retention.record`).
#[must_use]
pub fn record(side: &[Row], batch: &[(EntryPath, u64)]) -> Side {
    let mut merged: BTreeMap<(EntryPath, bool), u64> = BTreeMap::new();
    for row in side {
        merge_into(&mut merged, row.carried, row.path.clone(), row.time);
    }
    for (path, time) in batch {
        merge_into(&mut merged, false, path.clone(), *time);
    }
    map_to_side(merged)
}

/// Returns an entry's written time: history's `added(entry)` when present,
/// otherwise its carried time in `side` (`Terrane.Cache.Retention.stamp`).
#[must_use]
pub fn stamp<F>(side: &[Row], added: &F, entry: &[Vec<u8>]) -> u64
where
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    match added(entry) {
        Some(time) => time,
        None => time_of(true, side, entry),
    }
}

/// Returns when `entry` was last seen: `max(stamp, used_at)`
/// (`Terrane.Cache.Retention.seen`).
#[must_use]
pub fn seen<F>(side: &[Row], added: &F, entry: &[Vec<u8>]) -> u64
where
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    stamp(side, added, entry).max(used_at(side, entry))
}

/// Returns whether `entry` was last seen strictly more than `age` seconds
/// before `now` (`seen + age < now`) (`Terrane.Cache.Retention.expired`).
#[must_use]
pub fn expired<F>(age: u64, now: u64, side: &[Row], added: &F, entry: &[Vec<u8>]) -> bool
where
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    u128::from(seen(side, added, entry)) + u128::from(age) < u128::from(now)
}

/// Builds the squashed side file for a parentless retention commit containing
/// each survivor's carried written time (`c`) and last-used time (`u`) in
/// `O((|side| + |survivors|) log (|side| + |survivors|))` time
/// (`Terrane.Cache.Retention.squash`).
#[must_use]
pub fn squash<F>(side: &[Row], added: &F, survivors: &[EntryPath]) -> Side
where
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    let mut index: BTreeMap<(&[Vec<u8>], bool), u64> = BTreeMap::new();
    for row in side {
        index
            .entry((row.path.as_slice(), !row.carried))
            .and_modify(|existing| *existing = (*existing).max(row.time))
            .or_insert(row.time);
    }

    let mut merged: BTreeMap<(EntryPath, bool), u64> = BTreeMap::new();
    for entry in survivors {
        let written = match added(entry) {
            Some(time) => time,
            None => index.get(&(entry.as_slice(), false)).copied().unwrap_or(0),
        };
        let used = index.get(&(entry.as_slice(), true)).copied().unwrap_or(0);
        merge_into(&mut merged, true, entry.clone(), written);
        merge_into(&mut merged, false, entry.clone(), used);
    }

    map_to_side(merged)
}

/// Parses a canonical unsigned decimal integer matching `Terrane.Wire.parseDecimal`.
fn parse_canonical_decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || (bytes[0] == b'0' && bytes.len() != 1) {
        return None;
    }
    let mut value = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(value)
}

/// Encodes one side-file row without a trailing line feed
/// (`Terrane.Cache.Retention.encodeRow`).
#[must_use]
pub fn encode_row(row: &Row) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(if row.carried { b'c' } else { b'u' });
    out.push(b' ');
    out.extend_from_slice(row.time.to_string().as_bytes());
    out.push(b' ');
    for (idx, part) in row.path.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(part);
    }
    out
}

/// Encodes a complete `.terrane/used` side file
/// (`Terrane.Cache.Retention.encodeSide`).
#[must_use]
pub fn encode_side(side: &[Row]) -> Vec<u8> {
    let encoded: Vec<Vec<u8>> = side.iter().map(encode_row).collect();
    unlines(&encoded)
}

/// Decodes one `.terrane/used` line (`Terrane.Cache.Retention.decodeRow`).
///
/// Refuses unknown kinds, a missing first or second `0x20` space separator,
/// non-canonical decimal timestamps, empty paths, and empty path components
/// (such as leading, trailing, or doubled `/`).
#[must_use]
pub fn decode_row(line: &[u8]) -> Option<Row> {
    if line.len() < 2 {
        return None;
    }
    let kind = line[0];
    if line[1] != b' ' || (kind != b'c' && kind != b'u') {
        return None;
    }
    let rest = &line[2..];
    let space_pos = rest.iter().position(|&b| b == b' ')?;
    let time_bytes = &rest[..space_pos];
    let path_bytes = &rest[space_pos + 1..];
    if path_bytes.is_empty() {
        return None;
    }

    let parts: Vec<Vec<u8>> = path_bytes.split(|&b| b == b'/').map(Vec::from).collect();
    if parts.iter().any(Vec::is_empty) {
        return None;
    }

    let time = parse_canonical_decimal(time_bytes)?;
    Some(Row {
        carried: kind == b'c',
        path: parts,
        time,
    })
}

/// Decodes the raw bytes of `.terrane/used`, failing closed (`None`) if any
/// line is malformed (`Terrane.Cache.Retention.decodeSide`).
#[must_use]
pub fn decode_side(bytes: &[u8]) -> Option<Side> {
    let mut rows = Vec::new();
    for line in lines(bytes) {
        rows.push(decode_row(&line)?);
    }
    Some(rows)
}

/// Reads and decodes `.terrane/used` from `tree`
/// (`Terrane.Cache.Retention.sideOf`).
///
/// - When `.terrane/used` is absent, returns `Some(vec![])` (a fresh cache).
/// - When `.terrane/used` is present, its bytes must be readable and decode
///   cleanly; any unreadable content, corrupt line, or non-file node returns
///   `None` so callers fail closed.
#[must_use]
pub fn side_of<C: CacheContents + ?Sized>(contents: &C, tree: &Node) -> Option<Side> {
    match tree.lookup(&[SIDE_DIR, USED_FILE]) {
        None => Some(Vec::new()),
        Some(Node::File { content, .. }) => contents.read(content).and_then(|b| decode_side(&b)),
        Some(_) => None,
    }
}

/// Returns `tree` with `.terrane/used` replaced by the encoded `side`
/// (`Terrane.Cache.Retention.setSide`).
#[must_use]
pub fn set_side<C: CacheContents + ?Sized>(contents: &mut C, tree: &Node, side: &[Row]) -> Node {
    let bytes = encode_side(side);
    let file_node = contents.file(&bytes);
    set_entry(tree, SIDE_DIR, USED_FILE, file_node)
}

/// Records a batch of use marks into `tree`'s `.terrane/used`, failing closed
/// (`None`) if an existing side file is corrupt
/// (`Terrane.Cache.Retention.recordUse`).
#[must_use]
pub fn record_use<C: CacheContents + ?Sized>(
    contents: &mut C,
    tree: &Node,
    batch: &[(EntryPath, u64)],
) -> Option<Node> {
    let side = side_of(contents, tree)?;
    let updated = record(&side, batch);
    Some(set_side(contents, tree, &updated))
}

/// Returns whether `path` can be losslessly written on one line of
/// `.terrane/used` (`Terrane.Cache.Retention.cleanPath`).
#[must_use]
pub fn clean_path(path: &[Vec<u8>]) -> bool {
    !path.is_empty()
        && path
            .iter()
            .all(|name| !name.is_empty() && !name.contains(&b'/') && !name.contains(&b'\n'))
}

/// Replaces `.terrane/used` in `tree` with squashed survivor rows, filtering
/// out any non-clean paths (`Terrane.Cache.Retention.squashTree`).
#[must_use]
pub fn squash_tree<C, F>(
    contents: &mut C,
    side: &[Row],
    added: &F,
    survivors: &[EntryPath],
    tree: &Node,
) -> Node
where
    C: CacheContents + ?Sized,
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    let clean_survivors: Vec<EntryPath> = survivors
        .iter()
        .filter(|path| clean_path(path))
        .cloned()
        .collect();
    let squashed = squash(side, added, &clean_survivors);
    set_side(contents, tree, &squashed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::InMemoryContents;

    #[test]
    fn decode_row_strictly_requires_second_space_and_nonempty_components() {
        assert_eq!(decode_row(b"u 12345"), None);
        assert_eq!(decode_row(b"u 12345 "), None);
        assert_eq!(decode_row(b"u 12345 /a"), None);
        assert_eq!(decode_row(b"u 12345 a/"), None);
        assert_eq!(decode_row(b"u 12345 a//b"), None);
        assert_eq!(decode_row(b"x 12345 a/b"), None);
        assert_eq!(decode_row(b"u 01 a/b"), None);

        let valid = Row {
            carried: false,
            path: vec![b"cas".to_vec(), b"sha256".to_vec(), b"abc".to_vec()],
            time: 1_700_000_000,
        };
        assert_eq!(decode_row(&encode_row(&valid)), Some(valid));
    }

    #[test]
    fn corrupt_side_fails_closed() {
        let mut contents = InMemoryContents::new();
        let corrupt = set_entry(
            &Node::empty_dir(),
            SIDE_DIR,
            USED_FILE,
            contents.file(b"u 12345\n"),
        );
        assert_eq!(side_of(&contents, &corrupt), None);
        assert_eq!(record_use(&mut contents, &corrupt, &[]), None);
    }
}
