//! Stateless Prolly directory shaping and production boundary rule
//! (`Terrane.Prolly`, `Terrane.Format.TreeId`).
//!
//! Each directory level partitions ordered items into nodes of at most `limit`
//! items (`limit >= 2`). While `level < natural_levels`, an item also closes
//! its node when the boundary predicate returns `true`. Levels stack using the
//! last name of each child node until a single root node remains.

use thiserror::Error;

/// Production maximum number of items per Prolly tree node.
pub const PRODUCTION_LIMIT: usize = 1024;

/// Production number of levels (0..8) that honor natural cuts.
pub const PRODUCTION_NATURAL_LEVELS: usize = 8;

/// Domain string for the production Prolly boundary hash (without trailing NUL).
pub const BOUNDARY_DOMAIN: &[u8] = b"terrane-boundary-v1";

/// Production boundary threshold: `2^32 / 64 = 67_108_864` (1-in-64 fanout).
pub const PRODUCTION_BOUNDARY_THRESHOLD: u32 = 1 << 26;

/// One level of a Prolly shape: an ordered list of nodes, each holding its item names.
pub type Level = Vec<Vec<Vec<u8>>>;

/// Full Prolly tree shape: levels ordered from level 0 (leaves) to the single-node root.
pub type Shape = Vec<Level>;

/// Error returned when constructing a [`ProllyProfile`] or calling [`cut`] with an invalid limit.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProllyError {
    /// Node item limit was smaller than 2, which prevents forced-cut level reduction.
    #[error("invalid Prolly node limit {limit}: must be at least 2")]
    InvalidLimit {
        /// The rejected limit value.
        limit: usize,
    },
}

/// Production Prolly natural-boundary predicate (`Terrane.Format.Node.boundary`).
///
/// Computes `u32le(BLAKE3-256("terrane-boundary-v1\0" || [level as u8] || name)[0..4]) < 2^32 / 64`.
#[must_use]
pub fn production_boundary(level: usize, name: &[u8]) -> bool {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BOUNDARY_DOMAIN);
    hasher.update(&[0x00, (level & 0xFF) as u8]);
    hasher.update(name);
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    word < PRODUCTION_BOUNDARY_THRESHOLD
}

/// Cuts one level's items into non-empty nodes of at most `limit` items (`Terrane.Prolly.cut`).
///
/// An item ends the current node if `ends(&item)` returns `true` or adding the
/// item reaches `limit`.
///
/// # Errors
///
/// Returns [`ProllyError::InvalidLimit`] if `limit < 2`.
pub fn cut<T, F>(limit: usize, ends: F, items: Vec<T>) -> Result<Vec<Vec<T>>, ProllyError>
where
    F: FnMut(&T) -> bool,
{
    if limit < 2 {
        return Err(ProllyError::InvalidLimit { limit });
    }
    Ok(cut_unchecked(limit, ends, items))
}

fn cut_unchecked<T, F>(limit: usize, mut ends: F, items: Vec<T>) -> Vec<Vec<T>>
where
    F: FnMut(&T) -> bool,
{
    let mut nodes = Vec::new();
    let mut pending = Vec::new();

    for item in items {
        let should_cut = ends(&item) || pending.len() + 1 >= limit;
        pending.push(item);
        if should_cut {
            nodes.push(std::mem::take(&mut pending));
        }
    }

    if !pending.is_empty() {
        nodes.push(pending);
    }

    nodes
}

/// Validated Prolly tree shaping parameters (`Terrane.Prolly.Profile`).
#[derive(Debug, Clone)]
pub struct ProllyProfile<F> {
    limit: usize,
    natural_levels: usize,
    boundary: F,
}

impl<F> ProllyProfile<F>
where
    F: Fn(usize, &[u8]) -> bool,
{
    /// Constructs a validated Prolly profile enforcing `limit >= 2`.
    ///
    /// # Errors
    ///
    /// Returns [`ProllyError::InvalidLimit`] if `limit < 2`.
    pub fn new(limit: usize, natural_levels: usize, boundary: F) -> Result<Self, ProllyError> {
        if limit < 2 {
            return Err(ProllyError::InvalidLimit { limit });
        }
        Ok(Self {
            limit,
            natural_levels,
            boundary,
        })
    }

    /// Returns the maximum items per node (`>= 2`).
    #[must_use]
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// Returns the number of levels (from 0) that honor natural cuts.
    #[must_use]
    pub const fn natural_levels(&self) -> usize {
        self.natural_levels
    }

    /// Returns whether `name` triggers a natural cut at `level` (`Terrane.Prolly.Profile.ends`).
    #[must_use]
    pub fn ends(&self, level: usize, name: &[u8]) -> bool {
        level < self.natural_levels && (self.boundary)(level, name)
    }

    /// Builds the full stacked Prolly shape from ordered entry names (`Terrane.Prolly.build`).
    ///
    /// An empty directory produces `vec![vec![vec![]]]` (one level containing one empty node).
    #[must_use]
    pub fn build(&self, names: Vec<Vec<u8>>) -> Shape {
        let leaves = if names.is_empty() {
            vec![Vec::new()]
        } else {
            cut_unchecked(self.limit, |name| self.ends(0, name), names)
        };

        let mut levels = Vec::new();
        let mut current = leaves;
        let mut level = 0usize;

        loop {
            if current.len() <= 1 {
                levels.push(current);
                break;
            }

            let next_names: Vec<Vec<u8>> = current
                .iter()
                .map(|node| node.last().cloned().unwrap_or_default())
                .collect();
            levels.push(current);
            level += 1;
            current = cut_unchecked(self.limit, |name| self.ends(level, name), next_names);
        }

        levels
    }
}

impl ProllyProfile<fn(usize, &[u8]) -> bool> {
    /// Returns the canonical production Prolly profile (`limit = 1024`, `natural_levels = 8`,
    /// [`production_boundary`]).
    #[must_use]
    pub fn production() -> Self {
        Self {
            limit: PRODUCTION_LIMIT,
            natural_levels: PRODUCTION_NATURAL_LEVELS,
            boundary: production_boundary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_minimum_limit_of_two() {
        assert_eq!(
            ProllyProfile::new(1, 0, |_, _| false).err(),
            Some(ProllyError::InvalidLimit { limit: 1 })
        );
        assert_eq!(
            cut(0, |_: &u8| false, vec![1, 2]),
            Err(ProllyError::InvalidLimit { limit: 0 })
        );
    }

    #[test]
    fn empty_directory_shape() {
        let profile = ProllyProfile::production();
        assert_eq!(profile.build(Vec::new()), vec![vec![Vec::<Vec<u8>>::new()]]);
    }
}
