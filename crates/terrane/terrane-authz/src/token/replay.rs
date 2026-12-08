//! Proof freshness checking and monotonic replay protection
//! (`Terrane.Format.Token.Replay`).
//!
//! Tracks a monotonic high-water clock (`max_seen_now`) so backward wall-clock
//! jumps can never reopen expired windows or prematurely evict live nonces, and
//! enforces a bounded cardinality cap that fails closed once saturated.

use std::collections::{BTreeMap, BTreeSet};

/// Clock-skew bound in seconds (`Terrane.Format.Token.skew`).
pub const SKEW_SECONDS: u64 = 300;

/// Default maximum live entries retained by [`ReplayCache`] before failing closed.
pub const DEFAULT_MAX_REPLAY_ENTRIES: usize = 65_536;

/// Returns whether `timestamp` is within [`SKEW_SECONDS`] of `now`, evaluated
/// without integer overflow (`Terrane.Format.Token.fresh`).
#[must_use]
pub const fn fresh(now: u64, timestamp: u64) -> bool {
    now.abs_diff(timestamp) <= SKEW_SECONDS
}

/// Returns whether a remembered entry with `entry_ts` is still live at `now`
/// (`now <= entry_ts + SKEW_SECONDS`), evaluated without overflow.
#[must_use]
const fn entry_live(now: u64, entry_ts: u64) -> bool {
    now.saturating_sub(SKEW_SECONDS) <= entry_ts
}

/// Hardened replay cache (`Terrane.Format.Token.Replay`).
///
/// Tracks a monotonic high-water clock (`max_seen_now`) so backward wall-clock
/// steps (e.g., NTP adjustments) can never prematurely evict live nonces or
/// reopen expired windows, and enforces a bounded cardinality cap that fails
/// closed when full.
///
/// Backed by a nonce map and a timestamp-ordered expiry index so `accepts`,
/// `record`, and amortized `prune` each run in O(log N) time without linear
/// vector shifts or full-index rebuilds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayCache {
    /// Nonce -> `(timestamp, insertion_seq)` for O(log N) lookup.
    by_nonce: BTreeMap<Vec<u8>, (u64, u64)>,
    /// Ordered `(timestamp, insertion_seq, nonce)` expiry queue for O(k log N)
    /// pruning of only expired entries from the front.
    expiry_index: BTreeSet<(u64, u64, Vec<u8>)>,
    /// Monotonic insertion sequence for deterministic newest-first ordering.
    next_seq: u64,
    /// Monotonic high-water clock observed so far.
    max_seen_now: u64,
    /// Maximum number of live entries permitted before failing closed.
    max_entries: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::empty()
    }
}

impl ReplayCache {
    /// Creates an empty replay cache with [`DEFAULT_MAX_REPLAY_ENTRIES`] capacity.
    #[must_use]
    pub fn empty() -> Self {
        Self::with_capacity(DEFAULT_MAX_REPLAY_ENTRIES)
    }

    /// Creates an empty replay cache with a custom maximum live entry cap.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            by_nonce: BTreeMap::new(),
            expiry_index: BTreeSet::new(),
            next_seq: 0,
            max_seen_now: 0,
            max_entries,
        }
    }

    /// Creates a replay cache pre-populated with `seen` entries (newest first).
    #[must_use]
    pub fn from_seen(seen: Vec<(Vec<u8>, u64)>) -> Self {
        let cap = DEFAULT_MAX_REPLAY_ENTRIES.max(seen.len());
        let mut cache = Self::with_capacity(cap);
        for (nonce, ts) in seen.into_iter().rev() {
            cache.insert_entry(nonce, ts);
        }
        cache
    }

    fn insert_entry(&mut self, nonce: Vec<u8>, timestamp: u64) {
        let effective_ts = if let Some((old_ts, old_seq)) = self.by_nonce.remove(&nonce) {
            self.expiry_index.remove(&(old_ts, old_seq, nonce.clone()));
            old_ts.max(timestamp)
        } else {
            timestamp
        };

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.by_nonce.insert(nonce.clone(), (effective_ts, seq));
        self.expiry_index.insert((effective_ts, seq, nonce));
    }

    /// Returns the number of entries currently stored in the cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_nonce.len()
    }

    /// Returns whether no entries are currently stored in the cache.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_nonce.is_empty()
    }

    /// Returns the remembered `(nonce, timestamp)` entries, newest first.
    #[must_use]
    pub fn seen(&self) -> Vec<(Vec<u8>, u64)> {
        let mut ordered: Vec<(u64, &Vec<u8>, u64)> = self
            .by_nonce
            .iter()
            .map(|(nonce, &(ts, seq))| (seq, nonce, ts))
            .collect();
        ordered.sort_by_key(|a| std::cmp::Reverse(a.0));
        ordered
            .into_iter()
            .map(|(_, nonce, ts)| (nonce.clone(), ts))
            .collect()
    }

    /// Alias for [`Self::seen`], returning remembered `(nonce, timestamp)`
    /// entries in newest-first order.
    #[must_use]
    pub fn entries(&self) -> Vec<(Vec<u8>, u64)> {
        self.seen()
    }

    /// Returns the monotonic high-water clock observed by this cache.
    #[must_use]
    pub const fn max_seen_now(&self) -> u64 {
        self.max_seen_now
    }

    /// Returns the configured maximum entry capacity.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Advances the high-water clock to `max(max_seen_now, now)` and drops
    /// entries older than the freshness window (`Terrane.Format.Token.Replay.prune`).
    ///
    /// Runs in O(k log N) where `k` is the number of expired entries.
    pub fn prune(&mut self, now: u64) {
        self.max_seen_now = self.max_seen_now.max(now);
        let effective_now = self.max_seen_now;

        while let Some(&(ts, _, _)) = self.expiry_index.first() {
            if entry_live(effective_now, ts) {
                break;
            }
            let Some((expired_ts, expired_seq, nonce)) = self.expiry_index.pop_first() else {
                break;
            };
            if self.by_nonce.get(&nonce) == Some(&(expired_ts, expired_seq)) {
                self.by_nonce.remove(&nonce);
            }
        }
    }

    /// Returns whether `(timestamp, nonce)` may be accepted at `now`
    /// (`Terrane.Format.Token.Replay.accepts`), failing closed if the live
    /// cache has reached `max_entries`.
    #[must_use]
    pub fn accepts(&self, now: u64, timestamp: u64, nonce: &[u8]) -> bool {
        let effective_now = self.max_seen_now.max(now);
        if !fresh(effective_now, timestamp) {
            return false;
        }

        if self
            .by_nonce
            .get(nonce)
            .is_some_and(|&(ts, _)| entry_live(effective_now, ts))
        {
            return false;
        }

        if self.by_nonce.len() >= self.max_entries {
            let needed_evictions = self.by_nonce.len() - self.max_entries + 1;
            let mut expired = 0usize;
            for &(ts, _, _) in &self.expiry_index {
                if entry_live(effective_now, ts) {
                    break;
                }
                expired += 1;
                if expired >= needed_evictions {
                    return true;
                }
            }
            return false;
        }

        true
    }

    /// Records an accepted `(nonce, timestamp)` at `now`, advancing the
    /// high-water clock and pruning expired entries
    /// (`Terrane.Format.Token.Replay.record`).
    ///
    /// Returns `false` without mutating entries if the cache is already at
    /// `max_entries` after pruning (fail-closed cardinality bound).
    pub fn record(&mut self, now: u64, timestamp: u64, nonce: Vec<u8>) -> bool {
        self.prune(now);
        if self.by_nonce.len() >= self.max_entries {
            return false;
        }
        self.insert_entry(nonce, timestamp);
        true
    }

    /// Returns a new [`ReplayCache`] with `(nonce, timestamp)` recorded at `now`.
    #[must_use]
    pub fn recorded(&self, now: u64, timestamp: u64, nonce: Vec<u8>) -> Self {
        let mut next = self.clone();
        let _ = next.record(now, timestamp, nonce);
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::NONCE_SIZE;

    #[test]
    fn replay_cache_monotonicity_overflow_and_cardinality_cap() {
        // Overflow-free freshness at u64::MAX and 0.
        assert!(fresh(u64::MAX, u64::MAX));
        assert!(fresh(u64::MAX, u64::MAX - SKEW_SECONDS));
        assert!(!fresh(u64::MAX, u64::MAX - SKEW_SECONDS - 1));
        assert!(fresh(0, SKEW_SECONDS));
        assert!(!fresh(0, SKEW_SECONDS + 1));

        // Monotonic high-water clock resists backward wall-clock steps (NTP jump).
        let mut cache = ReplayCache::with_capacity(2);
        let n1 = vec![0x01; NONCE_SIZE];
        let n2 = vec![0x02; NONCE_SIZE];
        let n3 = vec![0x03; NONCE_SIZE];

        assert!(cache.accepts(1_000, 1_000, &n1));
        assert!(cache.record(1_000, 1_000, n1.clone()));
        assert_eq!(cache.max_seen_now(), 1_000);

        // Even if the host clock jumps backward to 500, n1 is still refused
        // and an expired timestamp 699 relative to max_seen_now=1000 is refused.
        assert!(!cache.accepts(500, 1_000, &n1));
        assert!(!cache.accepts(500, 699, &n2));

        // Cardinality cap of 2 fails closed once two live entries are stored.
        assert!(cache.accepts(1_010, 1_010, &n2));
        assert!(cache.record(1_010, 1_010, n2));
        assert!(!cache.accepts(1_020, 1_020, &n3));
        assert!(!cache.record(1_020, 1_020, n3.clone()));

        // Once n1 expires (at now = 1301), capacity frees up and n3 is accepted.
        assert!(cache.accepts(1_301, 1_301, &n3));
        assert!(cache.record(1_301, 1_301, n3));
        assert_eq!(cache.seen().len(), 2);
    }
}
