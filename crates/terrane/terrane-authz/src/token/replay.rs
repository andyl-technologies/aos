//! Proof freshness checking and monotonic replay protection
//! (`Terrane.Format.Token.Replay`).
//!
//! Tracks a monotonic high-water clock (`max_seen_now`) so backward wall-clock
//! jumps can never reopen expired windows or prematurely evict live nonces, and
//! enforces a bounded cardinality cap that fails closed once saturated.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Clock-skew bound in seconds (`Terrane.Format.Token.skew`).
pub const SKEW_SECONDS: u64 = 300;

/// Tightened forward clock-skew limit (in seconds) for production daemons so
/// future-dated proofs cannot pin replay entries for a full 5 minutes ahead.
pub const MAX_FUTURE_SKEW_SECS: u64 = 30;

/// Default maximum live entries retained by [`ReplayCache`] before failing closed.
pub const DEFAULT_MAX_REPLAY_ENTRIES: usize = 65_536;

/// Default total maximum live entries retained across all shards of
/// [`ShardedReplayCache`] (`524_288`).
pub const DEFAULT_SHARDED_REPLAY_ENTRIES: usize = 524_288;

/// Number of independent lock shards in [`ShardedReplayCache`].
pub const REPLAY_SHARD_COUNT: usize = 64;

/// Returns whether `timestamp` is within [`SKEW_SECONDS`] of `now`, evaluated
/// without integer overflow (`Terrane.Format.Token.fresh`).
#[must_use]
pub const fn fresh(now: u64, timestamp: u64) -> bool {
    now.abs_diff(timestamp) <= SKEW_SECONDS
}

/// Returns whether `timestamp` is within `SKEW_SECONDS` in the past and
/// `max_future_skew` in the future relative to `now`, without overflow.
#[must_use]
pub const fn fresh_with_future_skew(now: u64, timestamp: u64, max_future_skew: u64) -> bool {
    if timestamp <= now {
        now - timestamp <= SKEW_SECONDS
    } else {
        timestamp - now <= max_future_skew
    }
}

/// Returns whether a remembered entry with `entry_ts` is still live at `now`
/// (`now <= entry_ts + SKEW_SECONDS`), evaluated without overflow.
#[must_use]
const fn entry_live(now: u64, entry_ts: u64) -> bool {
    now.saturating_sub(SKEW_SECONDS) <= entry_ts
}

/// Abstraction over single-lock [`ReplayCache`] and lock-sharded
/// [`ShardedReplayCache`] used by gateway and surface handlers.
pub trait ReplayTracker {
    /// Returns whether `(timestamp, nonce)` may be accepted at `now`.
    fn accepts(&self, now: u64, timestamp: u64, nonce: &[u8]) -> bool;

    /// Records `(nonce, timestamp)` at `now`, returning `false` if saturated.
    fn record(&mut self, now: u64, timestamp: u64, nonce: Vec<u8>) -> bool;

    /// Atomically checks [`Self::accepts`] and records `(nonce, timestamp)`.
    fn accept_and_record(&mut self, now: u64, timestamp: u64, nonce: Vec<u8>) -> bool {
        if !self.accepts(now, timestamp, &nonce) {
            return false;
        }
        self.record(now, timestamp, nonce)
    }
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
    /// Maximum accepted forward clock skew (`timestamp - now <= max_future_skew`).
    max_future_skew: u64,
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
        Self::with_capacity_and_future_skew(max_entries, SKEW_SECONDS)
    }

    /// Creates an empty replay cache with a custom maximum live entry cap and
    /// forward timestamp skew bound (`max_future_skew <= SKEW_SECONDS`).
    #[must_use]
    pub fn with_capacity_and_future_skew(max_entries: usize, max_future_skew: u64) -> Self {
        Self {
            by_nonce: BTreeMap::new(),
            expiry_index: BTreeSet::new(),
            next_seq: 0,
            max_seen_now: 0,
            max_entries,
            max_future_skew: max_future_skew.min(SKEW_SECONDS),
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
        if !fresh_with_future_skew(effective_now, timestamp, self.max_future_skew) {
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

impl ReplayTracker for ReplayCache {
    fn accepts(&self, now: u64, timestamp: u64, nonce: &[u8]) -> bool {
        Self::accepts(self, now, timestamp, nonce)
    }

    fn record(&mut self, now: u64, timestamp: u64, nonce: Vec<u8>) -> bool {
        Self::record(self, now, timestamp, nonce)
    }
}

/// 64-shard concurrent proof replay cache eliminating single-mutex contention
/// across concurrent read and write handlers while preserving a global
/// monotonic high-water clock (`AtomicU64`) and fail-closed cardinality caps.
#[derive(Debug)]
pub struct ShardedReplayCache {
    shards: Vec<Mutex<ReplayCache>>,
    max_seen_now: AtomicU64,
    total_max_entries: usize,
    max_future_skew: u64,
}

impl Default for ShardedReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_SHARDED_REPLAY_ENTRIES, MAX_FUTURE_SKEW_SECS)
    }
}

impl ShardedReplayCache {
    /// Creates a [`REPLAY_SHARD_COUNT`]-shard replay cache with `total_max_entries`
    /// distributed evenly across shards and forward timestamp skew bounded by
    /// `max_future_skew`.
    #[must_use]
    pub fn new(total_max_entries: usize, max_future_skew: u64) -> Self {
        let clamped_skew = max_future_skew.min(SKEW_SECONDS);
        let base_cap = total_max_entries / REPLAY_SHARD_COUNT;
        let rem = total_max_entries % REPLAY_SHARD_COUNT;
        let shards = (0..REPLAY_SHARD_COUNT)
            .map(|idx| {
                let cap = base_cap + usize::from(idx < rem);
                Mutex::new(ReplayCache::with_capacity_and_future_skew(
                    cap.max(usize::from(total_max_entries > 0)),
                    clamped_skew,
                ))
            })
            .collect();
        Self {
            shards,
            max_seen_now: AtomicU64::new(0),
            total_max_entries,
            max_future_skew: clamped_skew,
        }
    }

    fn shard_index(nonce: &[u8]) -> usize {
        // 64-bit FNV-1a mix over nonce bytes for uniform distribution across 64 shards.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in nonce {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        ((h ^ (h >> 32)) as usize) % REPLAY_SHARD_COUNT
    }

    fn effective_now(&self, now: u64) -> u64 {
        self.max_seen_now.load(Ordering::Acquire).max(now)
    }

    fn advance_now(&self, now: u64) -> u64 {
        let prev = self.max_seen_now.fetch_max(now, Ordering::AcqRel);
        prev.max(now)
    }

    /// Returns whether `(timestamp, nonce)` may be accepted at `now`.
    #[must_use]
    pub fn accepts(&self, now: u64, timestamp: u64, nonce: &[u8]) -> bool {
        let eff_now = self.effective_now(now);
        if !fresh_with_future_skew(eff_now, timestamp, self.max_future_skew) {
            return false;
        }
        let idx = Self::shard_index(nonce);
        let guard = self.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.accepts(eff_now, timestamp, nonce)
    }

    /// Records `(nonce, timestamp)` at `now`, returning `false` if the target
    /// shard has reached its capacity cap after pruning.
    pub fn record(&self, now: u64, timestamp: u64, nonce: Vec<u8>) -> bool {
        let eff_now = self.advance_now(now);
        let idx = Self::shard_index(&nonce);
        let mut guard = self.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.record(eff_now, timestamp, nonce)
    }

    /// Atomically checks [`Self::accepts`] and records `(nonce, timestamp)`
    /// under a single shard lock so concurrent identical nonces cannot race.
    pub fn accept_and_record(&self, now: u64, timestamp: u64, nonce: Vec<u8>) -> bool {
        let eff_now = self.advance_now(now);
        if !fresh_with_future_skew(eff_now, timestamp, self.max_future_skew) {
            return false;
        }
        let idx = Self::shard_index(&nonce);
        let mut guard = self.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.accepts(eff_now, timestamp, &nonce) {
            return false;
        }
        guard.record(eff_now, timestamp, nonce)
    }

    /// Returns the total number of entries currently stored across all shards.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                s.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len()
            })
            .sum()
    }

    /// Returns whether all shards are currently empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the configured total capacity across all shards.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.total_max_entries
    }

    /// Returns the configured forward timestamp skew bound in seconds.
    #[must_use]
    pub const fn max_future_skew(&self) -> u64 {
        self.max_future_skew
    }
}

impl ReplayTracker for &ShardedReplayCache {
    fn accepts(&self, now: u64, timestamp: u64, nonce: &[u8]) -> bool {
        ShardedReplayCache::accepts(self, now, timestamp, nonce)
    }

    fn record(&mut self, now: u64, timestamp: u64, nonce: Vec<u8>) -> bool {
        ShardedReplayCache::record(self, now, timestamp, nonce)
    }

    fn accept_and_record(&mut self, now: u64, timestamp: u64, nonce: Vec<u8>) -> bool {
        ShardedReplayCache::accept_and_record(self, now, timestamp, nonce)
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

    #[test]
    fn sharded_replay_cache_enforces_future_skew_monotonicity_and_dedup() {
        let cache = ShardedReplayCache::default();
        assert_eq!(cache.max_entries(), DEFAULT_SHARDED_REPLAY_ENTRIES);
        assert_eq!(cache.max_future_skew(), MAX_FUTURE_SKEW_SECS);

        let n1 = vec![0xAA; NONCE_SIZE];
        let n2 = vec![0xBB; NONCE_SIZE];
        // Forward skew <= 30s is accepted; > 30s is rejected.
        assert!(cache.accepts(1_000, 1_030, &n1));
        assert!(!cache.accepts(1_000, 1_031, &n1));
        assert!(cache.accept_and_record(1_000, 1_030, n1.clone()));
        assert!(!cache.accept_and_record(1_000, 1_030, n1));
        assert_eq!(cache.len(), 1);

        // Global monotonic clock: backward jump to 500 still refuses expired timestamp 699.
        assert!(!cache.accepts(500, 699, &n2));
        assert!(cache.accept_and_record(500, 1_000, n2));
        assert_eq!(cache.len(), 2);
    }
}
