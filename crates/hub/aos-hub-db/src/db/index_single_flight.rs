//! In-process per-`(registry_id, placement_id)` single-flight coordination for
//! registry index runs.
//!
//! Multiple triggers inside one Hub process — periodic reindex ticks, queued
//! `Job::Reindex` deliveries, and post-publish reindexers — can target the same
//! registry placement simultaneously. Running them in parallel doubles
//! storage-work RPCs and SQL load before the loser hits the generation CAS.
//!
//! [`IndexRunSingleFlight`] serializes index passes per `(registry_id, placement_id)`
//! on a [`Database`](super::Database) instance and retains the most recent
//! completed run's `(refs_digest, generation, outcome)` so coalesced followers
//! can reuse an already-fresh result when the surface has not advanced.
//!
//! This module relies only on `std::sync` and `futures_util::lock::Mutex`, so
//! it compiles identically on native multi-threaded servers and on
//! `wasm32-unknown-unknown`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};

/// Snapshot of the last successful index run observed on a single-flight slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedIndexRun {
    /// Monotonic sequence recorded right before the leader fetched `info/refs`.
    ///
    /// A follower whose entry sequence is strictly less than this value arrived
    /// before the leader read `info/refs`, so the leader's result is already at
    /// least as fresh as the follower's trigger.
    pub fetch_started_seq: u64,
    /// SHA-256 digest of the `info/refs` bytes verified by the leader.
    pub refs_digest: String,
    /// Resulting `registry_index.generation` after the leader committed.
    pub generation: Option<i64>,
    /// Verified commit OID indexed by the leader.
    pub commit: String,
    /// Number of packages indexed.
    pub packages: usize,
    /// Number of verified releases indexed.
    pub releases: usize,
    /// Number of channels resolved.
    pub channels: usize,
}

#[derive(Default)]
struct SlotState {
    last_completed: Option<CompletedIndexRun>,
}

type SlotTable = BTreeMap<(i64, Option<i64>), Arc<futures_util::lock::Mutex<SlotState>>>;

/// Exclusive in-process guard for one `(registry_id, placement_id)` index run.
pub struct IndexRunGuard {
    key: (i64, Option<i64>),
    entered_seq: u64,
    waited_behind_active: bool,
    guard: Option<futures_util::lock::OwnedMutexGuard<SlotState>>,
    next_seq: Arc<AtomicU64>,
    slots: Arc<Mutex<SlotTable>>,
}

impl IndexRunGuard {
    /// Returns the monotonic sequence captured when this caller began waiting.
    #[must_use]
    pub fn entered_seq(&self) -> u64 {
        self.entered_seq
    }

    /// Reports whether this caller contended with an in-flight leader on the
    /// same `(registry_id, placement_id)` slot.
    #[must_use]
    pub fn waited_behind_active(&self) -> bool {
        self.waited_behind_active
    }

    /// Allocates a monotonic sequence marking the moment the leader starts
    /// reading `info/refs` from storage.
    #[must_use]
    pub fn mark_fetch_started(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::SeqCst)
    }

    /// Returns the last completed index run recorded on this slot, if any.
    #[must_use]
    pub fn last_completed(&self) -> Option<&CompletedIndexRun> {
        self.guard
            .as_ref()
            .and_then(|guard| guard.last_completed.as_ref())
    }

    /// Records a newly completed index run for coalesced followers.
    pub fn record_completed(&mut self, completed: CompletedIndexRun) {
        if let Some(guard) = self.guard.as_mut() {
            guard.last_completed = Some(completed);
        }
    }

    /// Clears any cached completed run after a failed or invalidated pass.
    pub fn clear_completed(&mut self) {
        if let Some(guard) = self.guard.as_mut() {
            guard.last_completed = None;
        }
    }
}

impl Drop for IndexRunGuard {
    fn drop(&mut self) {
        // Release the inner slot mutex before locking the slot table so any
        // waiting follower keeps its `Arc` alive (`strong_count >= 2`) and
        // retains `last_completed`, while an idle slot (`strong_count == 1`,
        // held only by the map) is pruned immediately.
        drop(self.guard.take());
        if let Ok(mut slots) = self.slots.lock()
            && slots
                .get(&self.key)
                .is_some_and(|slot| Arc::strong_count(slot) == 1)
        {
            slots.remove(&self.key);
        }
    }
}

/// Per-`Database` single-flight coordinator keyed by `(registry_id, placement_id)`.
#[derive(Default)]
pub struct IndexRunSingleFlight {
    next_seq: Arc<AtomicU64>,
    slots: Arc<Mutex<SlotTable>>,
}

impl IndexRunSingleFlight {
    /// Enters the single-flight queue for `(registry_id, placement_id)` and
    /// awaits exclusive ownership of that slot.
    ///
    /// # Errors
    ///
    /// Returns an error if the internal slot-table lock is poisoned.
    pub async fn acquire(
        &self,
        registry_id: i64,
        placement_id: Option<i64>,
    ) -> Result<IndexRunGuard> {
        let key = (registry_id, placement_id);
        let entered_seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let slot =
            {
                let mut slots = self
                    .slots
                    .lock()
                    .map_err(|_| anyhow!("index run single-flight table is poisoned"))?;
                Arc::clone(slots.entry(key).or_insert_with(|| {
                    Arc::new(futures_util::lock::Mutex::new(SlotState::default()))
                }))
            };
        let (guard, waited_behind_active) = match slot.clone().try_lock_owned() {
            Some(guard) => (guard, false),
            None => (slot.lock_owned().await, true),
        };
        Ok(IndexRunGuard {
            key,
            entered_seq,
            waited_behind_active,
            guard: Some(guard),
            next_seq: Arc::clone(&self.next_seq),
            slots: Arc::clone(&self.slots),
        })
    }

    #[cfg(test)]
    fn slot_count(&self) -> usize {
        self.slots.lock().unwrap().len()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn single_flight_serializes_same_key_shares_metadata_and_prunes_idle_slots() {
        let sf = Arc::new(IndexRunSingleFlight::default());
        let mut leader = sf.acquire(7, Some(11)).await.unwrap();
        assert_eq!(sf.slot_count(), 1);

        let sf_follower = Arc::clone(&sf);
        let follower = tokio::spawn(async move { sf_follower.acquire(7, Some(11)).await.unwrap() });
        // Yield so the follower records its entry sequence before the leader starts fetch.
        tokio::task::yield_now().await;

        let fetch_seq = leader.mark_fetch_started();
        leader.record_completed(CompletedIndexRun {
            fetch_started_seq: fetch_seq,
            refs_digest: "d".repeat(64),
            generation: Some(2),
            commit: "c".repeat(64),
            packages: 42,
            releases: 3,
            channels: 1,
        });
        drop(leader);

        let follower_guard = follower.await.unwrap();
        assert!(follower_guard.waited_behind_active());
        assert_eq!(sf.slot_count(), 1);
        let completed = follower_guard.last_completed().unwrap();
        assert!(follower_guard.entered_seq() < completed.fetch_started_seq);
        assert_eq!(completed.packages, 42);
        assert_eq!(completed.generation, Some(2));
        drop(follower_guard);

        assert_eq!(
            sf.slot_count(),
            0,
            "idle single-flight slot must be pruned once no holders or waiters remain"
        );
    }

    #[tokio::test]
    async fn single_flight_allows_different_placements_in_parallel() {
        let sf = IndexRunSingleFlight::default();
        let first = sf.acquire(7, Some(11)).await.unwrap();
        let second = sf.acquire(7, Some(12)).await.unwrap();
        let third = sf.acquire(8, Some(11)).await.unwrap();
        assert_eq!(sf.slot_count(), 3);
        drop((first, second, third));
        assert_eq!(sf.slot_count(), 0);
    }
}
