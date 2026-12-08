//! Generic asynchronous single-flight request coalescer.
//!
//! Ensures that concurrent callers asking for the same key (for example, a
//! missing chunk digest or a sealed `file_id`) execute only one underlying
//! upstream fetch or sealing operation and share the outcome.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

type InflightOutcome<V, E> = Option<Result<V, E>>;
type InflightMap<K, V, E> = Arc<Mutex<BTreeMap<K, watch::Receiver<InflightOutcome<V, E>>>>>;

/// Coalesces concurrent asynchronous computations keyed by `K`.
#[derive(Debug)]
pub struct SingleFlight<K: Ord, V, E> {
    inflight: InflightMap<K, V, E>,
}

impl<K: Ord, V, E> Default for SingleFlight<K, V, E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord, V, E> SingleFlight<K, V, E> {
    /// Creates an empty single-flight coalescer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inflight: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

struct CleanupGuard<K: Ord, V, E> {
    inflight: InflightMap<K, V, E>,
    key: Option<K>,
}

impl<K: Ord, V, E> Drop for CleanupGuard<K, V, E> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take()
            && let Ok(mut guard) = self.inflight.lock()
        {
            guard.remove(&key);
        }
    }
}

impl<K, V, E> SingleFlight<K, V, E>
where
    K: Clone + Ord,
    V: Clone,
    E: Clone,
{
    /// Executes `work` for `key` if no flight is active, or awaits the active
    /// leader's result if another caller already started work for `key`.
    ///
    /// If the active leader is cancelled (dropped) before producing a result,
    /// waiting followers automatically re-compete to elect a new leader so one
    /// caller cancelling does not fail concurrent readers.
    ///
    /// # Errors
    ///
    /// Returns the exact typed error `E` produced by `work`, or
    /// `cancelled_err()` if the internal lock is poisoned.
    pub async fn run<F, Fut, C>(&self, key: K, work: F, cancelled_err: C) -> Result<V, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<V, E>>,
        C: FnOnce() -> E,
    {
        enum Role<V, E> {
            Leader(watch::Sender<InflightOutcome<V, E>>),
            Follower(watch::Receiver<InflightOutcome<V, E>>),
        }

        let mut work_slot = Some(work);
        let mut cancelled_slot = Some(cancelled_err);

        loop {
            let role = {
                let mut map = match self.inflight.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return match cancelled_slot.take() {
                            Some(mk) => Err(mk()),
                            None => unreachable!("cancelled_err only consumed once"),
                        };
                    }
                };
                if let Some(rx) = map.get(&key) {
                    Role::Follower(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    map.insert(key.clone(), rx);
                    Role::Leader(tx)
                }
            };

            match role {
                Role::Leader(tx) => {
                    let _guard = CleanupGuard {
                        inflight: Arc::clone(&self.inflight),
                        key: Some(key),
                    };
                    let Some(work_fn) = work_slot.take() else {
                        return match cancelled_slot.take() {
                            Some(mk) => Err(mk()),
                            None => unreachable!("cancelled_err only consumed once"),
                        };
                    };
                    let result = work_fn().await;
                    let _ = tx.send(Some(result.clone()));
                    return result;
                }
                Role::Follower(mut rx) => match rx.wait_for(|slot| slot.is_some()).await {
                    Ok(guard) => {
                        if let Some(result) = guard.as_ref() {
                            return result.clone();
                        }
                        // Leader dropped before publishing a result; re-race to lead.
                    }
                    Err(_) => {
                        // Leader cancelled before publishing a result; re-race to lead.
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn coalesces_concurrent_requests_to_single_leader() {
        let sf: Arc<SingleFlight<u64, u64, String>> = Arc::new(SingleFlight::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Notify::new());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let sf = Arc::clone(&sf);
            let calls = Arc::clone(&calls);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                sf.run(
                    42,
                    || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        barrier.notified().await;
                        Ok(999)
                    },
                    || "cancelled".to_owned(),
                )
                .await
            }));
        }

        // Let leader register and followers attach.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        barrier.notify_one();

        for h in handles {
            let res = h.await.unwrap_or_else(|e| panic!("join: {e}"));
            assert_eq!(res, Ok(999));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn follower_takes_over_when_leader_is_cancelled() {
        let sf: Arc<SingleFlight<u64, u64, String>> = Arc::new(SingleFlight::new());
        let started = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(tokio::sync::Notify::new());

        let sf_leader = Arc::clone(&sf);
        let started_leader = Arc::clone(&started);
        let gate_leader = Arc::clone(&gate);
        let leader = tokio::spawn(async move {
            sf_leader
                .run(
                    7,
                    || async move {
                        started_leader.notify_one();
                        gate_leader.notified().await;
                        Ok(1)
                    },
                    || "poisoned".to_owned(),
                )
                .await
        });

        started.notified().await;

        let sf_follower = Arc::clone(&sf);
        let follower = tokio::spawn(async move {
            sf_follower
                .run(7, || async move { Ok(2) }, || "poisoned".to_owned())
                .await
        });

        tokio::task::yield_now().await;
        leader.abort();

        let res = follower
            .await
            .unwrap_or_else(|e| panic!("join follower: {e}"));
        assert_eq!(res, Ok(2));
    }
}
