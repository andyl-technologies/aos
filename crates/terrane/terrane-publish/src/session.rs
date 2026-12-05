//! Suspend-aware [`PublishSession`] executing `putPack -> putIndex -> swapRef`
//! against a [`terrane_store::TypedStore`].
//!
//! Tracks **both** `CLOCK_BOOTTIME` (from [`terrane_store::Clock::boottime_secs`],
//! which continues ticking across OS suspend) **and** the object store's own
//! `store_now` clock (from HTTP `Date:` / response timestamps). If either clock
//! shows the session has exceeded `window_secs`, the session aborts before
//! issuing `swapRef`.

use std::sync::Arc;

use bytes::Bytes;
use terrane_core::base::Digest;
use terrane_core::refs::{RefName, RefRecord, RefTarget, RefWrite, retired_after};
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;
use terrane_format::records::LogEntry;
use terrane_format::ref_record::encode_ref_record;
use terrane_store::{Clock, CreateOutcome, ObjectStore, OpenMode, SwapOutcome, TypedStore};
use terrane_wire::CollectTiming;

use crate::error::PublishError;
use crate::shard::PlannedPack;

/// Optional step hook invoked immediately before each remote store operation
/// (`0, 1, ..., 2 * packs.len()`), enabling deterministic crash-injection tests
/// at every step boundary.
pub trait StepHook: Send + Sync {
    /// Called prior to step `step_index`. Return `Err(...)` to simulate a crash.
    ///
    /// # Errors
    ///
    /// Returning [`PublishError::InjectedCrash`] aborts the publish session at
    /// that exact boundary.
    fn before_step(&self, step_index: usize) -> Result<(), PublishError>;
}

/// No-op [`StepHook`] used by normal publication runs.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopHook;

impl StepHook for NoopHook {
    fn before_step(&self, _step_index: usize) -> Result<(), PublishError> {
        Ok(())
    }
}

/// Parameters for the terminal ref compare-and-swap at the end of a publish
/// session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefSwapSpec {
    /// Disclosure domain of the target ref.
    pub domain: Domain,
    /// Target ref name.
    pub name: RefName,
    /// Prior ref record and store ETag, or `None` when creating a brand-new ref.
    pub prior: Option<(RefRecord, String)>,
    /// New commit digest to publish.
    pub commit: Digest,
    /// Whether `commit` reaches the prior head (so the prior head need not be
    /// appended to `retired`).
    pub descends: bool,
    /// Optional `(token_id, commit_time)` recorded in the best-effort ref log
    /// entry `<domain>/logs/<ref>/<seq>` after a successful swap. Defaults to
    /// `(Digest::ZERO, store_now)` when `None`.
    pub log_commit: Option<(Digest, u64)>,
}

/// Summary returned upon successful commit publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishOutcome {
    /// Number of packs uploaded (each followed by its sibling index).
    pub packs_uploaded: usize,
    /// Final ref record stored at the target ref key.
    pub ref_record: RefRecord,
    /// New store ETag of the updated ref key.
    pub ref_etag: String,
    /// Authoritative store clock observed on the ref swap response.
    pub store_now: u64,
}

/// Writer session enforcing commit-window bounds on both `CLOCK_BOOTTIME` and
/// `store_now` across `putPack -> putIndex -> swapRef`.
pub struct PublishSession {
    clock: Arc<dyn Clock>,
    started_boottime: u64,
    started_store_now: Option<u64>,
    last_store_now: Option<u64>,
    timing: CollectTiming,
}

impl std::fmt::Debug for PublishSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishSession")
            .field("started_boottime", &self.started_boottime)
            .field("started_store_now", &self.started_store_now)
            .field("last_store_now", &self.last_store_now)
            .field("timing", &self.timing)
            .finish()
    }
}

impl PublishSession {
    /// Begins a new publish session anchored at the current `CLOCK_BOOTTIME`.
    #[must_use]
    pub fn start(clock: Arc<dyn Clock>, timing: CollectTiming) -> Self {
        let started_boottime = clock.boottime_secs();
        Self {
            clock,
            started_boottime,
            started_store_now: None,
            last_store_now: None,
            timing,
        }
    }

    /// Anchors or updates the observed store clock (`store_now`, typically
    /// from HTTP `Date:` response headers) and checks the commit window.
    ///
    /// # Errors
    ///
    /// Returns [`PublishError::WindowExpired`] if either `CLOCK_BOOTTIME` or
    /// `store_now` has advanced beyond `timing.window`.
    pub fn record_store_now(&mut self, store_now: u64) -> Result<(), PublishError> {
        if self.started_store_now.is_none() {
            self.started_store_now = Some(store_now);
        }
        self.last_store_now = Some(store_now);
        self.check_window()
    }

    /// Verifies that neither `CLOCK_BOOTTIME` nor `store_now` has exceeded
    /// `timing.window` since the session started.
    ///
    /// # Errors
    ///
    /// Returns [`PublishError::WindowExpired`] if either clock exceeded `window`.
    pub fn check_window(&self) -> Result<(), PublishError> {
        let boottime_elapsed = self
            .clock
            .boottime_secs()
            .saturating_sub(self.started_boottime);
        if boottime_elapsed > self.timing.window {
            return Err(PublishError::WindowExpired {
                clock: "boottime",
                elapsed_secs: boottime_elapsed,
                window_secs: self.timing.window,
            });
        }

        if let (Some(start), Some(now)) = (self.started_store_now, self.last_store_now) {
            let store_elapsed = now.saturating_sub(start);
            if store_elapsed > self.timing.window {
                return Err(PublishError::WindowExpired {
                    clock: "store_now",
                    elapsed_secs: store_elapsed,
                    window_secs: self.timing.window,
                });
            }
        }

        Ok(())
    }

    /// Returns the `CLOCK_BOOTTIME` timestamp recorded when this session began.
    #[must_use]
    pub const fn started_boottime(&self) -> u64 {
        self.started_boottime
    }

    /// Returns the first authoritative `store_now` timestamp observed in this session.
    #[must_use]
    pub const fn started_store_now(&self) -> Option<u64> {
        self.started_store_now
    }

    /// Executes the strict `putPack -> putIndex -> swapRef` publication
    /// sequence against `store`.
    ///
    /// # Errors
    ///
    /// Returns [`PublishError`] on read-only store, window expiration, ref
    /// conflict, format error, or backend I/O failure.
    pub async fn execute<B: ObjectStore>(
        &mut self,
        store: &TypedStore<B>,
        packs: &[PlannedPack],
        swap: &RefSwapSpec,
    ) -> Result<PublishOutcome, PublishError> {
        self.execute_with_hook(store, packs, swap, &NoopHook).await
    }

    /// Executes `putPack -> putIndex -> swapRef` while invoking `hook` before
    /// every single step boundary (for deterministic crash-injection tests).
    ///
    /// # Errors
    ///
    /// Returns [`PublishError`] on hook abort, window expiration, ref conflict,
    /// or backend failure.
    pub async fn execute_with_hook<B: ObjectStore>(
        &mut self,
        store: &TypedStore<B>,
        packs: &[PlannedPack],
        swap: &RefSwapSpec,
        hook: &dyn StepHook,
    ) -> Result<PublishOutcome, PublishError> {
        if store.mode() != OpenMode::ReadWrite {
            return Err(PublishError::ReadOnlyStore);
        }

        let mut step = 0usize;
        for pack in packs {
            self.check_window()?;
            hook.before_step(step)?;
            step += 1;

            let pack_key = StoreKey::Pack {
                domain: swap.domain.clone(),
                id: pack.pack_id,
                nonce: pack.nonce,
            };
            if let CreateOutcome::Created { store_now, .. } =
                store.create(&pack_key, pack.pack_bytes.clone()).await?
            {
                self.record_store_now(store_now)?;
            }

            self.check_window()?;
            hook.before_step(step)?;
            step += 1;

            let idx_key = StoreKey::Index {
                domain: swap.domain.clone(),
                id: pack.pack_id,
                nonce: pack.nonce,
            };
            if let CreateOutcome::Created { store_now, .. } =
                store.create(&idx_key, pack.index_bytes.clone()).await?
            {
                self.record_store_now(store_now)?;
            }
        }

        // Require an authoritative `store_now` (anchored from `has`, ref `GET`,
        // or pack upload `Date:` headers) and re-check the commit window BEFORE
        // issuing `swapRef` — never after the ref has already moved.
        let swap_time = self.last_store_now.ok_or(PublishError::MissingStoreClock)?;
        self.check_window()?;
        hook.before_step(step)?;

        let ref_key = StoreKey::Ref {
            domain: swap.domain.clone(),
            name: swap.name.clone(),
        };

        let new_record = match &swap.prior {
            None => RefRecord {
                target: RefTarget::Commit(swap.commit),
                seq: 1,
                epoch: 0,
                retired: Vec::new(),
            },
            Some((prev, _)) => {
                let next_seq = prev
                    .seq
                    .checked_add(1)
                    .ok_or(PublishError::SequenceOverflow)?;
                let candidate = RefRecord {
                    target: RefTarget::Commit(swap.commit),
                    seq: next_seq,
                    epoch: prev.epoch,
                    retired: Vec::new(),
                };
                let write = RefWrite {
                    name: swap.name.clone(),
                    expected: Some(prev.clone()),
                    new: candidate.clone(),
                    fence: None,
                    descends: swap.descends,
                    now: swap_time,
                };
                let retired = retired_after(self.timing.delay, Some(prev), &write);
                RefRecord {
                    retired,
                    ..candidate
                }
            }
        };

        let encoded = Bytes::from(encode_ref_record(&new_record)?);
        let (ref_etag, store_now) = match &swap.prior {
            None => match store.create(&ref_key, encoded).await? {
                CreateOutcome::Created { etag, store_now } => (etag, store_now),
                CreateOutcome::Taken => return Err(PublishError::RefConflict),
            },
            Some((_, expected_etag)) => match store.swap(&ref_key, expected_etag, encoded).await? {
                SwapOutcome::Swapped { etag, store_now } => (etag, store_now),
                SwapOutcome::Mismatch => return Err(PublishError::RefConflict),
            },
        };

        if self.started_store_now.is_none() {
            self.started_store_now = Some(store_now);
        }
        self.last_store_now = Some(store_now);

        // Best-effort ref log entry `<domain>/logs/<ref>/<seq>` after swap.
        let (token_id, commit_time) = swap.log_commit.unwrap_or((Digest::ZERO, store_now));
        let log_entry = LogEntry {
            record: new_record.clone(),
            commit: Some((token_id, commit_time)),
        };
        let log_key = log_entry.key(swap.domain.clone(), swap.name.clone());
        match log_entry.encode() {
            Ok(log_bytes) => {
                if let Err(err) = store.create(&log_key, Bytes::from(log_bytes)).await {
                    tracing::warn!(
                        key = ?log_key,
                        error = %err,
                        "best-effort ref log write failed after ref swap"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    key = ?log_key,
                    error = %err,
                    "best-effort ref log encoding failed after ref swap"
                );
            }
        }

        Ok(PublishOutcome {
            packs_uploaded: packs.len(),
            ref_record: new_record,
            ref_etag,
            store_now,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use terrane_core::base::Kind;
    use terrane_format::ref_record::decode_ref_record;
    use terrane_pack::decode_index;
    use terrane_store::{CounterNonceSource, ManualClock, MemoryBucket};

    use super::*;
    use crate::shard::{PublishObject, shard_objects};

    struct CrashAtStep(usize);

    impl StepHook for CrashAtStep {
        fn before_step(&self, step_index: usize) -> Result<(), PublishError> {
            if step_index == self.0 {
                return Err(PublishError::InjectedCrash { step: step_index });
            }
            Ok(())
        }
    }

    async fn resolve_present_objects(
        store: &TypedStore<MemoryBucket>,
        domain: &Domain,
    ) -> BTreeSet<Digest> {
        let prefix = match domain.render() {
            Ok(d) => format!("{d}/packs/"),
            Err(err) => panic!("render domain: {err}"),
        };
        let Ok(entries) = store.list_prefix(&prefix).await else {
            panic!("list packs");
        };
        let keys: BTreeSet<String> = entries.iter().map(|e| e.key.clone()).collect();
        let mut present = BTreeSet::new();
        for entry in entries {
            if let Ok(StoreKey::Index { domain, id, nonce }) = StoreKey::parse(&entry.key) {
                let Ok(pack_str) = StoreKey::Pack {
                    domain: domain.clone(),
                    id,
                    nonce,
                }
                .render() else {
                    continue;
                };
                if !keys.contains(&pack_str) {
                    continue;
                }
                if let Ok(Some(idx_got)) = store.get(&StoreKey::Index { domain, id, nonce }).await
                    && let Ok(idx) = decode_index(&idx_got.value)
                {
                    for row in idx.rows {
                        present.insert(row.id);
                    }
                }
            }
        }
        present
    }

    #[tokio::test]
    async fn crash_after_every_step_boundary_remains_safe_and_retry_converges() {
        let c1 = PublishObject::new(Kind::Chunk, vec![0xAA; 64]);
        let c2 = PublishObject::new(Kind::Chunk, vec![0xBB; 64]);
        let commit_obj = PublishObject::new(Kind::Commit, vec![0xCC; 32]);
        let all_objects = vec![c1.clone(), c2.clone(), commit_obj.clone()];
        let Ok(ref_name) = RefName::parse("heads/main") else {
            panic!("ref");
        };

        // 2 packs (data + metadata) => 5 step boundaries: 0, 1, 2, 3, 4 (swapRef).
        for crash_step in 0..=5usize {
            let bucket = MemoryBucket::with_clock(1_000, 0);
            let nonces = CounterNonceSource::default();
            let Ok(store) = TypedStore::open(bucket, &nonces).await else {
                panic!("open store");
            };
            let clock = Arc::new(ManualClock::new(10, 1_000));
            let timing = CollectTiming::standard();

            let Ok(planned) = shard_objects(&all_objects, &BTreeSet::new(), 1_024, &nonces) else {
                panic!("shard");
            };
            assert_eq!(planned.len(), 2);

            let swap = RefSwapSpec {
                domain: Domain::Public,
                name: ref_name.clone(),
                prior: None,
                commit: commit_obj.id,
                descends: false,
                log_commit: Some((Digest::new([0x44; 32]), 1_000)),
            };

            let mut session = PublishSession::start(Arc::clone(&clock) as Arc<dyn Clock>, timing);
            let Ok(()) = session.record_store_now(1_000) else {
                panic!("anchor store_now");
            };
            let first = session
                .execute_with_hook(&store, &planned, &swap, &CrashAtStep(crash_step))
                .await;

            let ref_key = StoreKey::Ref {
                domain: Domain::Public,
                name: ref_name.clone(),
            };

            if crash_step < 5 {
                assert!(matches!(first, Err(PublishError::InjectedCrash { .. })));
                // Before the swap step completes, ref MUST NOT exist (no dangling pointer!).
                let Ok(ref_state) = store.get(&ref_key).await else {
                    panic!("get ref");
                };
                assert!(ref_state.is_none());

                // Retry from fresh `has` must converge to the new commit!
                let present = resolve_present_objects(&store, &Domain::Public).await;
                let Ok(retry_packs) = shard_objects(&all_objects, &present, 1_024, &nonces) else {
                    panic!("retry shard");
                };
                let mut retry_session =
                    PublishSession::start(Arc::clone(&clock) as Arc<dyn Clock>, timing);
                let Ok(()) = retry_session.record_store_now(1_000) else {
                    panic!("anchor retry store_now");
                };
                let Ok(outcome) = retry_session.execute(&store, &retry_packs, &swap).await else {
                    panic!("retry execute");
                };
                assert_eq!(outcome.ref_record.target, RefTarget::Commit(commit_obj.id));
            } else {
                assert!(first.is_ok());
            }

            // Final verification: ref points to commit_obj.id, ref log entry exists,
            // and ALL 3 objects are resolvable.
            let Ok(Some(final_ref)) = store.get(&ref_key).await else {
                panic!("final ref");
            };
            let Ok(decoded_ref) = decode_ref_record(&final_ref.value) else {
                panic!("decode ref");
            };
            assert_eq!(decoded_ref.target, RefTarget::Commit(commit_obj.id));
            let log_key = StoreKey::Log {
                domain: Domain::Public,
                name: ref_name.clone(),
                seq: decoded_ref.seq,
            };
            let Ok(Some(log_got)) = store.get(&log_key).await else {
                panic!("expected best-effort ref log entry");
            };
            let Ok(decoded_log) = LogEntry::decode(&log_got.value) else {
                panic!("decode log entry");
            };
            assert_eq!(decoded_log.record, decoded_ref);
            assert_eq!(decoded_log.commit, Some((Digest::new([0x44; 32]), 1_000)));
            let final_present = resolve_present_objects(&store, &Domain::Public).await;
            for obj in &all_objects {
                assert!(final_present.contains(&obj.id));
            }
        }
    }

    #[tokio::test]
    async fn suspend_advancing_boottime_or_store_now_aborts_before_swap() {
        let bucket = MemoryBucket::with_clock(10_000, 0);
        let nonces = CounterNonceSource::default();
        let Ok(store) = TypedStore::open(bucket.clone(), &nonces).await else {
            panic!("open store");
        };
        let clock = Arc::new(ManualClock::new(100, 10_000));
        let timing = CollectTiming {
            window: 60,
            grace: 120,
            delay: 200,
            skew: 5,
            list_lag: 10,
        };

        let commit_obj = PublishObject::new(Kind::Commit, vec![0x55; 16]);
        let Ok(planned) = shard_objects(
            std::slice::from_ref(&commit_obj),
            &BTreeSet::new(),
            1_024,
            &nonces,
        ) else {
            panic!("shard");
        };
        let Ok(ref_name) = RefName::parse("heads/suspend-test") else {
            panic!("ref");
        };
        let swap = RefSwapSpec {
            domain: Domain::Public,
            name: ref_name.clone(),
            prior: None,
            commit: commit_obj.id,
            descends: false,
            log_commit: None,
        };

        // Case 1: OS suspend advances CLOCK_BOOTTIME past window while wall/store clock stays still.
        let mut s1 = PublishSession::start(Arc::clone(&clock) as Arc<dyn Clock>, timing);
        clock.advance_boottime(61);
        let res1 = s1.execute(&store, &planned, &swap).await;
        assert!(matches!(
            res1,
            Err(PublishError::WindowExpired {
                clock: "boottime",
                ..
            })
        ));

        // Case 2: store_now advances past window after first answer.
        let mut s2 = PublishSession::start(Arc::clone(&clock) as Arc<dyn Clock>, timing);
        assert!(s2.record_store_now(10_000).is_ok());
        bucket.advance(61);
        assert!(matches!(
            s2.record_store_now(10_061),
            Err(PublishError::WindowExpired {
                clock: "store_now",
                ..
            })
        ));

        // Ref must never have been created.
        let Ok(got) = store
            .get(&StoreKey::Ref {
                domain: Domain::Public,
                name: ref_name,
            })
            .await
        else {
            panic!("get");
        };
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn publish_requires_anchored_store_now_and_rejects_sequence_overflow() {
        let bucket = MemoryBucket::with_clock(5_000, 0);
        let nonces = CounterNonceSource::default();
        let Ok(store) = TypedStore::open(bucket, &nonces).await else {
            panic!("open store");
        };
        let clock = Arc::new(ManualClock::new(100, 5_000));
        let timing = CollectTiming::standard();
        let Ok(ref_name) = RefName::parse("heads/edge-cases") else {
            panic!("ref");
        };

        // Empty pack list without anchored `store_now` MUST fail with MissingStoreClock!
        let mut unanchored = PublishSession::start(Arc::clone(&clock) as Arc<dyn Clock>, timing);
        let swap_missing_clock = RefSwapSpec {
            domain: Domain::Public,
            name: ref_name.clone(),
            prior: None,
            commit: Digest::new([0x11; 32]),
            descends: false,
            log_commit: None,
        };
        assert!(matches!(
            unanchored.execute(&store, &[], &swap_missing_clock).await,
            Err(PublishError::MissingStoreClock)
        ));

        // `seq == u64::MAX` MUST fail with SequenceOverflow rather than saturating!
        let mut overflow_session =
            PublishSession::start(Arc::clone(&clock) as Arc<dyn Clock>, timing);
        assert!(overflow_session.record_store_now(5_000).is_ok());
        let max_record = RefRecord {
            target: RefTarget::Commit(Digest::new([0x11; 32])),
            seq: u64::MAX,
            epoch: 0,
            retired: Vec::new(),
        };
        let swap_overflow = RefSwapSpec {
            domain: Domain::Public,
            name: ref_name,
            prior: Some((max_record, "0".to_owned())),
            commit: Digest::new([0x22; 32]),
            descends: true,
            log_commit: None,
        };
        assert!(matches!(
            overflow_session.execute(&store, &[], &swap_overflow).await,
            Err(PublishError::SequenceOverflow)
        ));
    }
}
