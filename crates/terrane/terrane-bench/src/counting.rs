//! Thin I/O amplification instrumentation wrappers for [`ObjectStore`] and
//! [`EdgeBucketReader`].
//!
//! Both [`CountingStore`] and [`CountingEdgeBucket`] record exact per-operation
//! call counts, transferred byte totals, and sequential round-trip wave depth
//! (`sequential_rtt_depth`) so concurrent `join` / `JoinSet` waves count as one
//! round trip while sequential calls increment depth one-by-one.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::Bytes;
use terrane_edge::{EdgeBucketReader, EdgeError};
use terrane_store::{
    CreateOutcome, GetResult, HeadResult, ListEntry, ObjectStore, StoreError, SwapOutcome,
};

use crate::metrics::IoCountersSnapshot;

/// Single-poll yield future allowing overlapping async futures in `join!` or
/// `JoinSet` to enter `in_flight` concurrently before any completes, so
/// [`IoCounters`] accurately distinguishes concurrent RTT waves from sequential
/// round trips.
struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

async fn yield_once() {
    YieldOnce { yielded: false }.await;
}

/// Atomic I/O counters shared between a counting wrapper and the benchmark harness.
#[derive(Debug, Default)]
pub struct IoCounters {
    list_calls: AtomicU64,
    get_calls: AtomicU64,
    get_bytes: AtomicU64,
    get_range_calls: AtomicU64,
    get_range_bytes: AtomicU64,
    create_calls: AtomicU64,
    swap_calls: AtomicU64,
    delete_calls: AtomicU64,
    head_calls: AtomicU64,
    in_flight: AtomicU64,
    sequential_rtt_depth: AtomicU64,
}

impl IoCounters {
    /// Creates zeroed counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets all counters to zero.
    pub fn reset(&self) {
        self.list_calls.store(0, Ordering::Relaxed);
        self.get_calls.store(0, Ordering::Relaxed);
        self.get_bytes.store(0, Ordering::Relaxed);
        self.get_range_calls.store(0, Ordering::Relaxed);
        self.get_range_bytes.store(0, Ordering::Relaxed);
        self.create_calls.store(0, Ordering::Relaxed);
        self.swap_calls.store(0, Ordering::Relaxed);
        self.delete_calls.store(0, Ordering::Relaxed);
        self.head_calls.store(0, Ordering::Relaxed);
        self.in_flight.store(0, Ordering::Relaxed);
        self.sequential_rtt_depth.store(0, Ordering::Relaxed);
    }

    /// Captures a point-in-time [`IoCountersSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> IoCountersSnapshot {
        IoCountersSnapshot {
            list_calls: self.list_calls.load(Ordering::Relaxed),
            get_calls: self.get_calls.load(Ordering::Relaxed),
            get_bytes: self.get_bytes.load(Ordering::Relaxed),
            get_range_calls: self.get_range_calls.load(Ordering::Relaxed),
            get_range_bytes: self.get_range_bytes.load(Ordering::Relaxed),
            create_calls: self.create_calls.load(Ordering::Relaxed),
            swap_calls: self.swap_calls.load(Ordering::Relaxed),
            delete_calls: self.delete_calls.load(Ordering::Relaxed),
            head_calls: self.head_calls.load(Ordering::Relaxed),
            sequential_rtt_depth: self.sequential_rtt_depth.load(Ordering::Relaxed),
        }
    }

    fn begin_wave(&self) -> WaveGuard<'_> {
        let prev = self.in_flight.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            self.sequential_rtt_depth.fetch_add(1, Ordering::Relaxed);
        }
        WaveGuard { counters: self }
    }

    /// Records a `LIST` call.
    pub fn record_list(&self) {
        self.list_calls.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a full `GET` call returning `bytes` payload bytes.
    pub fn record_get(&self, bytes: u64) {
        self.get_calls.fetch_add(1, Ordering::Relaxed);
        self.get_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records a ranged `GET` call returning `bytes` payload bytes.
    pub fn record_get_range(&self, bytes: u64) {
        self.get_range_calls.fetch_add(1, Ordering::Relaxed);
        self.get_range_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records a `CREATE` call.
    pub fn record_create(&self) {
        self.create_calls.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a `SWAP` call.
    pub fn record_swap(&self) {
        self.swap_calls.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a `DELETE` call.
    pub fn record_delete(&self) {
        self.delete_calls.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a `HEAD` call.
    pub fn record_head(&self) {
        self.head_calls.fetch_add(1, Ordering::Relaxed);
    }
}

struct WaveGuard<'a> {
    counters: &'a IoCounters,
}

impl Drop for WaveGuard<'_> {
    fn drop(&mut self) {
        self.counters.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Thin [`ObjectStore`] instrumentation wrapper counting every store operation
/// and sequential RTT wave depth.
#[derive(Debug, Clone)]
pub struct CountingStore<B> {
    inner: B,
    counters: Arc<IoCounters>,
    track_waves: bool,
}

impl<B> CountingStore<B> {
    /// Wraps `inner` with fresh [`IoCounters`] and wave tracking enabled.
    #[must_use]
    pub fn new(inner: B) -> Self {
        Self {
            inner,
            counters: Arc::new(IoCounters::new()),
            track_waves: true,
        }
    }

    /// Returns a shared handle to the underlying [`IoCounters`].
    #[must_use]
    pub fn counters(&self) -> Arc<IoCounters> {
        Arc::clone(&self.counters)
    }

    /// Returns a reference to the wrapped backend.
    #[must_use]
    pub const fn inner(&self) -> &B {
        &self.inner
    }

    /// Resets all counters to zero.
    pub fn reset_counters(&self) {
        self.counters.reset();
    }

    /// Returns the current [`IoCountersSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> IoCountersSnapshot {
        self.counters.snapshot()
    }
}

#[async_trait]
impl<B: ObjectStore> ObjectStore for CountingStore<B> {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        let _guard = self.counters.begin_wave();
        if self.track_waves {
            yield_once().await;
        }
        let res = self.inner.get(key).await?;
        let len = res.as_ref().map_or(0, |r| r.value.len() as u64);
        self.counters.record_get(len);
        Ok(res)
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        let _guard = self.counters.begin_wave();
        if self.track_waves {
            yield_once().await;
        }
        let res = self.inner.get_range(key, offset, len).await?;
        let n = res.as_ref().map_or(0, |r| r.len() as u64);
        self.counters.record_get_range(n);
        Ok(res)
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        let _guard = self.counters.begin_wave();
        if self.track_waves {
            yield_once().await;
        }
        self.counters.record_head();
        self.inner.head(key).await
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        let _guard = self.counters.begin_wave();
        if self.track_waves {
            yield_once().await;
        }
        self.counters.record_create();
        self.inner.create(key, value).await
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        let _guard = self.counters.begin_wave();
        if self.track_waves {
            yield_once().await;
        }
        self.counters.record_swap();
        self.inner.swap(key, expected_etag, value).await
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        let _guard = self.counters.begin_wave();
        if self.track_waves {
            yield_once().await;
        }
        self.counters.record_delete();
        self.inner.delete(key).await
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        let _guard = self.counters.begin_wave();
        if self.track_waves {
            yield_once().await;
        }
        self.counters.record_list();
        self.inner.list_prefix(prefix).await
    }
}

/// In-memory [`EdgeBucketReader`] that tracks exact `list_prefix`, `get_object`,
/// transferred bytes, and sequential RTT wave depth for [`terrane_edge::EdgeRuntime`].
#[derive(Debug, Clone)]
pub struct CountingEdgeBucket {
    objects: Arc<BTreeMap<String, Vec<u8>>>,
    counters: Arc<IoCounters>,
}

impl CountingEdgeBucket {
    /// Creates a read-only counting edge bucket from `objects`.
    #[must_use]
    pub fn new(objects: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            objects: Arc::new(objects),
            counters: Arc::new(IoCounters::new()),
        }
    }

    /// Returns a shared handle to the underlying [`IoCounters`].
    #[must_use]
    pub fn counters(&self) -> Arc<IoCounters> {
        Arc::clone(&self.counters)
    }

    /// Resets all counters to zero.
    pub fn reset_counters(&self) {
        self.counters.reset();
    }

    /// Returns the current [`IoCountersSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> IoCountersSnapshot {
        self.counters.snapshot()
    }
}

impl EdgeBucketReader for CountingEdgeBucket {
    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, EdgeError> {
        let _guard = self.counters.begin_wave();
        yield_once().await;
        let out = self.objects.get(key).cloned();
        let len = out.as_ref().map_or(0, |b| b.len() as u64);
        self.counters.record_get(len);
        Ok(out)
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, EdgeError> {
        let _guard = self.counters.begin_wave();
        yield_once().await;
        self.counters.record_list();
        let keys: Vec<String> = self
            .objects
            .range(prefix.to_owned()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, _)| k.clone())
            .collect();
        Ok(keys)
    }
}
