//! Bounded worker pool for parallel, fail-closed bundle hashing and staging.
//!
//! Full canonical releases contain tens of thousands of regular files totaling
//! tens of gigabytes. This module parallelizes per-file streaming I/O and
//! SHA-256 computation over a bounded worker pool using [`std::thread::scope`]
//! without adding crate dependencies or exceeding typical `RLIMIT_NOFILE`
//! limits.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};

use anyhow::{Result, anyhow};

/// Maximum number of concurrent hashing/staging worker threads.
///
/// Keeping both thread count and per-worker queue depth bounded guarantees
/// that in-flight open file descriptors remain well below conservative
/// `RLIMIT_NOFILE` limits even on 60,000+ file release bundles.
pub(crate) const MAX_HASH_WORKERS: usize = 16;

/// Maximum queued tasks buffered per worker thread.
const QUEUE_DEPTH_PER_WORKER: usize = 4;

/// Per-worker streaming I/O buffer size (64 KiB).
pub(crate) const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Returns the default bounded worker count for parallel bundle hashing.
#[must_use]
pub fn default_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_HASH_WORKERS)
}

/// Streams `reader` into `writer` using caller-supplied `buffer` and returns
/// the exact number of bytes copied.
///
/// # Errors
///
/// Returns an error if reading from `reader`, writing to `writer`, or
/// accounting the byte count fails.
pub(crate) fn copy_buffered<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    buffer: &mut [u8],
) -> Result<u64> {
    let mut total: u64 = 0;
    loop {
        match reader.read(buffer) {
            Ok(0) => return Ok(total),
            Ok(read) => {
                writer.write_all(&buffer[..read])?;
                let count = u64::try_from(read)?;
                total = total
                    .checked_add(count)
                    .ok_or_else(|| anyhow!("hashed byte count overflow"))?;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

/// Outcome of submitting one task to [`TaskSender`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PushOutcome {
    /// Task was accepted by the bounded queue.
    Accepted,
    /// Pool has already failed closed; the producer should stop walking.
    Aborted,
}

struct QueueState<T, R> {
    queue: VecDeque<(usize, T)>,
    next_sequence: usize,
    closed: bool,
    first_error: Option<(usize, anyhow::Error)>,
    results: Vec<(usize, R)>,
}

struct BoundedPool<T, R> {
    capacity: usize,
    failed: AtomicBool,
    state: Mutex<QueueState<T, R>>,
    not_empty: Condvar,
    not_full: Condvar,
}

impl<T, R> BoundedPool<T, R> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            failed: AtomicBool::new(false),
            state: Mutex::new(QueueState {
                queue: VecDeque::with_capacity(capacity.max(1)),
                next_sequence: 0,
                closed: false,
                first_error: None,
                results: Vec::new(),
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
        }
    }

    fn push(&self, task: T) -> Result<PushOutcome> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow!("parallel capture pool mutex poisoned"))?;
        while guard.queue.len() >= self.capacity
            && !guard.closed
            && !self.failed.load(Ordering::Acquire)
        {
            guard = self
                .not_full
                .wait(guard)
                .map_err(|_| anyhow!("parallel capture pool mutex poisoned"))?;
        }
        if self.failed.load(Ordering::Acquire) || guard.closed {
            return Ok(PushOutcome::Aborted);
        }
        let sequence = guard.next_sequence;
        guard.next_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| anyhow!("parallel capture task sequence overflow"))?;
        guard.queue.push_back((sequence, task));
        self.not_empty.notify_one();
        Ok(PushOutcome::Accepted)
    }

    fn pop(&self) -> Result<Option<(usize, T)>> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow!("parallel capture pool mutex poisoned"))?;
        loop {
            if self.failed.load(Ordering::Acquire) {
                return Ok(None);
            }
            if let Some(item) = guard.queue.pop_front() {
                self.not_full.notify_one();
                return Ok(Some(item));
            }
            if guard.closed {
                return Ok(None);
            }
            guard = self
                .not_empty
                .wait(guard)
                .map_err(|_| anyhow!("parallel capture pool mutex poisoned"))?;
        }
    }

    fn record_result(&self, sequence: usize, value: R) {
        if let Ok(mut guard) = self.state.lock() {
            guard.results.push((sequence, value));
        }
    }

    fn record_error(&self, sequence: usize, error: anyhow::Error) {
        self.failed.store(true, Ordering::Release);
        if let Ok(mut guard) = self.state.lock() {
            let replace = match &guard.first_error {
                Some((existing, _)) => sequence < *existing,
                None => true,
            };
            if replace {
                guard.first_error = Some((sequence, error));
            }
            // Drop queued tasks immediately so held file descriptors are released.
            guard.queue.clear();
        }
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }

    fn close(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.closed = true;
        }
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }
}

/// Producer handle for submitting bounded work into [`run_bounded_pool`].
pub(crate) struct TaskSender<'a, T, R> {
    pool: &'a BoundedPool<T, R>,
}

impl<T, R> TaskSender<'_, T, R> {
    /// Submits one task, blocking when the bounded queue is full.
    ///
    /// Returns [`PushOutcome::Aborted`] as soon as any worker fails closed.
    ///
    /// # Errors
    ///
    /// Returns an error if synchronization state is poisoned or overflows.
    pub(crate) fn push(&self, task: T) -> Result<PushOutcome> {
        self.pool.push(task)
    }
}

struct CloseOnDrop<'a, T, R>(&'a BoundedPool<T, R>);

impl<T, R> Drop for CloseOnDrop<'_, T, R> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Executes a producer-consumer pipeline across `workers` scoped threads.
///
/// The producer runs on the calling thread while `workers` threads consume
/// tasks in parallel, each with its own reusable 64 KiB I/O buffer. On any
/// producer or worker error, remaining work stops promptly and the error is
/// returned fail-closed. Results are returned in exact submission order.
///
/// # Errors
///
/// Returns the producer error if tree traversal fails, or the earliest-sequenced
/// worker error if any worker fails.
pub(crate) fn run_bounded_pool<T, R, P, W>(workers: usize, produce: P, work: W) -> Result<Vec<R>>
where
    T: Send,
    R: Send,
    P: FnOnce(&TaskSender<'_, T, R>) -> Result<()>,
    W: Fn(T, &mut [u8]) -> Result<R> + Sync,
{
    let workers = workers.max(1);
    let capacity = workers.saturating_mul(QUEUE_DEPTH_PER_WORKER);
    let pool = BoundedPool::<T, R>::new(capacity);

    let produce_result = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let pool_ref = &pool;
            let work_ref = &work;
            handles.push(scope.spawn(move || {
                let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
                loop {
                    match pool_ref.pop() {
                        Ok(Some((sequence, task))) => match work_ref(task, &mut buffer) {
                            Ok(result) => pool_ref.record_result(sequence, result),
                            Err(error) => {
                                pool_ref.record_error(sequence, error);
                                break;
                            }
                        },
                        Ok(None) => break,
                        Err(error) => {
                            pool_ref.record_error(usize::MAX, error);
                            break;
                        }
                    }
                }
            }));
        }

        let producer_outcome = {
            let _close_guard = CloseOnDrop(&pool);
            let sender = TaskSender { pool: &pool };
            produce(&sender)
        };

        for handle in handles {
            if handle.join().is_err() {
                pool.record_error(
                    usize::MAX,
                    anyhow!("parallel capture worker thread panicked"),
                );
            }
        }
        producer_outcome
    });

    let mut state = pool
        .state
        .into_inner()
        .map_err(|_| anyhow!("parallel capture pool mutex poisoned"))?;

    produce_result?;
    if let Some((_, worker_error)) = state.first_error.take() {
        return Err(worker_error);
    }

    state.results.sort_by_key(|(sequence, _)| *sequence);
    Ok(state.results.into_iter().map(|(_, value)| value).collect())
}

/// Maps `items` in parallel across up to [`default_worker_count`] threads,
/// preserving input order and failing closed on the first error.
///
/// # Errors
///
/// Returns the lowest-index error produced by `work`, or an error if a worker
/// thread panics or synchronization fails.
pub fn parallel_try_map<T, R, F>(items: Vec<T>, work: F) -> Result<Vec<R>>
where
    T: Send,
    R: Send,
    F: Fn(T) -> Result<R> + Sync,
{
    parallel_try_map_with_workers(items, default_worker_count(), work)
}

/// Maps `items` in parallel across at most `workers` threads, preserving input
/// order and failing closed on the earliest-indexed error.
///
/// # Errors
///
/// Returns the lowest-index error produced by `work`, or an error if a worker
/// thread panics or synchronization fails.
pub fn parallel_try_map_with_workers<T, R, F>(
    items: Vec<T>,
    workers: usize,
    work: F,
) -> Result<Vec<R>>
where
    T: Send,
    R: Send,
    F: Fn(T) -> Result<R> + Sync,
{
    if items.len() <= 1 || workers <= 1 {
        return items.into_iter().map(work).collect();
    }

    let worker_count = workers.min(items.len());
    let pending = Mutex::new(items.into_iter().enumerate());
    let failed = AtomicBool::new(false);
    let results = Mutex::new(Vec::<(usize, R)>::new());
    let first_error = Mutex::new(Option::<(usize, anyhow::Error)>::None);

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let pending_ref = &pending;
            let failed_ref = &failed;
            let results_ref = &results;
            let error_ref = &first_error;
            let work_ref = &work;
            handles.push(scope.spawn(move || {
                loop {
                    if failed_ref.load(Ordering::Acquire) {
                        break;
                    }
                    let next = match pending_ref.lock() {
                        Ok(mut iter) => iter.next(),
                        Err(_) => {
                            failed_ref.store(true, Ordering::Release);
                            if let Ok(mut err) = error_ref.lock() {
                                *err = Some((
                                    usize::MAX,
                                    anyhow!("parallel map queue mutex poisoned"),
                                ));
                            }
                            break;
                        }
                    };
                    let Some((index, item)) = next else {
                        break;
                    };
                    match work_ref(item) {
                        Ok(value) => {
                            if let Ok(mut guard) = results_ref.lock() {
                                guard.push((index, value));
                            }
                        }
                        Err(error) => {
                            failed_ref.store(true, Ordering::Release);
                            if let Ok(mut guard) = error_ref.lock() {
                                let replace = match guard.as_ref() {
                                    Some((existing, _)) => index < *existing,
                                    None => true,
                                };
                                if replace {
                                    *guard = Some((index, error));
                                }
                            }
                            break;
                        }
                    }
                }
            }));
        }

        for handle in handles {
            if handle.join().is_err() {
                failed.store(true, Ordering::Release);
                if let Ok(mut guard) = first_error.lock()
                    && guard.is_none()
                {
                    *guard = Some((usize::MAX, anyhow!("parallel map worker thread panicked")));
                }
            }
        }
    });

    if let Some((_, error)) = first_error
        .into_inner()
        .map_err(|_| anyhow!("parallel map error mutex poisoned"))?
    {
        return Err(error);
    }

    let mut collected = results
        .into_inner()
        .map_err(|_| anyhow!("parallel map results mutex poisoned"))?;
    collected.sort_by_key(|(index, _)| *index);
    Ok(collected.into_iter().map(|(_, value)| value).collect())
}
