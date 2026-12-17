//! Micro- and macro-benchmark suite registry and runner orchestration.

pub mod macro_suites;
pub mod micro;
pub mod scale;
pub mod surfaces;

use std::future::Future;

use thiserror::Error;

use crate::metrics::{
    AllocTracker, BenchMeasurement, BenchReceipt, BenchTimer, IoCountersSnapshot,
    RECEIPT_SCHEMA_VERSION, summarize_samples,
};

/// Error returned when constructing fixtures or executing a benchmark suite.
#[derive(Debug, Error)]
pub enum BenchError {
    /// Failed to construct or run a benchmark fixture.
    #[error("benchmark `{bench}` failed: {detail}")]
    Fixture {
        /// Benchmark or suite identifier.
        bench: &'static str,
        /// Human-readable failure reason.
        detail: String,
    },

    /// Filesystem or serialization I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON receipt encoding or decoding error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Execution scale controlling iteration counts and fixture sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchConfig {
    /// When `true`, shrink iteration counts and large dataset sizes so the
    /// complete suite completes in well under a few seconds (for CI unit tests).
    pub quick: bool,
    /// Optional substring filter matching either suite or benchmark name.
    pub filter: Option<&'static str>,
}

impl BenchConfig {
    /// Full reproducible benchmark profile for baseline / after captures.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            quick: false,
            filter: None,
        }
    }

    /// Fast smoke profile suitable for `cargo test` and Bazel `rust_test`.
    #[must_use]
    pub const fn quick() -> Self {
        Self {
            quick: true,
            filter: None,
        }
    }

    /// Returns whether a benchmark `(suite, name)` matches the optional filter.
    #[must_use]
    pub fn matches_str(filter: Option<&str>, suite: &str, name: &str) -> bool {
        let Some(f) = filter else {
            return true;
        };
        suite.contains(f) || name.contains(f)
    }
}

/// Runs a synchronous benchmark closure with warmup, per-iteration timing,
/// and allocation tracking.
///
/// # Errors
///
/// Propagates any [`BenchError`] returned by `body`.
pub fn measure_sync<F>(
    suite: &str,
    name: &str,
    warmup: usize,
    iterations: usize,
    bytes_per_op: u64,
    tracker: &dyn AllocTracker,
    mut body: F,
) -> Result<BenchMeasurement, BenchError>
where
    F: FnMut() -> Result<(), BenchError>,
{
    for _ in 0..warmup {
        body()?;
    }

    let mut samples = Vec::with_capacity(iterations);
    tracker.reset_window();
    for _ in 0..iterations {
        let timer = BenchTimer::start();
        body()?;
        samples.push(timer.elapsed_ns());
    }
    let alloc = tracker.snapshot_window();

    Ok(summarize_samples(
        suite,
        name,
        bytes_per_op,
        samples,
        IoCountersSnapshot::default(),
        alloc,
    ))
}

/// Runs an asynchronous benchmark closure with warmup, per-iteration timing,
/// per-operation I/O counter capture, and allocation tracking.
///
/// # Errors
///
/// Propagates any [`BenchError`] returned by `body`.
#[allow(clippy::too_many_arguments)]
pub async fn measure_async<F, Fut>(
    suite: &str,
    name: &str,
    warmup: usize,
    iterations: usize,
    bytes_per_op: u64,
    tracker: &dyn AllocTracker,
    mut body: F,
) -> Result<BenchMeasurement, BenchError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<IoCountersSnapshot, BenchError>>,
{
    for _ in 0..warmup {
        let _ = body().await?;
    }

    let mut samples = Vec::with_capacity(iterations);
    let mut last_io = IoCountersSnapshot::default();
    tracker.reset_window();
    for _ in 0..iterations {
        let timer = BenchTimer::start();
        let io = body().await?;
        samples.push(timer.elapsed_ns());
        last_io = io;
    }
    let alloc = tracker.snapshot_window();

    Ok(summarize_samples(
        suite,
        name,
        bytes_per_op,
        samples,
        last_io,
        alloc,
    ))
}

/// Runs all selected micro- and macro-benchmark suites and returns a complete
/// [`BenchReceipt`].
///
/// # Errors
///
/// Returns [`BenchError`] if any fixture setup or benchmark iteration fails.
pub async fn run_all_suites(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
) -> Result<BenchReceipt, BenchError> {
    let mut measurements = Vec::new();
    micro::run_micro_suites(quick, filter, tracker, &mut measurements)?;
    macro_suites::run_macro_suites(quick, filter, tracker, &mut measurements).await?;
    surfaces::run_surface_suites(quick, filter, tracker, &mut measurements).await?;
    scale::run_scale_suites(quick, filter, tracker, &mut measurements).await?;

    Ok(BenchReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION,
        profile: if quick {
            "quick".to_owned()
        } else {
            "standard".to_owned()
        },
        measurements,
    })
}

/// Deterministic pseudo-random byte generator (SplitMix64) so every benchmark
/// payload is 100% reproducible across runs with zero host entropy.
#[must_use]
pub fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state = seed;
    let mut idx = 0usize;
    while idx < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - idx).min(8);
        out[idx..idx + take].copy_from_slice(&bytes[..take]);
        idx += take;
    }
    out
}

/// Semi-compressible structured payload generator (mixed repeated records +
/// pseudo-random slices) realistic for Zstd pack benchmarking.
#[must_use]
pub fn compressible_bytes(seed: u64, len: usize) -> Vec<u8> {
    let block = deterministic_bytes(seed, 512);
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u64;
    while out.len() < len {
        let rem = len - out.len();
        if counter.is_multiple_of(3) {
            let take = rem.min(block.len());
            out.extend_from_slice(&block[..take]);
        } else {
            let tag = counter.to_le_bytes();
            let take = rem.min(64);
            for i in 0..take {
                out.push(block[(i + (counter as usize * 13)) % block.len()] ^ tag[i % 8]);
            }
        }
        counter = counter.wrapping_add(1);
    }
    out
}
