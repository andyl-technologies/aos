//! Fixed-point integer benchmark metrics, latency percentiles, CSV/JSON
//! receipt formatting, and baseline comparison tables.
//!
//! All arithmetic is strictly integer (`u64`/`u128`) so the crate complies
//! with the workspace `float_arithmetic = "deny"` lint while preserving
//! two-decimal fixed-point precision (`*_x100`) for `MiB/s`, `ops/s`, and
//! speedup ratios.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Current JSON receipt schema version.
pub const RECEIPT_SCHEMA_VERSION: u32 = 1;

/// Allocation counter snapshot captured around a measured benchmark run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllocSnapshot {
    /// Total heap allocations (`alloc` + `alloc_zeroed` + `realloc`) during the window.
    pub alloc_count: u64,
    /// Total heap bytes requested during the window.
    pub alloc_bytes: u64,
    /// Peak live heap bytes observed during the window.
    pub peak_live_heap_bytes: u64,
}

/// Pluggable allocation tracker interface implemented by the binary's
/// `#[global_allocator]` wrapper and by [`NoopAllocTracker`] in library tests.
pub trait AllocTracker: Send + Sync {
    /// Resets per-benchmark allocation counters and peak tracking before a run.
    fn reset_window(&self);

    /// Captures the allocation counts and peak live bytes since [`Self::reset_window`].
    fn snapshot_window(&self) -> AllocSnapshot;
}

/// Zero-overhead no-op [`AllocTracker`] used when no custom global allocator
/// is installed (for example in unit tests).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAllocTracker;

impl AllocTracker for NoopAllocTracker {
    fn reset_window(&self) {}

    fn snapshot_window(&self) -> AllocSnapshot {
        AllocSnapshot::default()
    }
}

/// Snapshot of object-store or edge-bucket I/O amplification counters for one
/// measured iteration (averaged or exact per-op counts).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoCountersSnapshot {
    /// Number of prefix `LIST` calls issued.
    pub list_calls: u64,
    /// Number of full-object `GET` calls issued.
    pub get_calls: u64,
    /// Total bytes returned by full-object `GET` calls.
    pub get_bytes: u64,
    /// Number of ranged `GET` calls issued.
    pub get_range_calls: u64,
    /// Total bytes returned by ranged `GET` calls.
    pub get_range_bytes: u64,
    /// Number of conditional `CREATE` calls issued.
    pub create_calls: u64,
    /// Number of conditional `SWAP` calls issued.
    pub swap_calls: u64,
    /// Number of `DELETE` calls issued.
    pub delete_calls: u64,
    /// Number of `HEAD` calls issued.
    pub head_calls: u64,
    /// Sequential round-trip wave depth observed across overlapping async calls.
    pub sequential_rtt_depth: u64,
}

impl IoCountersSnapshot {
    /// Returns the total number of store requests across all operations.
    #[must_use]
    pub const fn total_calls(&self) -> u64 {
        self.list_calls
            .saturating_add(self.get_calls)
            .saturating_add(self.get_range_calls)
            .saturating_add(self.create_calls)
            .saturating_add(self.swap_calls)
            .saturating_add(self.delete_calls)
            .saturating_add(self.head_calls)
    }

    /// Returns the total bytes transferred by both full and ranged `GET` calls.
    #[must_use]
    pub const fn total_get_bytes(&self) -> u64 {
        self.get_bytes.saturating_add(self.get_range_bytes)
    }
}

/// Complete measurement record for one benchmark case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchMeasurement {
    /// Logical suite name (`chunk_hash`, `pack_codec`, `compact_gc`, etc.).
    pub suite: String,
    /// Unique benchmark identifier within the suite.
    pub name: String,
    /// Number of timed iterations executed (excluding warmup).
    pub iterations: u64,
    /// Logical payload bytes processed per iteration (`0` for non-byte ops).
    pub bytes_per_op: u64,
    /// Minimum iteration latency in nanoseconds.
    pub min_ns: u64,
    /// Median (50th percentile) iteration latency in nanoseconds.
    pub p50_ns: u64,
    /// 95th percentile iteration latency in nanoseconds.
    pub p95_ns: u64,
    /// 99th percentile iteration latency in nanoseconds.
    pub p99_ns: u64,
    /// Maximum iteration latency in nanoseconds.
    pub max_ns: u64,
    /// Sum of timed iteration latencies in nanoseconds.
    pub total_ns: u64,
    /// Fixed-point throughput in hundredths of `MiB/s` (`0` when `bytes_per_op == 0`).
    pub mib_per_sec_x100: u64,
    /// Fixed-point operation rate in hundredths of `ops/s`.
    pub ops_per_sec_x100: u64,
    /// Per-operation I/O amplification counters captured on a clean iteration.
    pub io: IoCountersSnapshot,
    /// Per-operation allocation counters averaged across measured iterations.
    pub alloc: AllocSnapshot,
    /// Process peak resident set size (`VmHWM` in KiB) read from `/proc/self/status`.
    pub vm_hwm_kib: u64,
}

/// Deterministic JSON receipt aggregating all benchmark measurements from a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchReceipt {
    /// Receipt format version ([`RECEIPT_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Execution profile (`"quick"` or `"standard"`).
    pub profile: String,
    /// Ordered list of measurements.
    pub measurements: Vec<BenchMeasurement>,
}

/// Monotonic timer wrapper isolating `Instant::now` / `Instant::elapsed` for
/// benchmark measurement (explicitly allowed outside deterministic state paths).
#[derive(Debug, Clone, Copy)]
pub struct BenchTimer {
    start: Instant,
}

impl BenchTimer {
    /// Starts a monotonic timer.
    #[must_use]
    #[allow(clippy::disallowed_methods)]
    pub fn start() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    /// Returns elapsed time in nanoseconds since [`Self::start`].
    #[must_use]
    #[allow(clippy::disallowed_methods)]
    pub fn elapsed_ns(self) -> u64 {
        u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

/// Reads Linux `/proc/self/status` `VmHWM` (peak RSS) in KiB, returning `0` on
/// platforms or environments where `/proc/self/status` is unavailable.
#[must_use]
pub fn read_vm_hwm_kib() -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let trimmed = rest.trim();
            if let Some(num_str) = trimmed.split_whitespace().next()
                && let Ok(val) = num_str.parse::<u64>()
            {
                return val;
            }
        }
    }
    0
}

/// Computes an integer percentile from a non-empty sorted nanosecond slice
/// using nearest-rank indexing (`ceil(pct / 100 * n) - 1`).
#[must_use]
pub fn percentile_sorted(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let n = sorted.len();
    let rank = (n.saturating_mul(pct)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n - 1);
    sorted[idx]
}

/// Computes fixed-point `MiB/s * 100` using pure 128-bit integer arithmetic.
#[must_use]
pub fn compute_mib_per_sec_x100(total_bytes: u64, total_ns: u64) -> u64 {
    if total_bytes == 0 || total_ns == 0 {
        return 0;
    }
    // bytes / ns * 1e9 / 2^20 * 100 = bytes * 100_000_000_000 / (total_ns * 1_048_576)
    let numerator = u128::from(total_bytes).saturating_mul(100_000_000_000u128);
    let denominator = u128::from(total_ns).saturating_mul(1_048_576u128);
    if denominator == 0 {
        return 0;
    }
    u64::try_from(numerator / denominator).unwrap_or(u64::MAX)
}

/// Computes fixed-point `ops/s * 100` using pure 128-bit integer arithmetic.
#[must_use]
pub fn compute_ops_per_sec_x100(iterations: u64, total_ns: u64) -> u64 {
    if iterations == 0 || total_ns == 0 {
        return 0;
    }
    let numerator = u128::from(iterations).saturating_mul(100_000_000_000u128);
    let denominator = u128::from(total_ns);
    u64::try_from(numerator / denominator).unwrap_or(u64::MAX)
}

/// Builds a [`BenchMeasurement`] from raw per-iteration nanosecond samples.
#[must_use]
pub fn summarize_samples(
    suite: &str,
    name: &str,
    bytes_per_op: u64,
    mut samples_ns: Vec<u64>,
    io: IoCountersSnapshot,
    raw_alloc: AllocSnapshot,
) -> BenchMeasurement {
    let iterations = samples_ns.len() as u64;
    let total_ns: u64 = samples_ns.iter().copied().fold(0u64, u64::saturating_add);
    samples_ns.sort_unstable();

    let min_ns = samples_ns.first().copied().unwrap_or(0);
    let p50_ns = percentile_sorted(&samples_ns, 50);
    let p95_ns = percentile_sorted(&samples_ns, 95);
    let p99_ns = percentile_sorted(&samples_ns, 99);
    let max_ns = samples_ns.last().copied().unwrap_or(0);

    let total_bytes = bytes_per_op.saturating_mul(iterations);
    let mib_per_sec_x100 = compute_mib_per_sec_x100(total_bytes, total_ns);
    let ops_per_sec_x100 = compute_ops_per_sec_x100(iterations, total_ns);

    let div = iterations.max(1);
    let alloc = AllocSnapshot {
        alloc_count: raw_alloc.alloc_count / div,
        alloc_bytes: raw_alloc.alloc_bytes / div,
        peak_live_heap_bytes: raw_alloc.peak_live_heap_bytes,
    };

    BenchMeasurement {
        suite: suite.to_owned(),
        name: name.to_owned(),
        iterations,
        bytes_per_op,
        min_ns,
        p50_ns,
        p95_ns,
        p99_ns,
        max_ns,
        total_ns,
        mib_per_sec_x100,
        ops_per_sec_x100,
        io,
        alloc,
        vm_hwm_kib: read_vm_hwm_kib(),
    }
}

/// Formats a fixed-point `x100` integer with two decimal digits (`12345` -> `"123.45"`).
#[must_use]
pub fn format_x100(val: u64) -> String {
    format!("{}.{:02}", val / 100, val % 100)
}

/// Formats a latency in nanoseconds into a compact human-readable string using
/// integer fixed-point formatting (`ns`, `us`, `ms`, `s`).
#[must_use]
pub fn format_ns(ns: u64) -> String {
    if ns < 1_000 {
        format!("{ns}ns")
    } else if ns < 1_000_000 {
        let us_x10 = ns / 100;
        format!("{}.{}us", us_x10 / 10, us_x10 % 10)
    } else if ns < 1_000_000_000 {
        let ms_x100 = ns / 10_000;
        format!("{}.{:02}ms", ms_x100 / 100, ms_x100 % 100)
    } else {
        let s_x100 = ns / 10_000_000;
        format!("{}.{:02}s", s_x100 / 100, s_x100 % 100)
    }
}

/// Renders all measurements in `receipt` as deterministic CSV (`measurements.csv`).
#[must_use]
pub fn render_csv(receipt: &BenchReceipt) -> String {
    let mut out = String::from(
        "suite,name,iterations,bytes_per_op,min_ns,p50_ns,p95_ns,p99_ns,max_ns,mib_per_sec,ops_per_sec,list_calls,get_calls,get_bytes,get_range_calls,get_range_bytes,create_calls,swap_calls,delete_calls,rtt_depth,alloc_count,alloc_bytes,peak_live_heap_bytes,vm_hwm_kib\n",
    );
    for m in &receipt.measurements {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            m.suite,
            m.name,
            m.iterations,
            m.bytes_per_op,
            m.min_ns,
            m.p50_ns,
            m.p95_ns,
            m.p99_ns,
            m.max_ns,
            format_x100(m.mib_per_sec_x100),
            format_x100(m.ops_per_sec_x100),
            m.io.list_calls,
            m.io.get_calls,
            m.io.get_bytes,
            m.io.get_range_calls,
            m.io.get_range_bytes,
            m.io.create_calls,
            m.io.swap_calls,
            m.io.delete_calls,
            m.io.sequential_rtt_depth,
            m.alloc.alloc_count,
            m.alloc.alloc_bytes,
            m.alloc.peak_live_heap_bytes,
            m.vm_hwm_kib,
        );
    }
    out
}

/// Renders a concise summary table of one [`BenchReceipt`].
#[must_use]
pub fn render_summary_table(receipt: &BenchReceipt) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "| Suite | Benchmark | p50 | p99 | MiB/s | ops/s | IO calls | GET bytes | RTT | Allocs | Peak Heap |"
    );
    let _ = writeln!(
        out,
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for m in &receipt.measurements {
        let mib = if m.bytes_per_op > 0 {
            format_x100(m.mib_per_sec_x100)
        } else {
            "-".to_owned()
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            m.suite,
            m.name,
            format_ns(m.p50_ns),
            format_ns(m.p99_ns),
            mib,
            format_x100(m.ops_per_sec_x100),
            m.io.total_calls(),
            m.io.total_get_bytes(),
            m.io.sequential_rtt_depth,
            m.alloc.alloc_count,
            m.alloc.peak_live_heap_bytes,
        );
    }
    out
}

/// Formats an integer speedup ratio `base / cur` as `N.NNx` (`1.00x` when equal).
#[must_use]
fn format_speedup_x100(base: u64, cur: u64) -> String {
    if base == 0 || cur == 0 {
        return "-".to_owned();
    }
    let ratio_x100 =
        u64::try_from(u128::from(base).saturating_mul(100) / u128::from(cur)).unwrap_or(u64::MAX);
    format!("{}x", format_x100(ratio_x100))
}

/// Formats a signed percentage delta `((cur - base) / base) * 100` using integer math.
#[must_use]
fn format_pct_delta(base: u64, cur: u64) -> String {
    if base == 0 {
        if cur == 0 {
            return "0.0%".to_owned();
        }
        return "+inf".to_owned();
    }
    if cur >= base {
        let diff = cur - base;
        let pct_x10 = u64::try_from(u128::from(diff).saturating_mul(1000) / u128::from(base))
            .unwrap_or(u64::MAX);
        format!("+{}.{}%", pct_x10 / 10, pct_x10 % 10)
    } else {
        let diff = base - cur;
        let pct_x10 = u64::try_from(u128::from(diff).saturating_mul(1000) / u128::from(base))
            .unwrap_or(u64::MAX);
        format!("-{}.{}%", pct_x10 / 10, pct_x10 % 10)
    }
}

/// Compares `current` against `baseline` and produces a deterministic Markdown
/// diff table covering p50/p99 latency, throughput, I/O amplification, RTTs,
/// and allocation counts.
#[must_use]
pub fn compare_receipts(baseline: &BenchReceipt, current: &BenchReceipt) -> String {
    let base_map: BTreeMap<(&str, &str), &BenchMeasurement> = baseline
        .measurements
        .iter()
        .map(|m| ((m.suite.as_str(), m.name.as_str()), m))
        .collect();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "| Suite | Benchmark | p50 base -> now (speedup) | p99 base -> now | Throughput / ops/s | IO calls | GET bytes | RTT | Allocs |"
    );
    let _ = writeln!(
        out,
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    );

    for cur in &current.measurements {
        let key = (cur.suite.as_str(), cur.name.as_str());
        let Some(base) = base_map.get(&key) else {
            let _ = writeln!(
                out,
                "| {} | {} | new -> {} | new -> {} | {} ops/s | {} | {} | {} | {} |",
                cur.suite,
                cur.name,
                format_ns(cur.p50_ns),
                format_ns(cur.p99_ns),
                format_x100(cur.ops_per_sec_x100),
                cur.io.total_calls(),
                cur.io.total_get_bytes(),
                cur.io.sequential_rtt_depth,
                cur.alloc.alloc_count,
            );
            continue;
        };

        let p50_str = format!(
            "{} -> {} ({})",
            format_ns(base.p50_ns),
            format_ns(cur.p50_ns),
            format_speedup_x100(base.p50_ns, cur.p50_ns),
        );
        let p99_str = format!(
            "{} -> {} ({})",
            format_ns(base.p99_ns),
            format_ns(cur.p99_ns),
            format_speedup_x100(base.p99_ns, cur.p99_ns),
        );
        let tput_str = if cur.bytes_per_op > 0 {
            format!(
                "{} -> {} MiB/s ({})",
                format_x100(base.mib_per_sec_x100),
                format_x100(cur.mib_per_sec_x100),
                format_pct_delta(base.mib_per_sec_x100, cur.mib_per_sec_x100),
            )
        } else {
            format!(
                "{} -> {} ops/s ({})",
                format_x100(base.ops_per_sec_x100),
                format_x100(cur.ops_per_sec_x100),
                format_pct_delta(base.ops_per_sec_x100, cur.ops_per_sec_x100),
            )
        };
        let io_calls_str = if base.io.total_calls() == 0 && cur.io.total_calls() == 0 {
            "-".to_owned()
        } else {
            format!(
                "{} -> {} ({})",
                base.io.total_calls(),
                cur.io.total_calls(),
                format_pct_delta(base.io.total_calls(), cur.io.total_calls()),
            )
        };
        let get_bytes_str = if base.io.total_get_bytes() == 0 && cur.io.total_get_bytes() == 0 {
            "-".to_owned()
        } else {
            format!(
                "{} -> {} ({})",
                base.io.total_get_bytes(),
                cur.io.total_get_bytes(),
                format_pct_delta(base.io.total_get_bytes(), cur.io.total_get_bytes()),
            )
        };
        let rtt_str = if base.io.sequential_rtt_depth == 0 && cur.io.sequential_rtt_depth == 0 {
            "-".to_owned()
        } else {
            format!(
                "{} -> {} ({})",
                base.io.sequential_rtt_depth,
                cur.io.sequential_rtt_depth,
                format_pct_delta(base.io.sequential_rtt_depth, cur.io.sequential_rtt_depth),
            )
        };
        let alloc_str = if base.alloc.alloc_count == 0 && cur.alloc.alloc_count == 0 {
            "-".to_owned()
        } else {
            format!(
                "{} -> {} ({})",
                base.alloc.alloc_count,
                cur.alloc.alloc_count,
                format_pct_delta(base.alloc.alloc_count, cur.alloc.alloc_count),
            )
        };

        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            cur.suite,
            cur.name,
            p50_str,
            p99_str,
            tput_str,
            io_calls_str,
            get_bytes_str,
            rtt_str,
            alloc_str,
        );
    }

    out
}
