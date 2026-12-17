//! Zero-dependency hermetic micro- and macro-benchmark suite for Terrane.
//!
//! # Module map
//!
//! - [`metrics`]: Fixed-point integer throughput (`MiB/s`, `ops/s`), latency
//!   percentiles (`min`/`p50`/`p95`/`p99`/`max`), Linux `VmHWM` reader,
//!   allocation tracking interface, deterministic CSV/JSON receipts, and
//!   baseline comparison tables.
//! - [`counting`]: Thin [`CountingStore`] (`ObjectStore` wrapper) and
//!   [`CountingEdgeBucket`] (`EdgeBucketReader` wrapper) capturing exact I/O
//!   call counts, bytes transferred, and sequential RTT wave depth.
//! - [`suites`]: Micro-benchmarks (`chunk_hash`, `pack_codec`, `cbor_format`,
//!   `catalog_ops`), macro-benchmarks (`compact_gc`, `gateway_http`,
//!   `edge_rtt`, `host_stack`), all four protocol surfaces (`surfaces`: Nix,
//!   REAPI v2, OCI v1.1, Actions Cache v2), and scale hot-path suites
//!   (`edge_extended`, `authz_replay`, `host_cache_scale`, `scale_compact_gc`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod counting;
pub mod metrics;
pub mod suites;

pub use counting::{CountingEdgeBucket, CountingStore, IoCounters};
pub use metrics::{
    AllocSnapshot, AllocTracker, BenchMeasurement, BenchReceipt, IoCountersSnapshot,
    NoopAllocTracker, RECEIPT_SCHEMA_VERSION, compare_receipts, render_csv, render_summary_table,
};
pub use suites::{BenchConfig, BenchError, run_all_suites};

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn quick_benchmark_suite_runs_and_round_trips_receipt() {
        let receipt = run_all_suites(true, None, &NoopAllocTracker).await;
        let Ok(receipt) = receipt else {
            panic!("quick suite failed: {:?}", receipt.err());
        };
        assert_eq!(receipt.schema_version, RECEIPT_SCHEMA_VERSION);
        assert_eq!(receipt.profile, "quick");
        assert!(
            receipt.measurements.len() >= 25,
            "expected at least 25 benchmarks, got {}",
            receipt.measurements.len()
        );

        let csv = render_csv(&receipt);
        assert!(csv.starts_with("suite,name,iterations,"));
        assert_eq!(csv.lines().count(), receipt.measurements.len() + 1);

        let Ok(json) = serde_json::to_string_pretty(&receipt) else {
            panic!("serialize receipt");
        };
        let Ok(decoded) = serde_json::from_str::<BenchReceipt>(&json) else {
            panic!("deserialize receipt");
        };
        assert_eq!(decoded, receipt);

        let diff = compare_receipts(&receipt, &decoded);
        assert!(diff.contains("| Suite | Benchmark |"));
        assert!(diff.contains("compact_incremental_1k"));
        assert!(diff.contains("edge_catalog_get_hit"));
        assert!(diff.contains("fuse_getattr_5k"));
        assert!(diff.contains("surface_nix_serve"));
        assert!(diff.contains("surface_reapi_read"));
        assert!(diff.contains("surface_oci_serve"));
        assert!(diff.contains("surface_actions_v2_download"));
        assert!(diff.contains("edge_presign_batch_8"));
        assert!(diff.contains("edge_catalog_get_latest_miss"));
        assert!(diff.contains("sharded_replay_concurrent_8t"));
        assert!(diff.contains("cached_s3fifo_evict_16k"));
        assert!(diff.contains("cached_lease_16k_keys"));
        assert!(diff.contains("compact_retention_pack_dir_50k"));
        assert!(diff.contains("gc_1000_manifests_cycle"));
    }
}
