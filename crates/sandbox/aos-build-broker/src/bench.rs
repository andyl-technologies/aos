//! Reproducible latency microbenchmark suite for `aos-build-broker`.
//!
//! Measures `min`, `p50`, `p99`, and `max` latency in integer microseconds
//! across four hot-path broker workloads:
//!
//! 1. Ephemeral direct-PID-1 [`aos_sandbox_core::spec::Spec`] + `unit::argv` +
//!    `unit::properties` planning.
//! 2. Scoped `.trnindex` compilation via [`terrane_index::IndexBuilder::compile`]
//!    and [`terrane_index::IndexView::validate_mount`] for a 64-path virtual
//!    `/nix/store`.
//! 3. Live Unix-socket Nix worker wire round-trip (`Handshake` +
//!    `AddTextToStore` + `IsValidPath` + `QueryPathInfo`).
//! 4. REAPI v2 `closure.json` validation and ephemeral action [`aos_sandbox_core::spec::Spec`]
//!    planning.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aos_sandbox_core::unit::{UnitHost, argv, properties};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use terrane_catalog::provenance::Variant;
use terrane_catalog::wal::EntryKind;
use terrane_core::base::{ContentRef, Digest};
use terrane_core::tree::Node;
use terrane_index::{IndexBuilder, IndexView};
use terrane_nar::{StorePath, base32};
use terrane_surfaces::nix::catalog::{NIX_NAMESPACE, NixBinding};
use terrane_surfaces::reapi::{DigestAlg, digest_of};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use crate::drv::{Derivation, DrvOutput, plan_ephemeral_build_spec};
use crate::nix_wire::{
    NixWireClient, NixWorkerState, RejectingBuildExecutor, serve_nix_worker_socket,
};
use crate::reapi_exec::{
    ClosureManifest, ClosureManifestEntry, ReapiAction, extract_and_validate_closure,
    plan_action_spec,
};
use crate::scope::{BuildScope, SessionStoreEntry};
use crate::{BrokerError, DEFAULT_EPHEMERAL_BASE};

/// Summary statistics (in integer microseconds) for one benchmarked workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyStats {
    /// Number of measured iterations.
    pub iterations: usize,
    /// Minimum observed latency in microseconds.
    pub min_us: u64,
    /// Median (`p50`) latency in microseconds.
    pub p50_us: u64,
    /// Tail (`p99`) latency in microseconds.
    pub p99_us: u64,
    /// Maximum observed latency in microseconds.
    pub max_us: u64,
}

impl LatencyStats {
    /// Computes [`LatencyStats`] from a non-empty slice of microsecond samples.
    #[must_use]
    pub fn from_samples(mut samples_us: Vec<u64>) -> Self {
        if samples_us.is_empty() {
            return Self {
                iterations: 0,
                min_us: 0,
                p50_us: 0,
                p99_us: 0,
                max_us: 0,
            };
        }
        samples_us.sort_unstable();
        let n = samples_us.len();
        let p50_idx = (n - 1) / 2;
        let p99_idx = ((n - 1) * 99) / 100;
        Self {
            iterations: n,
            min_us: samples_us[0],
            p50_us: samples_us[p50_idx],
            p99_us: samples_us[p99_idx],
            max_us: samples_us[n - 1],
        }
    }
}

/// Complete report returned by [`run_benchmarks`] and [`run_benchmarks_async`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkReport {
    /// Iteration count executed per benchmark.
    pub iterations: usize,
    /// Ephemeral direct-PID-1 `Spec` + `unit::argv` + `unit::properties` planning.
    pub ephemeral_spec_planning: LatencyStats,
    /// Scoped `.trnindex` compile + `IndexView::validate_mount` for 64 store paths.
    pub scoped_trnindex_compile_validate_64: LatencyStats,
    /// Live Unix-socket Nix worker wire round-trip (`Handshake` + `AddTextToStore`
    /// + `IsValidPath` + `QueryPathInfo`).
    pub nix_wire_roundtrip: LatencyStats,
    /// REAPI v2 `closure.json` validation & action planning.
    pub reapi_closure_validate_plan: LatencyStats,
}

// Benchmark harness wall-clock timing is intentionally isolated here and never
// enters deterministic Crucible state paths.
#[allow(clippy::disallowed_methods)]
fn time_sync<F, T>(f: F) -> (Duration, T)
where
    F: FnOnce() -> T,
{
    let start = Instant::now();
    let out = f();
    (start.elapsed(), out)
}

#[allow(clippy::disallowed_methods)]
async fn time_async<Fut, T>(fut: Fut) -> (Duration, T)
where
    Fut: std::future::Future<Output = T>,
{
    let start = Instant::now();
    let out = fut.await;
    (start.elapsed(), out)
}

fn duration_to_us(dur: Duration) -> u64 {
    u64::try_from(dur.as_micros()).unwrap_or(u64::MAX)
}

fn bench_ephemeral_spec_planning(iterations: usize) -> LatencyStats {
    let mut outputs = BTreeMap::new();
    outputs.insert(
        "out".to_string(),
        DrvOutput {
            path: "/nix/store/11111111111111111111111111111111-app-1.0".to_string(),
            hash_algo: String::new(),
            hash: String::new(),
        },
    );
    let drv = Derivation {
        outputs,
        input_drvs: BTreeMap::new(),
        input_srcs: vec![
            "/nix/store/22222222222222222222222222222222-glibc-2.40".to_string(),
            "/nix/store/33333333333333333333333333333333-gcc-14".to_string(),
        ],
        platform: "x86_64-linux".to_string(),
        builder: "/nix/store/44444444444444444444444444444444-bash/bin/bash".to_string(),
        args: vec!["-e".to_string(), "builder.sh".to_string()],
        env: BTreeMap::from([
            ("NAME".to_string(), "app-1.0".to_string()),
            ("SYSTEM".to_string(), "x86_64-linux".to_string()),
        ]),
    };
    let host = UnitHost {
        id: 1001,
        slot: 7,
        uid_base: 100_000,
        init: "/nix/store/55555555555555555555555555555555-aos-sbx-init".to_string(),
    };

    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let (elapsed, (_args, _props)) = time_sync(|| {
            let spec = plan_ephemeral_build_spec(
                Some(42),
                &drv,
                drv.input_srcs.clone(),
                DEFAULT_EPHEMERAL_BASE,
                "private/ci",
                false,
            );
            let args = argv(&host, &spec);
            let props = properties(&host, &spec);
            (args, props)
        });
        samples.push(duration_to_us(elapsed));
    }
    LatencyStats::from_samples(samples)
}

fn project_virtual_store_tree(closure: &BTreeMap<Vec<u8>, NixBinding>) -> Node {
    let mut entries: BTreeMap<Vec<u8>, Node> = BTreeMap::new();
    for binding in closure.values() {
        entries.insert(
            binding.store_path.base(),
            Node::File {
                executable: false,
                size: binding.nar_size,
                content: ContentRef::Inline(binding.nar_hash),
            },
        );
    }
    Node::Dir(entries.into_iter().collect())
}

fn bench_scoped_trnindex_64(iterations: usize) -> Result<LatencyStats, BrokerError> {
    let mut closure: BTreeMap<Vec<u8>, NixBinding> = BTreeMap::new();
    for idx in 0..64u32 {
        let seed = format!("bench-store-path-{idx:04}");
        let digest = Sha256::digest(seed.as_bytes());
        let mut folded = [0u8; 20];
        for (i, &b) in digest.iter().enumerate() {
            folded[i % 20] ^= b;
        }
        let hash_bytes = base32::encode(&folded);
        let name = format!("pkg-{idx:02}-1.0.0").into_bytes();
        let sp = StorePath {
            hash: hash_bytes.clone(),
            name,
        };
        let d = Digest::new(*blake3::hash(seed.as_bytes()).as_bytes());
        let binding = NixBinding {
            store_path: sp,
            nar_hash: d,
            nar_size: 4096,
            refs: Vec::new(),
            narinfo: Vec::new(),
            variant: Variant {
                ns: NIX_NAMESPACE.to_vec(),
                key: hash_bytes.clone(),
                variant_id: d,
                content_id: d,
                unsigned_payload_hash: d,
                writer_token_id: Digest::ZERO,
                raw_signature: Vec::new(),
                labels: Vec::new(),
                attested_at: 1,
                metadata: Vec::new(),
                kind: EntryKind::Live,
            },
        };
        closure.insert(hash_bytes, binding);
    }

    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let (elapsed, res) = time_sync(|| -> Result<usize, BrokerError> {
            let root = project_virtual_store_tree(&closure);
            let index_bytes = IndexBuilder::compile(&root, |cref| match cref {
                ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
            })
            .map_err(|e| BrokerError::Config(format!("compile trnindex: {e}")))?;
            let view = IndexView::validate_mount(&index_bytes)
                .map_err(|e| BrokerError::Config(format!("validate trnindex: {e}")))?;
            Ok(usize::from(view.lookup_child(0, b"nonexistent").is_none()) + index_bytes.len())
        });
        let _count = res?;
        samples.push(duration_to_us(elapsed));
    }
    Ok(LatencyStats::from_samples(samples))
}

async fn bench_nix_wire_roundtrip(iterations: usize) -> Result<LatencyStats, BrokerError> {
    let sock_dir =
        std::env::temp_dir().join(format!("aos-build-broker-bench-{}", std::process::id()));
    std::fs::create_dir_all(&sock_dir)?;
    let sock_path = sock_dir.join("nix.sock");
    let _ = std::fs::remove_file(&sock_path);

    let scope = BuildScope::new(Some(1), "public", "dev")?;
    let state = Arc::new(NixWorkerState::new(
        scope,
        DEFAULT_EPHEMERAL_BASE.to_string(),
        Arc::new(RejectingBuildExecutor),
    ));

    let listener = UnixListener::bind(&sock_path)?;
    let (tx, rx) = watch::channel(false);
    let server_state = Arc::clone(&state);
    let server = tokio::spawn(async move {
        let _ = serve_nix_worker_socket(listener, server_state, rx).await;
    });

    let mut samples = Vec::with_capacity(iterations);
    for idx in 0..iterations {
        let payload = format!("bench-payload-{idx}");
        let suffix = format!("bench-{idx}.txt");
        let path_ref = &sock_path;
        let (elapsed, res) = time_async(async move {
            let stream = UnixStream::connect(path_ref).await?;
            let mut client = NixWireClient::handshake(stream).await?;
            let store_path = client
                .add_text_to_store(&suffix, payload.as_bytes(), &[])
                .await?;
            let valid = client.is_valid_path(&store_path).await?;
            let info = client.query_path_info(&store_path).await?;
            Ok::<(bool, bool), BrokerError>((valid, info.is_some()))
        })
        .await;
        let (valid, has_info) = res?;
        if !valid || !has_info {
            return Err(BrokerError::Config(
                "nix wire benchmark round-trip returned unexpected invalid path".to_string(),
            ));
        }
        samples.push(duration_to_us(elapsed));
    }

    let _ = tx.send(true);
    let _ = server.await;
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir(&sock_dir);

    Ok(LatencyStats::from_samples(samples))
}

fn bench_reapi_closure_validate_plan(iterations: usize) -> Result<LatencyStats, BrokerError> {
    let mut scope = BuildScope::new(Some(9), "private/ci", "ci-main")?;
    let mut entries = Vec::with_capacity(16);
    for idx in 0..16u32 {
        let seed = format!("reapi-bench-dep-{idx:02}");
        let sha: [u8; 32] = Sha256::digest(seed.as_bytes()).into();
        let mut folded = [0u8; 20];
        for (i, &b) in sha.iter().enumerate() {
            folded[i % 20] ^= b;
        }
        let store_path = format!("/nix/store/{}-dep-{idx:02}", base32::encode_string(&folded));
        let domain = if idx == 0 { "private/ci" } else { "public" };
        scope.insert_closure_entry(SessionStoreEntry {
            store_path: store_path.clone(),
            nar_hash_sha256: sha,
            nar_size: 2048,
            references: Vec::new(),
            deriver: None,
            domain: domain.to_string(),
            content_digest: *blake3::hash(seed.as_bytes()).as_bytes(),
            ca: None,
        })?;
        entries.push(ClosureManifestEntry {
            path: store_path,
            nar_hash: format!("sha256:{}", base32::encode_string(&sha)),
        });
    }

    let manifest_bytes = serde_json::to_vec(&ClosureManifest { entries })
        .map_err(|e| BrokerError::Config(e.to_string()))?;
    let action = ReapiAction {
        action_digest: digest_of(DigestAlg::Sha256, b"bench-reapi-action"),
        command_argv: vec!["clang".to_string(), "-O2".to_string(), "unit.c".to_string()],
        env: BTreeMap::from([("CC".to_string(), "clang".to_string())]),
        input_files: BTreeMap::from([
            ("toolchain/closure.json".to_string(), manifest_bytes),
            (
                "src/unit.c".to_string(),
                b"int f(void){return 42;}".to_vec(),
            ),
        ]),
        workdir: "/work".to_string(),
    };

    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let (elapsed, res) = time_sync(|| {
            let (c_action, d_action) = extract_and_validate_closure(&scope, &action.input_files)?;
            let spec = plan_action_spec(
                scope.parent_sandbox_id,
                &action,
                c_action,
                DEFAULT_EPHEMERAL_BASE,
                &d_action,
            );
            Ok::<usize, BrokerError>(spec.roots.len())
        });
        let _root_count = res?;
        samples.push(duration_to_us(elapsed));
    }
    Ok(LatencyStats::from_samples(samples))
}

/// Runs all four broker microbenchmarks asynchronously for `iterations` rounds
/// each (clamped to at least `1`).
///
/// # Errors
///
/// Returns [`BrokerError`] if any benchmark fixture or live Unix-socket test
/// encounters an error.
pub async fn run_benchmarks_async(iterations: usize) -> Result<BenchmarkReport, BrokerError> {
    let iters = iterations.max(1);
    let ephemeral_spec_planning = bench_ephemeral_spec_planning(iters);
    let scoped_trnindex_compile_validate_64 = bench_scoped_trnindex_64(iters)?;
    let nix_wire_roundtrip = bench_nix_wire_roundtrip(iters).await?;
    let reapi_closure_validate_plan = bench_reapi_closure_validate_plan(iters)?;

    Ok(BenchmarkReport {
        iterations: iters,
        ephemeral_spec_planning,
        scoped_trnindex_compile_validate_64,
        nix_wire_roundtrip,
        reapi_closure_validate_plan,
    })
}

/// Runs all four broker microbenchmarks synchronously (creating a dedicated
/// single-threaded Tokio runtime for the live Unix-socket benchmark).
///
/// # Errors
///
/// Returns [`BrokerError`] if the runtime or any benchmark fails.
pub fn run_benchmarks(iterations: usize) -> Result<BenchmarkReport, BrokerError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_benchmarks_async(iterations))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_suite_runs_and_reports_stats() {
        let report = run_benchmarks(5).unwrap();
        assert_eq!(report.iterations, 5);
        assert_eq!(report.ephemeral_spec_planning.iterations, 5);
        assert_eq!(report.scoped_trnindex_compile_validate_64.iterations, 5);
        assert_eq!(report.nix_wire_roundtrip.iterations, 5);
        assert_eq!(report.reapi_closure_validate_plan.iterations, 5);
        assert!(report.ephemeral_spec_planning.p50_us <= report.ephemeral_spec_planning.p99_us);
        assert!(
            report.scoped_trnindex_compile_validate_64.p50_us
                <= report.scoped_trnindex_compile_validate_64.p99_us
        );
        assert!(report.nix_wire_roundtrip.p50_us <= report.nix_wire_roundtrip.p99_us);
        assert!(
            report.reapi_closure_validate_plan.p50_us <= report.reapi_closure_validate_plan.p99_us
        );
    }
}
