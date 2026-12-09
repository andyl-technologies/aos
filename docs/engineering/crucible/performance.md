# Performance

Performance is secondary to correctness: no optimization may change which guest
instruction observes which input. Crucible keeps **modeled evidence**
(closed-form cost model with no QEMU) strictly separate from **measured
evidence** (live QEMU/TCG checks).
The modeled perf gate explicitly records
`evidence_scope=deterministic-cost-model` and
`live_qemu_acceptance=not-established-by-this-check`.

## Cost model

Under QEMU TCG + icount (KVM is never used), wall-clock time decomposes into
four terms:

```text
wall_clock ~= (sum busy_i) / (tcg_ips * P)   # busy guest instructions / parallelism
            + 0                               # halted idle jumps cost zero wall time
            + boot_cost / scenarios_sharing   # baked genesis amortizes cold boot
            + sync_overhead                   # shmem atomics; zero per-quantum IPC
```

**Parallelism = lookahead**: Minimum inbound link latency is simultaneously the
determinism bound and the parallelism budget. `realized_parallelism` computes
`P = max(min(critical_bound, lookahead_bound), 1)` capped by `min(nodes, cores)`
(host worker count never enters scenario identity). Lowering link latency
shrinks windows and drives `P -> 1`, bounded by the link-latency floor
([scheduling.md](scheduling.md#link-latency-floor)).

Model constants (`perf/model.rs`): `TCG_FLOOR_MIN/MAX = 10/20` (planning figure
only, not enforced), `SYNC_OVERHEAD_WARN_PCT = 5`, `SYNC_OVERHEAD_FAIL_PCT = 10`,
`COVERAGE_ON_MIN_PCT = 70`, `THROUGHPUT_REGRESSION_MAX_PCT = 10`.

## `gate:perf-bench` and hot-path accounting

`gate:perf-bench` (`perf/{corpus,gate,report}.rs`, `tests/gate_perf_bench.rs`)
runs over the canonical `perf-reference-fanout` corpus (1 coordinator + 4
workers, `perf_corpus_digest` pinned to `PerfBaseline { fuzz_throughput: 50_000,
coverage_on_off_pct: 82, cumulative_coverage: 12_800 }`) and enforces
host-independent structural and regression invariants (never absolute wall-clock
thresholds):

- Idle ticks add zero wall-clock (`IdleNotCompressed`).
- Parallelism `P` is monotone non-decreasing across latencies 1..32; wall-clock
  is monotone non-increasing across 1, 2, 4, 8 cores; 1-core and 64-core share
  one fingerprint; latency-1 preserves fingerprint.
- Sync overhead `<= 10%`; per-TB atomics independent of node count; rendezvous
  sweep 1..16 keeps one fingerprint; cold boots stay 1 across 1..1,000,000 runs.
- Coverage-on IPS `>= 70%` and fingerprint-neutral; fork cost scales with delta
  pages (`256 + 4096 * pages`); capture scales with changed pages; replay scales
  with suffix; peak RSS `< full-copy-per-fork`; fuzz throughput `>= 90%` of
  baseline; cumulative coverage non-decreasing; fleet sweep 1..32 linear.
- **Advance-path accounting (`AdvanceSyscallCount`)**: Explicitly accounts
  futex ceiling/wait/release/delivery calls, eventfd quantum/resignal/service
  writes, and poll sleeps, requiring `per_quantum_socket_control_round_trips == 0`.
  `hot_path_io.rs` statically scans hot-path owners in `crucible-qemu-host` and
  QEMU patches to reject socket, QMP, or plugin-control APIs in hot paths.

## Host-parallelism admission

Every host-parallel optimization must fit one of two classes — no third class
exists (MTTCG is rejected because guest memory order is observable with no
precomputed commit coordinate):

- **Class A (`OutsideObservableBoundary`)**: Unobservable to guest/fingerprint/
  canonical log, or a pure function of already-fixed inputs.
- **Class B (`CommitPinnedToVirtualTime`)**: Observable, but commit coordinate
  is fixed before dispatch and faster requesters stall until that coordinate.

Canonical register (`perf/admission.rs`, validated fail-closed by
`validate_host_parallelism_admissions` against the 6 `PROVING_GATES`):

| Mechanism | Class | Mechanism summary | Proving gates |
| --- | --- | --- | --- |
| `scheduler-host-worker-pool` | B | Fixed-ceiling concurrent run sets committed serially in canonical order ([scheduling.md](scheduling.md#host-concurrency)) | `gate:perf-bench`, `gate:adversarial-determinism` |
| `fingerprint-digest-offload` | A | Copy boundary bytes to sealed fds; worker thread hashes post-resume | `gate:single-vm-fingerprint`, `gate:perf-bench` |
| `device-host-work-overlap` | B | Pin block completion tick before worker dispatch (`QemuLiveBlockHostWorkPool`) | `gate:e2e-determinism`, `gate:perf-bench` |
| `segment-parallel-replay` | A | Replay checkpoint-bounded segments in parallel, join strictly in segment order | `gate:replay-oracle`, `gate:divergence-bisect` |

In-node parallel vCPU execution and lookahead widening past link latency are
deliberately unadmitted.

## The Nix gate

Live measured checks under `tests/crucible/default.nix` cover five
live-QEMU evidence dimensions: `phase7.deviceHostWorkOverlap`,
`phase7.qemuHostParallel` (`realized_parallelism=2`,
`state_identity=bit-identical`), `phase7.fingerprintDigestOffload` (14
authenticated requests, bit-identical), `phase2.qemuCheckpointDeltaFlight`
(positive direct/delta restore latencies), and `phase7.segmentParallelReplay`.

### Measured checks

| Check | Measures / enforces |
| --- | --- |
| `checks.fleet.crucible-perf` | Live `crucible --backend qemu` 8-run sequential/concurrent batches + 1/2/4/8-host fleet sweep (concurrent `<= 3x` sequential; fleet `>= 0.5x` linear before saturation) |
| `checks.crucible.phase0.coverageOverhead` | C-ABI probe IPS (`coverage-on >= 0.70x` baseline and hook-off; retired/TB deltas `<= 0.001`) |
| `checks.crucible.phase2.qemuCheckpointDeltaFlight` | Direct and delta descriptor restore through `cont` ack |
| `checks.crucible.phase2.tcg{,LinuxBoot}PerformanceDeterminism` | Exact stop tick/registers/RAM digests across repeats and VMState restore (timings retained without portable thresholds) |

Campaign throughput and planner-overhead pinning live in
[campaigns/performance-and-validation.md#pinning-the-performance-baseline](campaigns/performance-and-validation.md#pinning-the-performance-baseline).
No check enforces an absolute wall-clock target for boot, restore, or throughput.
