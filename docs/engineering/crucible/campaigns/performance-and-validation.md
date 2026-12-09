# Performance and validation

Campaigns are useful only if logical width is cheap and active execution stays
bounded. Correctness gates prove equivalence among realization tiers;
performance gates prove that hot forking improves the cost model. Gate entries
and Cargo targets live in `crucible-test-support`
([`lib.rs`](../../../../crates/crucible/crucible-test-support/src/lib.rs),
[`gate_targets.rs`](../../../../crates/crucible/crucible-test-support/src/gate_targets.rs)),
wired under `tests/crucible/default.nix`.

For single-run cost modeling and `gate:perf-bench`, see
[performance](../performance.md); for the core test layers and ordered gate
catalog, see [testing and gates](../testing-and-gates.md).

## Cost model

For latent possibilities `L`, branch requests `B`, proposals `P`, admitted
attempts `A`, runnable worlds `R`, hot parent state `H`, branch deltas `D_i`,
and unique durable objects `U`:

```text
campaign metadata  O(B + P + A + observations + compact projections), not O(L)
live memory        O(H + active rings + sum(D_i for live branches)), not O(R * H)
durable storage    O(U), with content and parent-delta deduplication
planner work       O(log(open continuations) + source poll + path credit)
fork setup         O(process and page-table metadata + small private resources)
```

Process fork may copy page tables proportional to mapped RAM, so fork time is
not constant; guest RAM contents must remain shared and fork cost must stay far
below full serialization and restore. Growing an unenumerated integer domain's
cardinality without admitting more proposals must not grow frontier storage or
daemon memory beyond constant domain metadata.

## Hot-fork structural acceptance

`gate:hot-fork-scaling` exercises multiple guest RAM sizes and sibling counts
and verifies before child resume that:

- parent memory is not eagerly copied; every guest RAM mapping is private CoW or
  a validated immutable backing (never an inherited writable shared mapping);
- parent and siblings have distinct writable ring and disk resources;
- child-private RSS does not scale with full guest RAM, and dirtying 1,024 pages
  grows private RSS roughly by that set plus bounded overhead (recording
  `VmPTE`, `VmData`, `AnonHugePages`, and `/proc/PID/numa_maps`);
- the parent stays byte- and fingerprint-identical after every child exits;
- repeated child creation leaks no descriptors, threads, overlays, or shared
  memory across three descendant template generations;
- failed multi-node transactions publish no partial session.

| Target | Limit |
| --- | --- |
| Single-VM child-ready latency (64 MiB, 1 vCPU, 20 samples) | p95 below 100 ms |
| Setup throughput vs fresh exact restore (short sibling corpus) | at least 5x |
| Steady-state child throughput vs exact-restored profile | at most 10% slower |
| Sustained whole-world child lifecycles from one template | 10,000 without unbounded growth |
| Multi-node world-fork latency | bounded by slowest node plus orchestration |

`gate:host-clone-cost`, `gate:world-fork-atomicity`, `gate:hot-fork-isolation`,
and `gate:hot-fork-equivalence` enforce host continuation clone bounds and
sibling isolation/equivalence.

## Campaign planner overhead

`gate:campaign-performance` requires planner and queue overhead below 5% of
guest continuation time on the short-branch corpus on a pinned reference host,
ratcheted against a reviewed baseline. While
`tests/crucible/fixtures/campaign-performance-reference-baseline-v1.env` is
absent or its reviewed SHA-256 is unset,
`tests/crucible/phase9-campaign-performance.nix` returns `BLOCKED`
(`versioned-reference-baseline-unmeasured`) rather than accepting an estimate.
`gate:campaign-metadata-million` authenticates one million real admissions
(62,500 requests of 16) with bounded object, index, physical-store, and
peak-memory evidence. See
[Pinning the performance baseline](#pinning-the-performance-baseline).
Determinism gates never tolerate a variance band, and performance gates never
substitute for equivalence.

### Planner cost profile

Coordinator work dominates planner time; acceptance reads grow with store size
due to trie authentication (not ancestry replay), and each planner operation
publishes choice-graph and request-exploration edits as bounded Merkle batches.

For a small diagnostic profile on the production path, build
`crucible-daemon --test gate_campaign_metadata_million --release --no-run` via
`cargo-shell.nix`, run `small_real_admission_corpus_exercises_the_same_path`
with an absolute planner path, empty storage path,
`CRUCIBLE_CAMPAIGN_STORE_PROFILE=1`, and
`CRUCIBLE_CAMPAIGN_MILLION_DIAGNOSTIC_REQUESTS=64` (or `256`), then summarize
with `python3 tests/crucible/campaign-million-profile.py diagnostic.log`. This
is diagnostic only, never a million-admission qualification.

## Pinning the performance baseline

The first accepted sample for `gate:campaign-performance` must come from the
production QEMU scaling gate on the host named in
`tests/crucible/fixtures/campaign-performance-reference-host-v1.env`. Never fill
the baseline from an estimate or synthetic result.

1. **Collect reference evidence.** Freeze the source commit, coordinate an
   exclusive quiet window on host CPU 0 (keeping the host profile's kernel, CPU
   model, stepping, and microcode unchanged), and run both release derivations
   without shared development caches:

   ```sh
   scaling_out=$(aos-dev --release build check crucible.phase7.gates.hotForkScaling.rawGate --no-out-link)
   metadata_out=$(aos-dev --release build check crucible.phase9.gates.campaignMetadataMillion --no-out-link)
   ```

   Confirm both `result` files begin with `PASS`. Retain
   `${scaling_out}/{serial.log,host-reference.env,result}` and
   `${metadata_out}/evidence/{profile.env,million-admissions.log}` plus
   `${metadata_out}/result` with their source commit, UTC time, and SHA-256
   digests. The scaling serial log must record positive
   `corpus_0..2_campaign_planner_queue_ns` and
   `corpus_0..2_hot_guest_continuation_ns` plus matching totals satisfying
   `planner_ns * 100 < guest_ns * 5`.

2. **Extract, review, and pin.** Choose a reviewed integer ceiling
   `0 < ceiling < 50,000` (ppm) satisfying
   `baseline_planner_queue_ns * 1,000,000 <= baseline_guest_continuation_ns * ceiling`
   and generate the fixture with AOS-built Python:

   ```sh
   python_out=$(aos-dev --release build package python3 --no-out-link)
   "$python_out/bin/python3" tests/crucible/campaign-performance-baseline.py \
     "$scaling_out" --ratio-ceiling-ppm "$reviewed_ceiling_ppm" \
     > campaign-performance-reference-baseline-v1.env
   ```

   The fixture schema is:

   ```text
   schema=crucible.campaign-performance.baseline.v1
   reference_host_profile_sha256=<SHA-256 of campaign-performance-reference-host-v1.env>
   reference_scaling_result_sha256=<SHA-256 of retained scaling result>
   reference_scaling_serial_sha256=<SHA-256 of retained scaling serial.log>
   reference_scaling_host_sha256=<SHA-256 of retained scaling host-reference.env>
   baseline_planner_queue_ns=<measured campaign_planner_queue_total_ns>
   baseline_guest_continuation_ns=<measured hot_guest_continuation_total_ns>
   max_planner_queue_ratio_ppm=<reviewed integer ceiling>
   ```

   Review the raw evidence, install the fixture at
   `tests/crucible/fixtures/campaign-performance-reference-baseline-v1.env`, set
   `approvedSha256` in `tests/crucible/phase9-campaign-performance.nix` to its
   exact SHA-256, and verify:

   ```sh
   aos-dev --release build check crucible.phase9.gates.campaignPerformance --no-out-link
   ```

   Do not raise the ceiling to paper over regressions; any baseline revision
   requires a new measured sample and review.

## Lazy-frontier and durable-checkpoint performance

- **`gate:lazy-frontier`**: Covers a 10-alternative discrete domain, an integer
  domain `> 2^32`, 1M dormant branch points in paged Merkle collections,
  progressive widening, finite requests on huge domains, `--all` ceiling
  rejection, duplicate delivery, restart with projections deleted, and strict vs
  streaming planning under shuffled completion. Allocation checks fail if
  validating or polling scales with domain cardinality.
- **`gate:campaign-mutation-scaling`**: Runs >= 10,000 sequential uniquely keyed
  branch-request and lifecycle mutations. After the first fully validated head,
  bounded validation checkpoints validate each local child proportionally to its
  authenticated delta (promoted only after ref CAS, with full-validation
  fallback and authenticated parent-transition locators for indexed replay).
  Restart/import heads always receive full validation.
- **`gate:exact-closure-streaming`**: Checks direct streaming across directory
  and composed store graphs, parent-relative RAM/disk delta capture, sparse
  dirty captures, and restore from loose and packed objects. Streaming capture
  uses bounded buffers and yields chunking-independent object identities.

## Correctness gates

| Gate | Contract |
| --- | --- |
| `gate:campaign-model` | Canonical policy, snapshot, and fact identities; linear history; sole-writer rejection; derivation; projection rebuild |
| `gate:campaign-component-contract` | Direct and loopback campaign, planner, and executor adapters share schemas, validation, idempotency, and results |
| `gate:branch-point-model` | Parent-scoped branch points; shared lazy admission; duplicate-edge deduplication |
| `gate:typed-choice` | Guest/environment choices share domain validation, stable IDs, replay, and mismatch rejection |
| `gate:typed-choice-product-checkpoint` | Real network product preserves a pending typed selection across exact checkpoint and replay |
| `gate:campaign-replay` | Findings replay without campaign or store; strict planner steps reproduce |
| `gate:attempt-idempotence` | Duplicate execution, observation, and credit are safe; conflicts are detected |
| `gate:hot-fork-equivalence` | Hot child next quantum and state equal exact restore and thin replay |
| `gate:hot-fork-isolation` | Rings, sockets, disks, logs, and host continuation are sibling-private |
| `gate:world-fork-atomicity` | Multi-node partial failure exposes no branch |
| `gate:campaign-store-equivalence` | Directory, memory, packed, and S3-compatible leaves meet immutable and ref semantics |
| `gate:campaign-store-composition` | Supported layer orders preserve IDs, durability, errors, crash recovery, GC roots, and packing |
| `gate:campaign-cold-continuity` | Pause, restart, and restore retain graph, frontier, knowledge, pins, and accounting |
| `gate:campaign-statistics` | `P`/`Q` support and weight rules; biased campaigns cannot emit probability claims |
| `gate:campaign-operational-continuity` | Coordinator/executor restart, exact pause, and store outage recovery with observed guest progress |
| `gate:campaign-envoy-network-five-vm` | Packaged five-VM Envoy product completes failover and recovery via the public campaign surface |
| `gate:e2e-determinism` | Live packaged QEMU/TCG repeats one campaign under varied host profiles with byte-identical results |
| `gate:license-boundary`, `gate:abi-conformance` | Process/license closure; versioned socket, shmem, guest choice, measurement, and fork protocols |

### Equivalence matrix and negative tests

Every supported checkpoint fixture runs across four paths — thin replay, durable
exact restore, hot child of an execution-created template, and hot child of an
exact-restore-created template — and compares first quantum, architectural
fingerprint, scheduler/fault/adapter/host-continuation state, pending ring and
device operations, canonical event log, selections/effects, and bounded-horizon
final state. Any mismatch fails immediately without hidden fallback.

Negative fixtures corrupt or omit digests, request bounds, versions, planner
artifacts/budgets, closure chunks, fork generations, shmem cursors, writable
descriptor dispositions, disk identities, host continuation components, ref
writes/promotions, pack index publications, conflicting observations, and
provenance. Each must fail closed before guest resume or ref publication,
preserve prior valid state, and emit localized evidence.

## Release acceptance

Release verification runs the live QEMU campaign, hot-fork, metadata, Envoy,
end-to-end determinism, ABI conformance, and license-boundary checks directly
under `checks.crucible.*`, `checks.fleet.crucible-*`, and
`checks.rust.crucible-*`. Contribution authorization and QEMU licensing remain
independent release requirements.

### Same-host determinism flight

`gate:e2e-determinism` runs the packaged CLI, patched QEMU, and plugin under TCG
on a three-VM nginx, curl, and I/O-probe fault scenario across three host
profiles on one host:

1. `quiet-single-core`;
2. `randomized-worker-two-core`: randomized worker scheduling on two cores;
3. `loaded-io-stall-four-core`: CPU pressure, synchronous I/O pressure,
   wall-clock launch jitter, and bounded scheduler preemption on four cores.

Live event and execution-fingerprint streams must be nonempty and byte-identical
across profiles, and all profiles must emit the same reproduction artifact.
Replaying the quiet profile's artifact under `loaded-io-stall-four-core` must
reproduce the outcome, event stream, and fingerprint stream exactly.

The derivation retains raw per-profile JSONL and store output, canonical
digests, host-pressure and preemption evidence, replay transcript, and a closure
manifest hashing the scenario, QEMU binary/build identity, plugin, kernel, root
image, results, command journal, and artifact. Release acceptance verifies these
files directly from the derivation and never accepts an injected path. Negative
controls prove fail-closed rejection for missing evidence, altered results, or a
changed closure-manifest digest.
