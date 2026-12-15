# Testing and determinism gates

Crucible proves determinism with named, automated **gates**. A gate is a pure
check: given the same source tree and seed corpus it returns the same verdict on
every machine, independent of wall-clock thresholds, core counts, or network
access. A flaky gate is a failing gate — never retried or quarantined.

See [engineering-standards.md](engineering-standards.md) for Crucible coding
rules, [crate-structure.md](crate-structure.md) for crate layering,
[../../users/crucible/ci.md](../../users/crucible/ci.md) for CI usage, and the
[glossary](glossary.md) for terminology.

## Live QEMU verification scope

Crucible separates fast in-process Rust unit tests (`checks.rust.crucible-*`)
from live patched-QEMU determinism and performance checks (`checks.crucible.*`
and `checks.fleet.crucible-*`). Unit tests and `SimDouble` fixtures exercise
codec, state-machine, and error-handling logic; only live QEMU checks verify
guest execution determinism:

- **`checks.crucible.phase2.gates.singleVmFingerprint`**: Runs the production
  Rust-plugin flight (`phase7.productionRustPluginFlight`) and QEMU fingerprint
  projection manifest check against packaged `qemu-crucible` and
  `libcrucible_qemu_plugin.so` under perturbed host scheduling.
- **`checks.fleet.crucible-e2e-determinism`**
  (`checks.crucible.phase4.gates.e2eDeterminism`): Runs the packaged `crucible`
  CLI, patched QEMU, and plugin under TCG across three host-pressure profiles on
  a three-VM fault scenario and verifies cross-profile byte-identical replay.
- **`checks.fleet.crucible-perf`**: Measures real packaged
  `crucible --backend qemu` batch throughput and exact checkpoint delta restore
  latency (`checks.crucible.phase2.qemuCheckpointDeltaFlight`).
- **`checks.crucible.phase1.gates.licenseBoundary`**,
  **`checks.crucible.phase2.gates.abiConformance`**, and
  **`checks.crucible.phase6.qemuPatchLicenseLedger`**: Enforce the Apache/GPL
  process boundary, versioned shmem/protocol ABIs, and QEMU patch license
  inventory.
- **`checks.formal.crucible`** and **`checks.formal.crucible-conformance`**:
  Defined in `tests/formal/default.nix` (with conformance wired from
  `tests/build/_bazel-crucible.nix` via `tests/checks.nix`).
  `checks.formal.crucible` builds the Lean 4 model in `formal/crucible/`,
  runs `#audit_crucible_axioms` with warnings as errors and zero `sorry`,
  replays all conformance vectors via `crucible-model replay vectors`, and
  checks `Crucible.Programs` module and command parity against the tree.
  `checks.formal.crucible-conformance` runs every Rust
  `formal_conformance_vectors` and formal-oracle conformance target with
  `CRUCIBLE_MODEL`, `SPATIAL_PACING_ORACLE`, and
  `CRUCIBLE_FORMAL_REQUIRE_MODEL=1` so the Rust implementation stays pinned to
  the executable Lean specification (see [formal-model.md](formal-model.md) and
  [formal-model-conformance.md](formal-model-conformance.md)).

## Running the gates

Run checks from the repo root inside `nix develop` (`aos-dev build check NAME`
builds `checks.NAME`):

```sh
aos-dev build check crucible.phase1.gates.harnessLint
aos-dev build check crucible.phase1.gates.licenseBoundary
aos-dev build check crucible.phase2.gates.abiConformance
aos-dev list checks crucible.phase1.
```

`aos-dev all checks` builds the full check tree;
`nix-build -A checks.rust.aos-test-targets` compiles every test target without
running it. For a fast loop on one crate's target, run `cargo test` from the
[gate targets](#gate-targets) table inside `nix develop --file cargo-shell.nix`.
A green Cargo target does not discharge a gate that also requires packaged QEMU;
the Nix check is authoritative.

## Harness modules and test layers

The shared harness lives in `crates/crucible/crucible-test-support` (test-only;
no runtime crate may depend on it). Its modules own `CANONICAL_GATES`
(`lib.rs`), `GATE_TARGETS` (`gate_targets.rs`), execution fingerprints
(`fingerprint/`), divergence bisection (`divergence.rs`), replay oracle
(`replay_oracle.rs`), ABI golden vectors (`abi.rs`), hostile host profiles
(`adversarial.rs`), CLI e2e fixtures (`e2e.rs`), reproduction artifacts
(`reproduction.rs`), and parallel segment replay (`segment_replay.rs`).

Each layer L0–L4 owns its determinism coverage; a higher layer never stands in
for a lower layer's property:

```text
  L4  control plane     gate:control-responsive    ops acked within a quantum bound
  L3  engine            gate:replay-oracle         fat == thin by hash
                        gate:content-address       equal content, equal id
  L2  QEMU integration  gate:single-vm-fingerprint one VM bit-identical
                        gate:layer0-determinism    exact production fingerprint stream
                        gate:scheduler-liveness    bounded production scheduler progress
                        gate:any-guest             unmodified guest, no image mutation
                        gate:qemu-inert            sim-off behavior matches upstream
  L1  co-sim transport  gate:layer1-injection      injection icount is pure
                        gate:abi-conformance       shmem/protocol/RPC golden vectors
  L0  deterministic core supplemental unit suites  RNG, ordering, digest properties
  --  cross-cutting     gate:harness-lint, gate:divergence-bisect,
                        gate:adversarial-determinism, gate:e2e-determinism
```

Lower-layer unit suites (`L0` RNG/ordering/digest, `L1` SPSC/codec/device,
`L3`/`L4` over `SimDouble`) run in milliseconds; `L2` is the first layer that
boots real guests. Although `gate:layer0-determinism` executes production QEMU
(owned by `crucible-qemu-host`), it proves the L0 determinism property and
therefore precedes L1 gates in [layer precedences](#layer-precedences).

## Gate catalog

`CANONICAL_GATES` in `crates/crucible/crucible-test-support/src/lib.rs` defines
every catalog gate (`GateSpec` with `name`, first blocking `GatePhase`, `owner`
crate, and `GateStatus`, currently all `Implemented`).

| Gate | First blocks | Owner | Pass criterion |
| --- | --- | --- | --- |
| `gate:harness-lint` | `Always` | `crucible-test-support` | Static determinism lint, clippy tier, crate-shape lints, and check-reference integrity report zero findings. |
| `gate:license-boundary` | `Always` | `crucible-test-support` | Dependency, license-scope, protocol-shape, package-source, and corresponding-source rules hold; violations fail closed. |
| `gate:layer0-determinism` | `Phase1` | `crucible-qemu-host` | Guarded production QEMU reproduces the authenticated fingerprint stream across restart and localizes a 1-instruction shift. |
| `gate:single-vm-fingerprint` | `Phase1` | `crucible-qemu-host` | One unmodified VM booted twice with fixed inputs yields bit-identical fingerprint streams and final icount. |
| `gate:layer1-injection` | `Phase2` | `crucible-device` | Receiver observation icount of every frame is a pure function of the cross-node ordering key across host interleavings. |
| `gate:content-address` | `Phase1` | `crucible-engine` | Equal content yields equal id across runs; any single-byte change yields a different id. |
| `gate:campaign-model` | `Phase1` | `crucible-campaign` | Canonical campaign identities and repository lifecycle remain exact. |
| `gate:replay-oracle` | `Phase1` | `crucible-engine` | Every fat checkpoint hash equals the hash of its thin reconstruction from an ancestor. |
| `gate:divergence-bisect` | `Phase1` | `crucible-test-support` | Seeded divergence is localized to its first differing sample, icount, and node deterministically. |
| `gate:scheduler-liveness` | `Phase3` | `crucible-qemu-host` | Packaged QEMU reaches bounded targets through preemption, vCPU switching, interrupts, all-vCPU idle, and queued idle wake across restart. |
| `gate:control-responsive` | `Phase5` | `crucible-session` | Pause, snapshot, fork, inject, and query acknowledge within a bounded quantum count (never wall-clock). |
| `gate:any-guest` | `Phase2` | `crucible-qemu-host` | Unmodified guest boots with deterministic fingerprints, CoW base image stays byte-unchanged, no in-guest agent required. |
| `gate:qemu-inert` | `Phase2` | `crucible-qemu-host` | With sim mode off, patched QEMU matches unpatched reference over the checked corpus (only PIT phase subsection differs; host-control QMP fails closed). |
| `gate:abi-conformance` | `Phase2` | `crucible-test-support` | Live shmem layout, protocol frames, and RPC encodings match frozen golden vectors and version fields byte for byte. |
| `gate:typed-choice` | `Phase2` | `crucible-campaign` | Typed guest choice registrations, pending tokens, host replies, and fresh-process continuation match frozen contracts. |
| `gate:patch-microtests` | `Phase2` | `crucible-qemu-plugin` | Every atomic QEMU patch capability has a focused passing test plus a pristine-QEMU negative control. |
| `gate:adversarial-determinism` | `Phase3` | `crucible-test-support` | Runs under every hostile host profile produce byte-identical canonical logs and final fingerprints. |
| `gate:e2e-determinism` | `Phase4` | `crucible-test-support` | Representative multi-VM fault scenario is bit-identical across host profiles and reproduces from its artifact. |
| `gate:campaign-statistics` | `Phase4` | `crucible-campaign` | Finite static estimation preserves exact support and weights and excludes intervention execution bases. |
| `gate:basic-block-coverage` | `Phase6` | `crucible-qemu-plugin` | Opt-in loaded-QEMU run emits expected guest-PC/block-length stream without altering fingerprints; off mode installs no callback. |
| `gate:checkpoint-materialization` | `Phase6` | `crucible-engine` | Exact fat checkpoint persists a complete content-addressed state closure; thin checkpoint stays an advisory cache. |
| `gate:state-space-search` | `Phase6` | `crucible-engine` | Search expands only authenticated runtime decisions, materializes each frontier canonically, and deduplicates by configuration id. |
| `gate:perf-bench` | `Phase7` | `crucible-test-support` | Cost-model metrics meet baselines without regression beyond threshold (see [performance.md](performance.md)). |
| `gate:fleet-equivalence` | `Phase7` | `crucible-test-support` | Single-host and fleet search find the same content-addressed finding set with byte-identical artifacts. |
| `gate:campaign-continuity` | `Phase7` | `crucible-test-support` | Seeding from a prior campaign reproduces each corpus entry, never decreases coverage, and refuses cross-provenance reuse. |
| `gate:production-rust-plugin-flight` | `Phase7` | `crucible-qemu-host` | Rust host and plugin drive packaged QEMU through exact boundaries, fingerprints, idle wake, and timer expiry twice identically. |
| `gate:signal-fault-system` | `Phase7` | `crucible-test-support` | Closed signal-driven fault system has per-kind evidence, live-boundary coverage, replay identity, and no retired executable path. |

`gate:harness-lint` and `gate:license-boundary` are `Always` gates blocking
every change. `gate:perf-bench` checks measured regression baselines rather than
byte identity and never trades determinism for speed.

## Gate targets

`GATE_TARGETS` in `crates/crucible/crucible-test-support/src/gate_targets.rs`
maps each catalog gate to its isolable Cargo integration-test targets. Engine
targets using the shared-memory double require `--features test-double`.

| Package | Test target | Features | Gate |
| --- | --- | --- | --- |
| `crucible-test-support` | `harness_lint` | | `gate:harness-lint` |
| `crucible-test-support` | `gate_license_boundary` | | `gate:license-boundary` |
| `crucible-qemu-host` | `deterministic_launch` | | `gate:layer0-determinism`, `gate:single-vm-fingerprint`, `gate:scheduler-liveness`, `gate:any-guest` |
| `crucible-qemu-plugin` | `gate_patch_microtests` | | `gate:single-vm-fingerprint`, `gate:patch-microtests` |
| `crucible-guest` | `gate_single_vm_fingerprint` | | `gate:single-vm-fingerprint` |
| `crucible-device`, `crucible-qemu-protocol`, `crucible-qemu-shmem` | `gate_layer1_injection` | | `gate:layer1-injection` |
| `crucible-test-support`, `crucible-qemu-shmem`, `crucible-qemu-protocol`, `crucible-control-api`, `crucible-qemu-plugin`, `crucible-guest` | `gate_abi_conformance` | | `gate:abi-conformance` |
| `crucible-engine` | `gate_abi_conformance` | `test-double` | `gate:abi-conformance` |
| `crucible-campaign` | `gate_typed_choice`, `gate_campaign_model`, `gate_campaign_statistics` | | `gate:typed-choice`, `gate:campaign-model`, `gate:campaign-statistics` |
| `crucible-engine` | `gate_replay_oracle` | `test-double` | `gate:replay-oracle` |
| `crucible-engine`, `crucible-determinism` | `gate_content_address` | | `gate:content-address` |
| `crucible-session`, `crucible-control-server`, `crucible-daemon` | `gate_control_responsive` | | `gate:control-responsive` |
| `crucible-qemu-host`, `crucible-qemu-plugin` | `gate_qemu_inert` | | `gate:qemu-inert` |
| `crucible-test-support` | `gate_divergence_bisect`, `gate_perf_bench` | | `gate:divergence-bisect`, `gate:perf-bench` |
| `crucible-engine` | `gate_adversarial_determinism`, `gate_basic_block_coverage`, `gate_checkpoint_materialization`, `gate_state_space_search`, `gate_fleet_equivalence`, `gate_signal_fault_system` | | matching gates |
| `crucible-engine` | `gate_e2e_determinism_concurrency` | `test-double` | `gate:e2e-determinism` |
| `crucible-cli` | `gate_e2e_determinism` | | `gate:e2e-determinism` |
| `crucible-qemu-host` | `gate_basic_block_coverage` | | `gate:basic-block-coverage` |
| `crucible-store` | `gate_campaign_continuity` | | `gate:campaign-continuity` |

`gate:production-rust-plugin-flight` has no Cargo target; it runs only as
`checks.crucible.phase7.productionRustPluginFlight`. Campaign-specific gates
live in [campaigns/performance-and-validation.md](campaigns/performance-and-validation.md).

## Gate ordering and Nix wiring

Check tiers under `checks.crucible` (`tests/crucible/default.nix`) enforce
green-before-advance ordering across `phase0` through `phase7` (plus `phase9`
for campaigns; there is no `phase8`):

| Phase | Scope |
| --- | --- |
| `phase0` | Host/QEMU mechanism blockers (`boundedSchedulerPreemption`, `s2HltBusyPoll`, `s4ShmemVisibility`, `s11MultiVcpuFingerprint`) + `harnessLint` |
| `phase1` | Deterministic core, harness, `SimDouble`, source-shape checks, `licenseBoundary`, `layer0Determinism`, `contentAddress`, `campaignModel`, `replayOracle`, `singleVmFingerprint`, `divergenceBisect` |
| `phase2` | Transport ABI and per-VM QEMU: `abiConformance`, `typedChoice`, `layer1Injection`, `patchMicrotests`, `qemuInert`, `singleVmFingerprint` (real QEMU), `anyGuest` |
| `phase3` | Scheduling and cross-VM I/O: `layer1Injection`, `schedulerLiveness`, `adversarialDeterminism` |
| `phase4` | Engine graph and faults: `replayOracle`, `campaignStatistics`, `e2eDeterminism` |
| `phase5` | Control plane: `controlResponsive` |
| `phase6` | Exploration: `replayOracle`, `basicBlockCoverage`, `checkpointMaterialization`, `stateSpaceSearch` |
| `phase7` | Packaging, performance, and terminal acceptance: `perfBench`, `e2eDeterminism`, `fleetEquivalence`, `campaignContinuity`, `productionRustPluginFlight`, terminal `signalFaultSystem` |
| `phase9` | Campaign performance and validation gates |

Repeated gate names across phases guard stronger evidence (e.g., `SimDouble` in
phase1/4 vs real QEMU in phase2/7).

### Layer precedences

Lower-layer occurrences must precede the higher-layer occurrences they support
(all paths under `checks.crucible.`):

- **L0 -> L1**: `phase1.gates.layer0Determinism` before `phase2.gates.abiConformance`
- **L1 -> L2**: `phase2.gates.layer1Injection` before `phase2.gates.{patchMicrotests,qemuInert,singleVmFingerprint,anyGuest}`
- **L1/L2 -> L3**: `phase2.gates.{layer1Injection,singleVmFingerprint}` before `phase3.gates.{schedulerLiveness,adversarialDeterminism}`
- **L3 -> L4**: `phase4.gates.{replayOracle,e2eDeterminism}` before `phase5.gates.controlResponsive`

Exploration features in phase6 additionally follow the fixed ladder
`exact-determinism -> save-restore -> fork -> search -> coverage-feedback -> fuzzing`,
each gated on earlier-phase fingerprint, replay-oracle, and e2e occurrences.

### Nix wiring

`tests/crucible/default.nix` wraps ordered occurrences with three helpers:

- `greenBeforeAdvance { attrPath, gate, dependencies }`: depends on both the
  wrapped predecessors and `gate`, exposing the unwrapped derivation as
  `rawGate` (which itself depends on predecessor `rawGate`s).
- `redBeforeAdvance`: wraps an unfinished occurrence in
  `red-gate-placeholder.nix` so it stays wired while failing closed.
- `qualifiedRawGate`: verifies a raw gate's `$out/result` has exactly one
  `PASS`, the expected `gate=`, and one matching `check=` line.

## The in-process QEMU double

Behind `Backend` (`crates/crucible/crucible-engine/src/backend.rs` —
`advance_to_horizon`, `fingerprint`, `deliver_input`, `snapshot`, `restore`,
`shutdown`), the engine provides:

- `SimBackend` (`local_backend.rs`): always-available, safe, deterministic local
  backend with a simple instruction counter and state snapshot.
- `SimDouble` (`sim_backend.rs`, gated on `--features test-double`): implements
  the plugin side of the real shared-memory ABI (`RegionAllocation`, SPSC rings,
  `validate_setup_region_header`) and real control codec
  (`control_decode_host_msg`, `ControlLifecycle`, `control_encode_plugin_msg`)
  driven by a pure `SimInstructionScript`.

`SimDouble` records a canonical host-observable schedule
(`crucible.sim-double.host-schedule.v1`) compared byte for byte against the live
plugin projection by `checks.crucible.phase1.gates.hostObservableSchedule`.

- **Covered via `SimDouble`**: scheduler quantum ordering, cross-node injection
  icount, SPSC rings, protocol framing/versioning, snapshot/restore round-trip,
  fork, replay oracle, and control-plane responsiveness.
- **Requires real QEMU**: per-VM instruction determinism, guest image
  non-mutation, and QEMU patch inertness.

## Execution fingerprint, bisection, and replay oracle

### Execution fingerprint

Defined in `crates/crucible/crucible-test-support/src/fingerprint/`.
`FingerprintDefinition::canonical()` binds tag constants
(`crucible-execution-fingerprint-v2`, `crucible-stable-fingerprint-hash-v1`,
`host-observed-architectural-register-digest-v1`,
`host-observed-full-guest-memory-digest-v1`,
`host-observed-device-state-digest-v1`, 32-byte digest) into `definition_digest`.
Samples are chained deterministically by icount (never wall-clock) over sorted
per-vCPU register digests, round-robin scheduler state, full guest memory
digest, and device state digest:

```text
fp_0 = H("fingerprint-stream-seed", definition_digest)
fp_n = H("fingerprint-sample", definition_digest, fp_{n-1},
         seq, node, icount, "authenticated-request",
         [vcpu_id, register_digest, retired_count]*,
         rr{current_vcpu, quantum_remaining, [vcpu_id, retired]*},
         memory_digest, device_digest)
```

`compare_fingerprint_streams` localizes the first mismatch (`Definition`,
`Sample`, `Length`, or `Final`). `gate:any-guest` boots an unmodified AOS Linux
kernel + initramfs twice under diskless and CoW-block profiles with no in-guest
agent, requiring matching fingerprint streams and a byte-unchanged base image.

### Divergence bisection

`crates/crucible/crucible-test-support/src/divergence.rs` walks two fingerprint
streams (`locate_first_divergence`), binary-searches the agreeing-to-differing
icount window (`bisect_icount_window` / `bisect_first_different_icount`), and
emits a `DivergenceBisectionReport` with both-sides `DivergenceStateDump`
(registers, differing memory regions, recent events). Parallel segment replay
(`segment_replay.rs`) replays checkpoint-to-checkpoint segments across workers
and joins logs strictly in segment order.

### Replay oracle

`crates/crucible/crucible-test-support/src/replay_oracle.rs` verifies that every
materialized fat checkpoint hashes equal to its thin re-reduction from an
ancestor along the same schedule (excluding observational log entries).
`TemporalGraph::search_with_replay_oracle_sampling` runs the oracle inline
during search, failing with `EngineError::SearchReplayOracleMismatch` on any
drift and handing mismatches to bisection.

## Adversarial and end-to-end determinism

`canonical_host_adversary_matrix()` (`adversarial.rs`) exercises
`SingleScheduler` under four deterministic host work plans —
`quiet-single-core`, `loaded-single-core`, `reordered-two-core`, and
`loaded-many-core` (varying worker count, task order, affinity, spin/yield load,
and producer/consumer skew) — requiring byte-identical canonical logs and final
fingerprints (`gate:adversarial-determinism`).

`gate:e2e-determinism` (`tests/crucible/phase4-e2e-determinism.nix`, re-verified
in phase7) runs a three-VM fault workload (block + 9p + partition/loss/latency/
crash faults and temporal assertions) through closure-owned patched QEMU and
plugin across `quiet-single-core`, `randomized-worker-two-core`, and
`loaded-io-stall-four-core`, requiring byte-identical event streams, non-empty
fingerprint streams, and reproduction artifacts, then replays the quiet artifact
from an empty store under the loaded four-core profile.

### Reproduction artifacts

Every failure emits a self-contained `crucible.reproduction-artifact.v4`
(`application/vnd.crucible.reproduction+text`, defined in `reproduction.rs`):
canonical tab-separated lines binding `seed`, pinned producer `identity`
(engine, ABI, QEMU build), content-addressed `scenario` (`cas:` URIs +
payloads), and `schedule` `decision` records. Replay fails closed on any
producer or digest mismatch. See
[../../users/crucible/reproduction.md](../../users/crucible/reproduction.md).

## ABI conformance, fuzzing, and QEMU inertness

- **Golden vectors (`gate:abi-conformance`)**: `abi.rs` compares live shmem
  layout, generated C header, protocol frames, and RPC encodings byte for byte
  against frozen golden vectors, reporting version drift separately from byte
  drift. Intentional ABI changes bump the version and regenerate vectors in the
  same commit.
- **Exhaustive SPSC model**: `assert_spsc_ring_exhaustive_ordering_model` and
  `assert_spsc_ring_exhaustive_trace_properties` exhaustively verify every
  producer/consumer interleaving (no loss, no duplication, FIFO, full/empty,
  wraparound) plus weakened-ordering negative controls using workspace-only code
  (`spsc=exhaustive-ordering-model`).
- **Codec and wire fuzzing**: `crucible-qemu-protocol::codec_fuzz` and
  `crucible_qemu_plugin::io_wire_fuzz` (`phase2.protocolCodecFuzz`) assert no
  panics, deterministic decoding/rejection, and `decode(encode(x)) == x`.
- **Patch microtests and inertness**: `gate:patch-microtests` tests every
  capability in the atomic QEMU patch (including picosecond timer adapters) plus
  a pristine-QEMU negative control. `gate:qemu-inert` compares patched vs
  unpatched QEMU from the same source with sim mode off across boot, block, 9p,
  virtio-rng, QMP, and snapshot save/load; legacy Q35 migration differs only in
  the authenticated PIT phase subsection, and host-control QMP fails closed. See
  [qemu-patch.md](qemu-patch.md).
