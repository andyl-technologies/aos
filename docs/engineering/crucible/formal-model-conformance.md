# Crucible formal model conformance

This page tracks end-to-end conformance between the Lean 4 formal specification
in [`formal/crucible/`](../../../formal/crucible/lakefile.toml) (see
[Formal model](formal-model.md)) and the Rust/QEMU Crucible implementation
across the complete **M0–M13** stack (Parts 1–4G).

- **Specification scope**: 83 Lean 4 modules, 37,611 audited `Crucible`
  declarations (`#audit_crucible_axioms` passing, zero `sorry`,
  `autoImplicit = false`, `warningAsError = true`), 797 public theorems, 38
  offline vector suites (340 cases total), 15 stateful
  `crucible.formal-oracle.v1` live oracle backends, and 2 closed-world
  differential CLI verifiers (`crucible-model diff-run` and
  `crucible-model diff-campaign`).
- **Open P0 conformance gaps**: **0**.

## Crate-to-Lean-module conformance matrix (M0–M13)

Every Crucible crate, program boundary, executable codec/reducer, and vector
file is mapped to the Lean 4 modules that specify its invariants and the live
oracle or differential CLI drivers that verify its runtime traces and artifacts.

| Milestone | Crate / component | Lean 4 modules | Vector files (cases) | Live oracle / differential CLI |
| --- | --- | --- | --- | --- |
| M0 | `crucible-determinism` | `Crucible.Core.Time`, `Crucible.Core.Rng`, `Crucible.Core.Order`, `Crucible.Core.Digest`, `Crucible.Core.Trace`, `Crucible.Core.Relation`, `Crucible.Core.Machine` | `time-grid.json` (8), `rng-domain.json` (7), `order-key.json` (3), `trace-profile.json` (6) | All oracles validate trace coverage via `Crucible.Core.Trace` |
| M0 | `crucible-node-format`, `crucible-node-transport` | `Crucible.NodeContract`, `Crucible.Protocol.Cnp` | `node-contract.json` (5), `cnp.json` (3) | `node-contract`, `cnp-session` |
| M0–M13 | Nine-program boundary (`crucible` suite) | `Crucible.Programs` | `programs.json` (1) | Verified by `tests/formal/default.nix` tree check (83 modules, 38 commands) |
| M1 | `crucible-qemu-shmem`, `crucible-qemu-protocol` | `Crucible.Protocol.Shmem`, `Crucible.Protocol.SpscRing`, `Crucible.Protocol.Control`, `Crucible.Protocol.FaultArena` | `shmem.json` (5), `spsc-ring.json` (3), `control-lifecycle.json` (3), `fault-arena.json` (2) | `shmem-rr` |
| M1 | `qemu-crucible` (GPL patch), `crucible-qemu-plugin` | `Crucible.Vm.RrBoundary`, `Crucible.Vm.Registration`, `Crucible.Vm.IdlePlan`, `Crucible.Vm.Checkpoint`, `Crucible.Vm.HotFork` | `rr-boundary.json` (3), `vm-lifecycle.json` (15) | `rr-boundary`, `hot-fork` |
| M1 | `crucible-engine` (scheduler spine) | `Crucible.Engine.Scheduler.Horizon`, `Crucible.Engine.Scheduler.Concurrent`, `Crucible.Engine.Scheduler.Admission`, `Crucible.Engine.Scheduler.HeldStop`, `Crucible.Engine.Scheduler.RunJournal` | `scheduler.json` (11) | `scheduler` |
| M2–M3 | `crucible-cli`, `crucible-engine` (User SDK & guided search) | `Crucible.Workload`, `Crucible.Workload.Env`, `Crucible.Workload.Guidance`, `Crucible.Workload.Spec`, `Crucible.Workload.NetQueue`, `Crucible.Workload.Storage`, `Crucible.Workload.Main`, `Crucible.Workload.SpatialPacing` | `workload.json` (7), `guidance.json` (7) | `spatial-pacing` (and standalone `spatial-pacing-oracle`) |
| M4 | `crucible-qemu-host`, `crucible-guest` | `Crucible.Vm.Registration`, `Crucible.Vm.IdlePlan`, `Crucible.Vm.Checkpoint`, `Crucible.Vm.HotFork`, `Crucible.Vm.RamPaging`, `Crucible.Vm.Guest` | `vm-lifecycle.json` (15), `ram-paging.json` (3) | `hot-fork`, `ram-paging` |
| M4 | `crucible-device` | `Crucible.Device.IoCore`, `Crucible.Device.Block`, `Crucible.Device.Ninep`, `Crucible.Device.NetLink` | `devices.json` (8) | Exercised via `spatial-pacing` and device vector suites |
| M4 | `crucible-ram` | `Crucible.Ram` | `ram-tracker.json` (3) | Exercised via `ram-paging` and `ram-tracker.json` |
| M5 | `crucible-engine` (topology) | `Crucible.Engine.Topology` | `topology.json` (4) | `scheduler` |
| M5 | `crucible-engine` (fault signals) | `Crucible.Engine.FaultSignal.Evaluator`, `Crucible.Engine.FaultSignal.Binding2PC`, `Crucible.Engine.FaultSignal.MirroredSink`, `Crucible.Engine.FaultSignal.ReplayMode` | `fault-signal.json` (8) | `fault-signal` |
| M5 | `crucible-engine` (triggers & assertions) | `Crucible.Engine.Trigger.Quantifiers`, `Crucible.Engine.Trigger.Deadlines`, `Crucible.Engine.Trigger.OfflineBisim`, `Crucible.Engine.Trigger.Caches` | `triggers.json` (9) | `triggers` |
| M5 | `crucible-engine` (temporal search graph) | `Crucible.Engine.TemporalGraph.Dag`, `Crucible.Engine.TemporalGraph.ReplayOracle`, `Crucible.Engine.TemporalGraph.Por`, `Crucible.Engine.TemporalGraph.Symmetry`, `Crucible.Engine.TemporalGraph.Minimization`, `Crucible.Engine.TemporalGraph.Bisection` | `temporal-graph.json` (9) | `temporal-graph` |
| M6 | `crucible-store`, `crucible-store-s3`, `crucible-sqlite-heap` | `Crucible.Store` | `store.json` (6) | `storage-gc` |
| M6 | `crucible-daemon` (authority, GC, transfer, checkpoint promotion) | `Crucible.Authority` | `authority.json` (8) | `authority`, `storage-gc` |
| M6 | `crucible-campaign` | `Crucible.Campaign` | `campaign.json` (7) | `campaign` |
| M6 | `crucible-session`, `crucible-control-server`, `crucible-control-api`, `crucible-control-client`, `control` | `Crucible.Control` | `control.json` (5) | `control-session` |
| M6 | `crucible-qemu-debug-gateway` (GPL-2.0-only) | `Crucible.DebugGateway` | `debug-gateway.json` (3) | `control-session` |
| M7 (Part 4A) | `crucible-determinism`, `crucible-node-format`, `crucible-store`, `crucible-ram` (crypto, RNG, codecs, RAM Merkle) | `Crucible.Crypto.Blake3`, `Crucible.Crypto.StableHasher`, `Crucible.Core.RngExec`, `Crucible.Codec.Jcs`, `Crucible.Codec.Cbor`, `Crucible.Codec.ContentEnvelope`, `Crucible.Ram.MerkleExec` | `crypto-blake3.json` (22), `rng-exec.json` (6), `codecs-exec.json` (14), `ram-merkle-exec.json` (7) | Bit-exact Rust-vs-Lean differential conformance across BLAKE3 KATs, `keyed-blake3-v2`, RFC 8785 JCS, RFC 8949 CBOR, `CRUCOBJE`, and RAM Merkle trees |
| M8 (Part 4B) | `crucible-device` (byte-exact device reference engines) | `Crucible.Device.NetLinkExec`, `Crucible.Device.BlockExec`, `Crucible.Device.NinepExec` | `device-exec.json` (20) | Live Rust-vs-Lean differential execution over `NetLink`, `BlockDevice` (4 KiB CoW + durability/faults/service/media/flash), and `NinepDevice` (9P2000.L + visibility compaction) |
| M9 (Part 4C) | `crucible-engine` (complete exact-rational Signal DAG & 3D spatial evaluator) | `Crucible.Engine.FaultSignal.Values`, `Crucible.Engine.FaultSignal.Spatial`, `Crucible.Engine.FaultSignal.SourcesAndPure`, `Crucible.Engine.FaultSignal.Stateful` | `signal-eval.json` (24) | Closed-world catalog exhaustiveness (21 sources, 36 pure ops, 9 stateful ops, 12 value types) and 3D spatial atmospheric-fade differential tests |
| M10 (Part 4D) | `crucible-engine`, `crucible-qemu-shmem` (71-effect fault adapters & QEMU Fault ABI v1) | `Crucible.Engine.FaultSignal.Catalog`, `Crucible.Engine.FaultSignal.NetworkAdapter`, `Crucible.Engine.FaultSignal.StorageAdapter`, `Crucible.Protocol.FaultCommandAbi` | `fault-adapters-abi.json` (25) | Closed 71-effect catalog lock (31 network + 20 storage/9p + 20 node), `x86_64`/`aarch64` ABI wire-size & BLAKE3 payload authentication conformance |
| M11 (Part 4E) | `crucible-engine` (authoritative `WorldReducer`, 17-condition triggers, `CRUCIBLE-ELOGSEG` v6 & `RunJournal`) | `Crucible.Engine.Trigger.ConditionsExec`, `Crucible.Engine.Scheduler.EventCodec`, `Crucible.Engine.Scheduler.WorldReducer` | `world-reducer.json` (22) | Closed 56-kind `EVENT_KIND_CATALOG` v8 BLAKE3 digest lock, 17-`Condition` binary/CBOR codec lock, and live `WorldReducer` differential replay |
| M12 (Part 4F) | `crucible-daemon`, `crucible-engine` (10-part `StateRootV0` & closed-world `crucible.guest-tape.v1`) | `Crucible.Engine.StateRootV0` | `state-root-diff-run.json` (16) | Direct CLI `crucible-model diff-run` (`--verify-every-quantum`, `--verify-checkpoints`, `--bisect`) with M5 binary-search divergence bisection |
| M13 (Part 4G) | `crucible-campaign`, `crucible-store`, `crucible-daemon` (campaign DAG & content-store closure verifier) | `Crucible.Campaign.Exec`, `Crucible.Store.Exec` | `diff-campaign.json` (22) | Direct CLI `crucible-model diff-campaign <MANIFEST_OR_DIR \| ->` verifying JSON bundles and live `objects/` + `refs/` store directories |

`crucible-test-support` is test-only harness infrastructure that consumes the
vector suites and live oracle protocol rather than owning production invariants.

## Accounted counterexample vector skip table

Each M0–M6 state-machine module proves at least one **weakened-rule
counterexample** theorem showing that relaxing a specific safety guard (`Rules`
flag set to `false`) reaches a concrete state violating `Inv`. These
counterexample cases are checked in full by `crucible-model replay vectors`
(verifying that the Lean executable reproduces the exact weakened-rule
violation).

When Rust conformance test suites replay vector files against production Rust
implementations, weakened-rule counterexample cases are **explicitly skipped**
by case name (never silently ignored), because production Rust code hard-codes
the strengthened safety invariant and does not expose an insecure toggle. Every
skipped counterexample case is accounted for below:

| Vector file | Counterexample case name | Weakened rule / proof witness | Why skipped in production Rust replay |
| --- | --- | --- | --- |
| `rng-domain.json` | `counterexample-no-length-prefix-collides` | `noLengthPrefix_collides` | Production `DecisionKey` encoding always length-prefixes fields |
| `node-contract.json` | `counterexample-skip-reverse-rollback-leaks-active` | `skipReverseRollback_leaks_active_node` | Production `WorldActivationBarrier` always rolls back in descending order |
| `shmem.json` | `weakened-clear-wake-before-check-loses-wakeup` | `clearWakeBeforeCheck_loses_wakeup` | Production `NodeSlot` clears wake flag only after re-checking runnable state |
| `spsc-ring.json` | `weakened-omit-capacity-guard-overwrites-unread` | `omitCapacityGuard_overwrites_unread_slot` | Production SPSC ring enforces capacity before every enqueue |
| `control-lifecycle.json` | `weakened-allow-control-frame-during-run` | `allowControlFrameDuringRun_corrupts_run_phase` | Production `ControlLifecycle` rejects control frames during run phase |
| `rr-boundary.json` | `weakened-skip-aba-check-drops-wake` | `skipAbaGenCheck_loses_published_generation` | Production RR boundary validates generation before parking |
| `scheduler.json` | `horizon-weakened-exact-ceil-overshoots` | `exactCeil_can_overshoot_pending_delivery` | Production horizon enforces conservative floor ceiling |
| `scheduler.json` | `concurrent-weakened-arrival-order-diverges` | `commitInArrivalOrder_diverges` | Production concurrent run set reduces in canonical order |
| `scheduler.json` | `admission-weakened-ignore-epoch-accepts-stale` | `ignoreEpochOnReplan_accepts_stale_plan` | Production admission checks sealed epoch and context |
| `scheduler.json` | `held-stop-weakened-allows-poisoned-resume` | `allowResumeWhenPoisoned_resumes_poisoned_stop` | Production `HeldHostStop` poisons fail-closed |
| `scheduler.json` | `run-journal-weakened-seal-on-pause-splits-segments` | `sealOnPause_breaks_segment_invariance` | Production `RunJournal` seals solely on 8 MiB boundary or terminal stop |
| `workload.json` | `spatial_pacing_weakened_bdp_overshoot_counterexample` | `allowBdpOvershoot_violates_inv` | Production `SpatialPacing` enforces strict BDP cap |
| `workload.json` | `durable_log_weakened_drop_durable_on_crash` | `dropDurableOnCrash_loses_fsynced_write` | Production `DurableLog` preserves fsynced entries across crash |
| `vm-lifecycle.json` | `registration-weakened-allow-out-of-order` | `allowOutOfOrder_skips_callbacks` | Production plugin registration enforces sequential 10-step order |
| `vm-lifecycle.json` | `idle-freeze-weakened-leak-shmem-flag` | `leakShmemFlagOnRelease_causes_stuck_freeze` | Production `PluginDeviceIoFreeze` clears shmem flag on release |
| `vm-lifecycle.json` | `checkpoint-weakened-unpaused-commit` | `allowUnpausedCommit_commits_while_running` | Production checkpoint commit requires `PAUSED` state |
| `vm-lifecycle.json` | `hot-fork-weakened-skip-unwind-leaks` | `skipUnwindOnFailure_leaks_resources` | Production hot-fork template setup unwinds in reverse order |
| `vm-lifecycle.json` | `guest-doorbell-weakened-oversized` | `allowOversizedDoorbell_exceeds_abi_limit` | Production guest doorbell rejects frames above 4,608 bytes |
| `ram-paging.json` | `weakened-dontneed-before-backing-write-loses-dirty` | `dontneedBeforeBackingWrite_loses_dirty_page` | Production `PagedRamRegion` writes backing store before `MADV_DONTNEED` |
| `devices.json` | `io-core-weakened-drop-on-full` | `dropOnFullOutbox_loses_response` | Production `IoCore` rolls back with `published == 0` when outbox is full |
| `devices.json` | `block-weakened-drop-durable-on-power-loss` | `dropDurableOnPowerLoss_loses_flushed_data` | Production `Block` discards only uncommitted writes on power loss |
| `devices.json` | `ninep-weakened-compact-past-frontier` | `compactPastFrontier_breaks_lookup` | Production `NinepVisibilityState::compact()` stops at `minDataFrontier` |
| `devices.json` | `net-link-weakened-zero-latency-loop` | `zeroLatency_allows_same_tick_loop` | Production `NetLink` enforces `MIN_LINK_LATENCY > 0` |
| `fault-arena.json` | `weakened-wedge-on-abi-invalid` | `wedgeOnAbiInvalid_blocks_drain` | Production `FaultPayloadArena` drains ABI-invalid entries without wedging |
| `cnp.json` | `weakened-open-empty-allowlist-admits-untrusted` | `openEmptyAllowlist_admits_untrusted_peer` | Production `PeerCredPolicy` fails closed on empty allowlist |
| `ram-tracker.json` | `weakened-skip-incarnation-fence-accepts-stale` | `skipIncarnationFence_accepts_stale_receipt` | Production `DirtyTracker` fences receipts by fork incarnation |
| `topology.json` | `weakened_allow_epoch_regression` | `allowEpochRegression_breaks_monotonicity` | Production topology requires strictly advancing `TopologyEpoch` |
| `topology.json` | `weakened_allow_invalid_route_queue` | `allowInvalidRouteQueue_queues_on_down_link` | Production topology refuses queueing frames onto down/missing routes |
| `fault-signal.json` | `binding_2pc_weakened_commit_without_prepare` | `commitWithoutPrepare_leaks_partial_effect` | Production 2PC binding requires prepared batch before commit |
| `fault-signal.json` | `mirrored_sink_weakened_skip_shadow_diverges` | `skipShadowMirror_diverges` | Production `MirroredFaultActionSink` mirrors every committed batch |
| `fault-signal.json` | `replay_mode_weakened_ignore_mismatch` | `ignoreMismatch_accepts_divergent_replay` | Production replay verification rejects mismatches fail-closed |
| `triggers.json` | `quantifiers_weakened_overwrite_terminal` | `overwriteTerminalVerdict_flips_outcome` | Production quantifiers absorb terminal verdicts permanently |
| `triggers.json` | `deadlines_weakened_ignore_expiry` | `ignoreDeadlineExpiry_leaves_obligation_pending` | Production `EventuallyObligation` fails closed on deadline expiry |
| `triggers.json` | `caches_weakened_stale_hit` | `staleCache_returns_wrong_verdict` | Production `HostConditionEvaluationCache` invalidates on epoch change |
| `temporal-graph.json` | `dag_weakened_allow_self_parent` | `allowSelfParent_creates_cycle` | Production search DAG enforces strictly older parent IDs |
| `temporal-graph.json` | `replay_oracle_weakened_skip_verify` | `skipDigestVerify_accepts_divergent_fat_checkpoint` | Production replay oracle authenticates fat checkpoint digests |
| `store.json` | `counterexample_swap_root_before_write_corrupts_index` | `swapRootBeforeWrite_corrupts_index` | Production `BTreeIndex::maybe_compact` fsyncs new page file before root swap |
| `store.json` | `counterexample_journal_before_children_dangles` | `journalBeforeChildren_dangles` | Production `WriteBackJournal` persists children before recording parent |
| `authority.json` | `counterexample_resume_unpromoted_checkpoint_leaks_raw` | `resumeUnpromotedCheckpoint_leaks_raw` | Production `AttemptRuntimeState` forbids resuming `.paused .raw` checkpoints |
| `authority.json` | `counterexample_resume_applying_gc_corrupts_sweep` | `resumeApplyingGc_corrupts_sweep` | Production `DirectoryCampaignGcJournal` refuses resuming `Applying` sweeps |
| `campaign.json` | `counterexample_overspend_budget_violates_cap` | `overspendBudget_violates_cap` | Production `CampaignBudgetLedger` enforces atomic proposal and attempt caps |
| `campaign.json` | `counterexample_worker_count_in_planning_view_breaks_fleet_equivalence` | `workerCountInPlanningView_breaks_fleet_equivalence` | Production `CampaignSnapshot::planning_view()` projects only the 7 semantic roots |
| `control.json` | `counterexample_allow_second_lease_breaks_exclusivity` | `allowSecondLease_breaks_exclusivity` | Production `DebugControllerHolderRegistry` admits at most one active lease per session |
| `control.json` | `counterexample_allow_mutating_gdb_packet_corrupts_readonly` | `allowMutatingGdbPacket_corrupts_readonly` | Production `ReadOnlyGdbFilter` rejects all non-allowlisted packets fail-closed |
| `debug-gateway.json` | `counterexample_partial_swap_exposes_inconsistent_backend` | `partialSwap_exposes_inconsistent_backend` | Production `DebugGateway` requires verification and clean boundary before commit |

## Spec-vs-code conformance ledger

Three production Rust defects were uncovered directly by Lean-vs-Rust
differential conformance suites across M5, M9, and M11; all three were fixed in
the corresponding milestone and locked by regression vectors:

| ID | Milestone | Component | Severity | Finding & resolution | Status |
| --- | --- | --- | --- | --- | --- |
| `CONF-M5-01` | M5 | `crucible-engine` (`model/fault_signal/evaluator/math/arithmetic.rs`) | P0 | Replaying the M5 `fault-signal.json` exact-rational DAG conformance vector uncovered that `ratio_from_i128` passed unreduced `(numerator, denominator)` pairs directly to `ExactRatio::new`, rejecting valid unreduced intermediate sums/products (such as `3/2 + 1/4 = 14/8` before reduction to `7/4`). Fixed in M5 by reducing `(numerator, denominator)` by `gcd_u128` inside `ratio_from_i128` before `i64` bounds checking and `ExactRatio::new` construction. | **Closed** |
| `CONF-M9-01` | M9 | `crucible-engine` (`model/fault_signal/evaluator/math/waveforms.rs`, `spatial_and_stateful.rs`) | P0 | Differential conformance testing of the M9 `signal-eval.json` suite uncovered that opportunity-operation filtering in waveform and stateful signal operators compared `FaultOperation::as_str()` (`snake_case`) directly against signal identifiers (`kebab-case`), making opportunity-keyed filters unsatisfiable whenever operation names contained underscores/hyphens. Fixed in M9 by adding canonical `operation_matches_signal_id` normalization across `waveforms.rs` and `spatial_and_stateful.rs`. | **Closed** |
| `CONF-M11-01` | M11 | `crucible-engine` (`scheduler/event_codec/segment.rs`) | P0 | Closed-world `CRUCIBLE-ELOGSEG` v6 conformance testing in `formal_world_reducer_conformance.rs` uncovered that `decode_scheduler_event_log_segment` accepted arbitrary non-catalog `EventKind` strings and mismatched causal/observational event-class tags during binary segment decoding. Fixed in M11 by hardening `decode_scheduler_event_log_segment` against the closed 56-kind `EVENT_KIND_CATALOG` v8 to fail closed on any unknown `EventKind` or class mismatch. | **Closed** |
| `CONF-M0-M13` | M0–M13 | All Crucible crates (`crucible-determinism` through `crucible-campaign`, `crucible-store`, `crucible-daemon`, and `crucible-qemu-debug-gateway`) | — | All 83 Lean modules compile with `autoImplicit = false`, `warningAsError = true`, zero `sorry`, `#audit_crucible_axioms` passing (37,611 declarations, 797 public theorems), `Crucible.Programs` tree check 100% matching (83 modules / 38 commands), 340/340 conformance vectors passing, all 15 `crucible.formal-oracle.v1` live oracles verified, and both `diff-run` and `diff-campaign` differential CLI checkers passing. | **Verified (0 open P0 gaps)** |

## Verification commands

```sh
# Build the Lean 4 formal library, run #audit_crucible_axioms, and link crucible-model:
cd formal/crucible && lake build

# Replay all 38 vector suites (340 cases):
.lake/build/bin/crucible-model replay vectors

# Run closed-world single-run differential tape verification:
.lake/build/bin/crucible-model diff-run --verify-checkpoints <TAPE_FILE | ->

# Run campaign DAG & content-store closure verification (JSON bundle or live store directory):
.lake/build/bin/crucible-model diff-campaign <MANIFEST_OR_DIR | ->

# Run the hermetic Nix formal check (includes Crucible.Programs tree-completeness check):
nix-build -A checks.formal.crucible
```
