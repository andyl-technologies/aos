# Crucible formal model conformance

This page tracks end-to-end conformance between the Lean 4 formal specification
in [`formal/crucible/`](../../../formal/crucible/lakefile.toml) (see
[Formal model](formal-model.md)) and the Rust/QEMU Crucible implementation
across milestones M0 through M6.

- **Specification scope**: 59 Lean 4 modules, 15,989 audited `Crucible`
  declarations (`#audit_crucible_axioms` passing, zero `sorry`,
  `autoImplicit = false`, `warningAsError = true`), 531 public theorems, 28
  offline vector suites (162 cases total), and 15 stateful
  `crucible.formal-oracle.v1` live oracle backends.
- **Open P0 conformance gaps**: **0**.

## Crate-to-Lean-module conformance matrix (M0–M6)

Every Crucible crate, program boundary, and vector file is mapped to the Lean 4
modules that specify its invariants and the live oracle models that verify its
runtime traces.

| Milestone | Crate / component | Lean 4 modules | Vector files (cases) | Live oracle models |
| --- | --- | --- | --- | --- |
| M0 | `crucible-determinism` | `Crucible.Core.Time`, `Crucible.Core.Rng`, `Crucible.Core.Order`, `Crucible.Core.Digest`, `Crucible.Core.Trace`, `Crucible.Core.Relation`, `Crucible.Core.Machine` | `time-grid.json` (8), `rng-domain.json` (7), `order-key.json` (3), `trace-profile.json` (6) | All oracles validate trace coverage via `Crucible.Core.Trace` |
| M0 | `crucible-node-format`, `crucible-node-transport` | `Crucible.NodeContract`, `Crucible.Protocol.Cnp` | `node-contract.json` (5), `cnp.json` (3) | `node-contract`, `cnp-session` |
| M0–M6 | Nine-program boundary (`crucible` suite) | `Crucible.Programs` | `programs.json` (1) | Verified by `tests/formal/default.nix` tree check |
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

`crucible-test-support` is test-only harness infrastructure that consumes the
vector suites and live oracle protocol rather than owning production invariants.

## Accounted counterexample vector skip table

Each Lean module proves at least one **weakened-rule counterexample** theorem
showing that relaxing a specific safety guard (`Rules` flag set to `false`)
reaches a concrete state violating `Inv`. These counterexample cases are checked
in full by `crucible-model replay vectors` (verifying that the Lean executable
reproduces the exact weakened-rule violation).

When Rust conformance test suites replay vector files against production Rust
implementations, weakened-rule counterexample cases are **explicitly skipped**
by case name (never silently ignored), because production Rust code hard-codes
the strengthened safety invariant and does not expose an insecure toggle. Every
skipped counterexample case is accounted for below:

| Vector file | Counterexample case name | Weakened rule / proof witness | Why skipped in production Rust replay |
| --- | --- | --- | --- |
| `rng-domain.json` | `counterexample-no-length-prefix-collides` | `noLengthPrefix_collides` | Production `DecisionKey` encoding always length-prefixes fields |
| `node-contract.json` | `counterexample-skip-reverse-rollback-leaks-active` | `skipReverseRollback_leaks_active` | Production `WorldActivationBarrier` always rolls back in descending order |
| `shmem.json` | `weakened-clear-wake-before-check-loses-wakeup` | `clearWakeBeforeCheck_loses_wakeup` | Production `NodeSlot` clears wake flag only after re-checking runnable state |
| `spsc-ring.json` | `weakened-omit-capacity-guard-overwrites-unread` | `omitCapacityGuard_overwrites_unread` | Production SPSC ring enforces capacity before every enqueue |
| `control-lifecycle.json` | `weakened-allow-control-frame-during-run` | `allowControlFrameDuringRun_breaks_isolation` | Production `ControlLifecycle` rejects control frames during run phase |
| `rr-boundary.json` | `weakened-skip-aba-check-drops-wake` | `skipAbaGenCheck_drops_wake` | Production RR boundary validates generation before parking |
| `scheduler.json` | `horizon-weakened-exact-ceil-overshoots` | `exactCeil_overshoots_horizon` | Production horizon enforces conservative floor ceiling |
| `scheduler.json` | `concurrent-weakened-arrival-order-diverges` | `arrivalOrder_diverges` | Production concurrent run set reduces in canonical order |
| `scheduler.json` | `admission-weakened-ignore-epoch-accepts-stale` | `ignoreEpoch_accepts_stale_admission` | Production admission checks sealed epoch and context |
| `scheduler.json` | `held-stop-weakened-allows-poisoned-resume` | `allowPoisonedResume_continues_after_fault` | Production `HeldHostStop` poisons fail-closed |
| `scheduler.json` | `run-journal-weakened-seal-on-pause-splits-segments` | `sealOnPause_breaks_segment_invariance` | Production `RunJournal` seals solely on 8 MiB boundary or terminal stop |
| `workload.json` | `spatial_pacing_weakened_bdp_overshoot_counterexample` | `allowBdpOvershoot_violates_invariant` | Production `SpatialPacing` enforces strict BDP cap |
| `workload.json` | `durable_log_weakened_drop_durable_on_crash` | `dropDurableOnCrash_loses_committed_entry` | Production `DurableLog` preserves fsynced entries across crash |
| `vm-lifecycle.json` | `registration-weakened-allow-out-of-order` | `allowOutOfOrder_skips_step` | Production plugin registration enforces sequential 10-step order |
| `vm-lifecycle.json` | `idle-freeze-weakened-leak-shmem-flag` | `leakShmemFlagOnRelease_leaves_frozen` | Production `PluginDeviceIoFreeze` clears shmem flag on release |
| `vm-lifecycle.json` | `checkpoint-weakened-unpaused-commit` | `allowUnpausedCommit_corrupts_epoch` | Production checkpoint commit requires `PAUSED` state |
| `vm-lifecycle.json` | `hot-fork-weakened-skip-unwind-leaks` | `skipUnwindOnFailure_leaks_resources` | Production hot-fork template setup unwinds in reverse order |
| `vm-lifecycle.json` | `guest-doorbell-weakened-oversized` | `allowOversizedDoorbell_corrupts_frame` | Production guest doorbell rejects frames above 4,608 bytes |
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

| ID | Milestone | Component | Severity | Finding & resolution | Status |
| --- | --- | --- | --- | --- | --- |
| `CONF-M5-01` | M5 | `crucible-engine` (`model/fault_signal/evaluator/math/arithmetic.rs`) | P0 | Replaying the M5 `fault-signal.json` exact-rational DAG conformance vector uncovered that `ratio_from_i128` passed unreduced `(numerator, denominator)` pairs directly to `ExactRatio::new`, rejecting valid unreduced intermediate sums/products (such as `3/2 + 1/4 = 14/8` before reduction to `7/4`). Fixed in M5 by reducing `(numerator, denominator)` by `gcd_u128` inside `ratio_from_i128` before `i64` bounds checking and `ExactRatio::new` construction. | **Closed** |
| `CONF-M0-M6` | M0–M6 | All Crucible crates (`crucible-determinism` through `crucible-qemu-debug-gateway`) | — | All 59 Lean modules compile with `autoImplicit = false`, `warningAsError = true`, zero `sorry`, `#audit_crucible_axioms` passing (15,989 declarations), `Crucible.Programs` tree check 100% matching, 162/162 conformance vectors passing, and all 15 `crucible.formal-oracle.v1` live oracles verified. | **Verified (0 open P0 gaps)** |

## Verification commands

```sh
# Build the Lean 4 formal library, run #audit_crucible_axioms, and link crucible-model:
cd formal/crucible && lake build

# Replay all 28 vector suites (162 cases):
.lake/build/bin/crucible-model replay vectors

# Run the hermetic Nix formal check (includes Crucible.Programs tree-completeness check):
nix-build -A checks.formal.crucible
```
