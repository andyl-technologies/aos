# Formal model

The Lean 4 project in [`formal/crucible/`](../../../formal/crucible/lakefile.toml)
is the executable specification of Crucible's deterministic simulation core,
universal simulation node contract (`WorldActivationBarrier`), host/plugin
process boundary (`NodeSlot` rendezvous, bounded SPSC rings, `ControlLifecycle`,
circular `FaultPayloadArena`, CNP/1 framing and `PeerCredPolicy`, QEMU's 8-state
`RRCrucibleSimExecState` and `qemu_crucible_fault_active_mask`), VM lifecycle
and host RAM paging (10-step plugin registration, idle wake planning and
`PluginDeviceIoFreeze`, checkpoint epoch invalidation, 8-phase hot-fork template
setup and reverse unwind, paused-only `PagedRamRegion` + `MemoryBudgetPermit`
conservation, and guest doorbell ABI), deterministic devices (`IoCore`, `Block`,
`Ninep` compaction bisimulation, `NetLink`), RAM `DirtyTracker` and opaque
Merkle hydration, authoritative scheduler spine (conservative horizon, parallel
host-worker confluence, sealed RUN admission, fail-closed held-stop poisoning,
and 8 MiB Run Journal sealing), dynamic topology (`TopologyEpoch`), fault-signal
pipeline (acyclic exact-rational DAG evaluator with inert-route fast-path
bisimulation, 2PC binding transactions, `MirroredFaultActionSink`, and
`LockedEffect`/`RecomputedCause` replay verification), 5-quantifier triggers
(terminal absorption, 3-valued `TriggerDeadlineProjection` and
`EventuallyObligation` fail-closed expiry, online-vs-offline bisimulation, and
epoch-invalidated leaf caches), temporal search graph (acyclic DAG, fat-vs-thin
replay-oracle equivalence, POR canonicalization idempotence, fail-closed
symmetry orbit equivalence, controllable-only schedule minimization, and
divergence bisection), durable storage (`Crucible.Store`), daemon run authority
and GC (`Crucible.Authority`), persistent campaigns and exact integer planner
math (`Crucible.Campaign`), session lifecycle and read-only GDB control
(`Crucible.Control`), GPL two-phase `DebugGateway` backend replacement
(`Crucible.DebugGateway`), trace coverage policy, and nine-program privilege
and license boundaries. See
[Formal model conformance](formal-model-conformance.md) for the crate-to-module
conformance matrix, accounted counterexample skip table, and spec-vs-code
conformance ledger.

[`Crucible.lean`](../../../formal/crucible/Crucible.lean) is the root of the
library. Every theorem is machine-checked on build (`autoImplicit = false`,
`warningAsError = true`, zero `sorry`), and the executable
`crucible-model` computes every vector and live oracle verdict directly from
the same Lean definitions the theorems reason about.

The project uses only Lean's core library and declares zero external Lake
dependencies. It is built hermetically from source by the AOS
[`lean4`](../../../pkgs/toolchain/lean4.nix) package and packaged as
[`crucible-model`](../../../pkgs/tools/crucible/crucible-model.nix) (Apache-2.0).

## Axiom audit

[`CrucibleAudit.lean`](../../../formal/crucible/CrucibleAudit.lean) runs
`#audit_crucible_axioms` (defined in
[`CrucibleAudit/Command.lean`](../../../formal/crucible/CrucibleAudit/Command.lean))
as part of the default Lake build. Elaboration fails if any declaration in the
`Crucible` namespace or any `Crucible.*` module depends on an axiom outside
Lean's standard three (`propext`, `Classical.choice`, `Quot.sound`). Platform
and cryptographic assumptions are stated explicitly as definitions and theorem
hypotheses rather than axioms.

Across the full formal specification, the audit covers 49,497 `Crucible`
declarations across 95 modules (1,081 public theorems, zero `sorry`).

## Program table and boundary theorems

[`Crucible.Programs`](../../../formal/crucible/Crucible/Programs.lean) partitions
Crucible into nine cooperating programs across strict license, determinism,
observer, and run-authority boundaries:

| Program | Role | Must never | Modules | Commands |
| --- | --- | --- | --- | --- |
| `qemu-crucible` | Patched QEMU TCG emulator executing unmodified guest kernels under instruction-count virtual time. | Read host clock in core, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Core.Time`, `Crucible.Core.Trace`, `Crucible.Cpu.InstructionBoundary`, `Crucible.Cpu.InterruptModel`, `Crucible.Cpu.MemoryFaultBus`, `Crucible.Cpu.RegisterFile`, `Crucible.Crypto.Sha256`, `Crucible.DebugGateway`, `Crucible.Device.AcceleratorExec`, `Crucible.Protocol.NodeFaultCodec`, `Crucible.Vm.Checkpoint`, `Crucible.Vm.ClockModel`, `Crucible.Vm.FaultEngine`, `Crucible.Vm.HotFork`, `Crucible.Vm.RrBoundary`, `Crucible.Vm.RrMachine` | `accelerator-exec`, `clock-model`, `crypto-sha256`, `debug-gateway`, `fault-engine`, `instruction-boundary`, `interrupt-model`, `memory-fault-bus`, `node-fault-codec`, `register-file`, `rr-boundary`, `rr-machine`, `time-grid`, `trace-profile`, `vm-lifecycle` |
| `crucible-qemu-plugin` | In-QEMU TCG plugin enforcing virtual-time ceilings, idle parking, shared-memory ring I/O, and white-box markers. | Read host clock in core, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Core.Order`, `Crucible.Core.Time`, `Crucible.Core.Trace`, `Crucible.Cpu.InstructionBoundary`, `Crucible.Cpu.InterruptModel`, `Crucible.Cpu.MemoryFaultBus`, `Crucible.Cpu.RegisterFile`, `Crucible.Crypto.Sha256`, `Crucible.Device.AcceleratorExec`, `Crucible.Protocol.Control`, `Crucible.Protocol.FaultArena`, `Crucible.Protocol.FaultCommandAbi`, `Crucible.Protocol.NodeFaultCodec`, `Crucible.Protocol.Shmem`, `Crucible.Protocol.SpscRing`, `Crucible.Vm.ClockModel`, `Crucible.Vm.Guest`, `Crucible.Vm.IdlePlan`, `Crucible.Vm.Registration`, `Crucible.Vm.RrBoundary`, `Crucible.Vm.RrMachine` | `accelerator-exec`, `clock-model`, `control-lifecycle`, `crypto-sha256`, `fault-adapters-abi`, `fault-arena`, `instruction-boundary`, `interrupt-model`, `memory-fault-bus`, `node-fault-codec`, `order-key`, `register-file`, `rr-boundary`, `rr-machine`, `shmem`, `spsc-ring`, `time-grid`, `trace-profile`, `vm-lifecycle` |
| `crucible-guest` | Optional guest-side helper emitting white-box doorbell markers. | Link GPL QEMU, read host clock in core, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Core.Time`, `Crucible.Core.Trace`, `Crucible.Vm.Guest` | `time-grid`, `trace-profile`, `vm-lifecycle` |
| `crucible-qemu-host` | Apache-licensed host process supervising `qemu-crucible` over the versioned control socket and shared-memory ABI. | Link GPL QEMU, read host clock in core, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Codec.Cbor`, `Crucible.Core.Order`, `Crucible.Core.Time`, `Crucible.Core.Trace`, `Crucible.Cpu.InstructionBoundary`, `Crucible.Cpu.InterruptModel`, `Crucible.Cpu.MemoryFaultBus`, `Crucible.Cpu.RegisterFile`, `Crucible.Crypto.Blake3`, `Crucible.Crypto.Sha256`, `Crucible.Device.AcceleratorExec`, `Crucible.Device.Block`, `Crucible.Device.BlockExec`, `Crucible.Device.IoCore`, `Crucible.Device.NetLink`, `Crucible.Device.NetLinkExec`, `Crucible.Device.Ninep`, `Crucible.Device.NinepExec`, `Crucible.Engine.FaultSignal.Catalog`, `Crucible.Engine.FaultSignal.StorageAdapter`, `Crucible.NodeContract`, `Crucible.Protocol.Control`, `Crucible.Protocol.FaultArena`, `Crucible.Protocol.FaultCommandAbi`, `Crucible.Protocol.NodeFaultCodec`, `Crucible.Protocol.Shmem`, `Crucible.Protocol.SpscRing`, `Crucible.Ram`, `Crucible.Ram.MerkleExec`, `Crucible.Vm.Checkpoint`, `Crucible.Vm.ClockModel`, `Crucible.Vm.FaultEngine`, `Crucible.Vm.HotFork`, `Crucible.Vm.IdlePlan`, `Crucible.Vm.RamPaging`, `Crucible.Vm.Registration`, `Crucible.Vm.RrBoundary`, `Crucible.Vm.RrMachine` | `accelerator-exec`, `clock-model`, `control-lifecycle`, `crypto-sha256`, `device-exec`, `devices`, `fault-adapters-abi`, `fault-arena`, `fault-engine`, `instruction-boundary`, `interrupt-model`, `memory-fault-bus`, `node-contract`, `node-fault-codec`, `order-key`, `ram-merkle-exec`, `ram-paging`, `ram-tracker`, `register-file`, `rr-boundary`, `rr-machine`, `shmem`, `spsc-ring`, `time-grid`, `trace-profile`, `vm-lifecycle` |
| `crucible-engine` | Single authoritative scheduler, scenario reducer, decision-RNG coordinator, fault engine, and activation barrier. | Link GPL QEMU, read host clock in core, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Campaign`, `Crucible.Campaign.Exec`, `Crucible.Codec.Cbor`, `Crucible.Codec.Jcs`, `Crucible.Core.Digest`, `Crucible.Core.Order`, `Crucible.Core.Rng`, `Crucible.Core.RngExec`, `Crucible.Core.Time`, `Crucible.Core.Trace`, `Crucible.Cpu.InstructionBoundary`, `Crucible.Cpu.InterruptModel`, `Crucible.Cpu.MemoryFaultBus`, `Crucible.Cpu.RegisterFile`, `Crucible.Crypto.Blake3`, `Crucible.Crypto.Sha256`, `Crucible.Crypto.StableHasher`, `Crucible.Device.AcceleratorExec`, `Crucible.Device.Block`, `Crucible.Device.BlockExec`, `Crucible.Device.IoCore`, `Crucible.Device.NetLink`, `Crucible.Device.NetLinkExec`, `Crucible.Device.Ninep`, `Crucible.Device.NinepExec`, `Crucible.Engine.AutonomousWorld`, `Crucible.Engine.ClosedWorld`, `Crucible.Engine.FaultSignal.Binding2PC`, `Crucible.Engine.FaultSignal.Catalog`, `Crucible.Engine.FaultSignal.Evaluator`, `Crucible.Engine.FaultSignal.MirroredSink`, `Crucible.Engine.FaultSignal.NetworkAdapter`, `Crucible.Engine.FaultSignal.ReplayMode`, `Crucible.Engine.FaultSignal.SourcesAndPure`, `Crucible.Engine.FaultSignal.Spatial`, `Crucible.Engine.FaultSignal.Stateful`, `Crucible.Engine.FaultSignal.StorageAdapter`, `Crucible.Engine.FaultSignal.Values`, `Crucible.Engine.Scheduler.Admission`, `Crucible.Engine.Scheduler.Concurrent`, `Crucible.Engine.Scheduler.EventCodec`, `Crucible.Engine.Scheduler.HeldStop`, `Crucible.Engine.Scheduler.Horizon`, `Crucible.Engine.Scheduler.RunJournal`, `Crucible.Engine.Scheduler.WorldReducer`, `Crucible.Engine.StateRootV0`, `Crucible.Engine.TemporalGraph.Bisection`, `Crucible.Engine.TemporalGraph.Dag`, `Crucible.Engine.TemporalGraph.Minimization`, `Crucible.Engine.TemporalGraph.Por`, `Crucible.Engine.TemporalGraph.ReplayOracle`, `Crucible.Engine.TemporalGraph.Symmetry`, `Crucible.Engine.Topology`, `Crucible.Engine.Trigger.Caches`, `Crucible.Engine.Trigger.ConditionsExec`, `Crucible.Engine.Trigger.Deadlines`, `Crucible.Engine.Trigger.OfflineBisim`, `Crucible.Engine.Trigger.Quantifiers`, `Crucible.NodeContract`, `Crucible.Protocol.FaultCommandAbi`, `Crucible.Protocol.NodeFaultCodec`, `Crucible.Ram.MerkleExec`, `Crucible.Vm.ClockModel`, `Crucible.Vm.RrMachine`, `Crucible.Workload.Env`, `Crucible.Workload.Guidance` | `accelerator-exec`, `autonomous-world`, `campaign`, `clock-model`, `closed-world`, `codecs-exec`, `crypto-blake3`, `crypto-sha256`, `device-exec`, `devices`, `diff-campaign`, `fault-adapters-abi`, `fault-signal`, `guidance`, `instruction-boundary`, `interrupt-model`, `memory-fault-bus`, `node-contract`, `node-fault-codec`, `order-key`, `ram-merkle-exec`, `register-file`, `rng-domain`, `rng-exec`, `rr-machine`, `scheduler`, `signal-eval`, `state-root-diff-run`, `temporal-graph`, `time-grid`, `topology`, `trace-profile`, `triggers`, `workload`, `world-reducer` |
| `crucible-store` | Content-addressed store persisting domain-separated scenarios, checkpoints, extents, observations, findings, and campaign facts. | Link GPL QEMU, read host clock in core, mutate canonical state, hold run authority, or exceed published ceilings. | `Crucible.Codec.Cbor`, `Crucible.Codec.ContentEnvelope`, `Crucible.Core.Digest`, `Crucible.Core.Rng`, `Crucible.Core.RngExec`, `Crucible.Core.Trace`, `Crucible.Crypto.Blake3`, `Crucible.Ram`, `Crucible.Ram.MerkleExec`, `Crucible.Store`, `Crucible.Store.Exec` | `codecs-exec`, `crypto-blake3`, `diff-campaign`, `ram-merkle-exec`, `ram-tracker`, `rng-domain`, `rng-exec`, `store`, `trace-profile` |
| `crucible-daemon` | Control-plane daemon serving the RPC API and owning the single run-authority journal. | Link GPL QEMU, mutate canonical state, write committed objects, or exceed published ceilings. | `Crucible.Authority`, `Crucible.Campaign`, `Crucible.Campaign.Exec`, `Crucible.Codec.Cbor`, `Crucible.Codec.ContentEnvelope`, `Crucible.Codec.Jcs`, `Crucible.Control`, `Crucible.Core.Trace`, `Crucible.Crypto.Blake3`, `Crucible.DebugGateway`, `Crucible.Engine.AutonomousWorld`, `Crucible.Engine.ClosedWorld`, `Crucible.Engine.FaultSignal.Catalog`, `Crucible.Engine.FaultSignal.NetworkAdapter`, `Crucible.Engine.FaultSignal.StorageAdapter`, `Crucible.Engine.StateRootV0`, `Crucible.NodeContract`, `Crucible.Protocol.Cnp`, `Crucible.Ram`, `Crucible.Ram.MerkleExec`, `Crucible.Store.Exec`, `Crucible.Vm.Checkpoint`, `Crucible.Vm.HotFork`, `Crucible.Vm.RamPaging` | `authority`, `autonomous-world`, `campaign`, `closed-world`, `cnp`, `codecs-exec`, `control`, `crypto-blake3`, `debug-gateway`, `diff-campaign`, `fault-adapters-abi`, `node-contract`, `ram-merkle-exec`, `ram-paging`, `ram-tracker`, `state-root-diff-run`, `trace-profile`, `vm-lifecycle` |
| `crucible-cli` | Operator CLI issuing control-plane RPCs and rendering read-only observations and traces. | Link GPL QEMU, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Control`, `Crucible.Core.Trace`, `Crucible.Workload`, `Crucible.Workload.Env`, `Crucible.Workload.Guidance`, `Crucible.Workload.Main`, `Crucible.Workload.NetQueue`, `Crucible.Workload.SpatialPacing`, `Crucible.Workload.Spec`, `Crucible.Workload.Storage` | `control`, `guidance`, `trace-profile`, `workload` |
| `cnp-provider` | Pluggable CNP/1 simulation node provider (QEMU-SIM, `gem5 + DMTCP`, or opt-in quantized KVM). | Link GPL QEMU, read host clock in core, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Codec.Jcs`, `Crucible.Core.Time`, `Crucible.Crypto.Blake3`, `Crucible.NodeContract`, `Crucible.Protocol.Cnp` | `cnp`, `codecs-exec`, `crypto-blake3`, `node-contract`, `time-grid` |

Three shared foundation modules (`Crucible.Core.Machine`,
`Crucible.Core.Relation`, `Crucible.Programs`) stay disjoint from per-program
module lists (`shared_apart`). The table proves:

- `programs_distinct`, `modelCommands_distinct`, `allCommands_distinct`: no
  duplicate program or command names.
- `every_command_covered`, `every_program_specified`: every model command is
  assigned to at least one program, and every program names at least one module
  and vector command.
- `license_boundary_isolated`: only `qemu-crucible` and `crucible-qemu-plugin`
  may hold `linkGplQemu`.
- `determinism_core_pure`: only `crucible-daemon` and `crucible-cli` may hold
  `readHostClockInCore`.
- `observers_read_only`: `crucible-cli` and `crucible-guest` can neither mutate
  canonical state nor write committed store objects.
- `one_run_authority`: only `crucible-daemon` holds `holdRunAuthority`.
- `no_ceiling_bypass`: no program holds `exceedPublishedCeiling`.

Outside Lean, [`tests/formal/default.nix`](../../../tests/formal/default.nix)
runs `crucible-model replay vectors` and compares the `modules` and `commands`
arrays in `vectors/programs.json` against the actual `.lean` files under
`Crucible/` and `.json` files under `vectors/`, failing the check on any
omission or drift.

## M0 modules

### Core substrate (`Crucible.Core.*`)

- **[`Crucible.Core.Relation`](../../../formal/crucible/Crucible/Core/Relation.lean)**:
  reflexive-transitive closure (`Star`, `Star.invariant`, `Star.single`,
  `Star.trans`, `Star.head`) and reachability (`CanReach`, `CanReach.now`,
  `CanReach.after`, `CanReach.extend`).
- **[`Crucible.Core.Machine`](../../../formal/crucible/Crucible/Core/Machine.lean)**:
  reusable guarded `StepMachine` (`Allowed`, `apply`, `check`, `check_sound`,
  `attempt`, `replay`, `replayStrict`) together with `Refines` and `Simulates`
  for transporting safety invariants across refinements.
- **[`Crucible.Core.Time`](../../../formal/crucible/Crucible/Core/Time.lean)**:
  exact picosecond virtual time (`TICKS_PER_INSTRUCTION := 50`,
  `TICKS_PER_NS := 1000`), four-phase superdense `Position`
  (`boundaryControl < publication < delivery < reaction`) with strict total
  order and strictly advancing `reactionPublication`/`advancePs`, regular
  `QuantumGrid` (`contains_boundary`, `predecessor_le`, `le_successor`,
  `contains_iff_pred_eq_succ`), and fail-closed `TimingModel.verifyCeiling`
  that refuses off-grid ceilings on quantized nodes without silent rounding.
- **[`Crucible.Core.Rng`](../../../formal/crucible/Crucible/Core/Rng.lean)**:
  length-prefixed domain-separated `DecisionKey`
  `(rootSeed, domain, name, event?, pos)` matching
  `crates/crucible/crucible-determinism/src/lib.rs`, with proved preimage
  injectivity (`key_injective`), entity-insertion non-interference
  (`entity_insertion_noninterference`), fail-closed rejection of legacy
  `splitmix64-v1` (`legacy_splitmix64_rejected`), and a weakened `Rules`
  counterexample (`noLengthPrefix_collides`) proving that omitting length
  prefixes makes `("a", "bc")` and `("ab", "c")` collide.
- **[`Crucible.Core.Order`](../../../formal/crucible/Crucible/Core/Order.lean)**:
  canonical cross-node `DeliveryKey` `(virtualTime, consumer, producer, seq)`
  with proved strict total order (`lt_irrefl`, `lt_trans`, `lt_trichotomy`,
  `lt_asymm`, `le_antisymm`) and `canonicalSort`.
- **[`Crucible.Core.Digest`](../../../formal/crucible/Crucible/Core/Digest.lean)**:
  all 14 `ObjectKind` tags from `crucible-store` and length-prefixed
  `ContentTag` envelopes with proved injectivity and disjointness
  (`ObjectKind.disjoint`, `ContentTag.envelope_disjoint`).
- **[`Crucible.Core.Trace`](../../../formal/crucible/Crucible/Core/Trace.lean)**:
  14 typed `TraceChannel` values (`barrier`, `lifecycle`, `hot_fork_ckpt`,
  `ram_paging`, `storage_gc`, `campaign`, `shmem_rr`, `scheduler`,
  `net_frames`, `disk_io`, `fault_signal`, `triggers`, `guest_markers`,
  `search_graph`), 8 `TraceProfile` presets (`auto`, `off`, `lifecycle`,
  `workload_net`, `workload_storage`, `workload_full`, `engine_verify`,
  `full_debug`), and fail-closed `validateCoverage` with proved rejection
  theorems (`validateCoverage_rejects_missing_required`,
  `validateCoverage_rejects_insufficient_payload_cap`,
  `validateCoverage_ok_iff`).

### Node contract (`Crucible.NodeContract`)

[`Crucible.NodeContract`](../../../formal/crucible/Crucible/NodeContract.lean)
is a 6-part model of `WorldActivationBarrier` matching
`crates/crucible/crucible-engine/src/node_contract/barrier.rs`:

1. Explicit `BarrierState` (`pending | active | rolledBack | shutDown`) and
   strictly ascending `NodeEntry` table.
2. Events (`registerNode`, `activateAll`, `stepNode`, `pauseNode`,
   `captureCheckpoint`, `restoreCheckpoint`, `shutdownAll`) and structured
   `Refusal` reasons.
3. Sound executable guard (`check`, `check_sound`), transition function
   (`applyWith`), and `StepMachine` instance (`machine`).
4. Inductive invariant `Inv` enforcing strict ascending node IDs, zero active
   nodes outside `active`, and strict descending rollback/shutdown orders.
5. Proved safety and reachability theorems (`Inv.reach`,
   `no_active_after_rollback`, `no_step_outside_active`, `can_reach_active`,
   `can_reach_rolledBack`, `can_reach_shutDown`, `can_reach_shutDown_from_any`).
6. Weakened-rules counterexample (`skipReverseRollback_leaks_active_node`)
   demonstrating that omitting reverse rollback on partial activation failure
   leaves an active node leaked inside a `rolledBack` barrier.

## M1 modules: Process boundary and scheduler spine

### Host/plugin process boundary (`Crucible.Protocol.*`, `Crucible.Vm.RrBoundary`)

- **[`Crucible.Protocol.Shmem`](../../../formal/crucible/Crucible/Protocol/Shmem.lean)**:
  models the `NodeSlot` host/plugin shared-memory rendezvous (`wake_signal`,
  `host_publication_signal`, published `ceiling`, `reached`, `idleWake`,
  `publishGen`, and `NodeStatus` `running | idle | paused | stopped`) matching
  `crates/crucible/crucible-qemu-shmem/src/shmem/frame_node/`. Proves
  `Inv.reach`, `ceiling_non_overrun` (`reached ≤ ceiling`),
  `idle_status_preserved_on_retain`, **lost-wakeup impossibility**
  (`no_lost_wakeup_plugin`, `no_lost_wakeup_host`), `CanReach` liveness
  (`can_reach_running_from_any_live`, `can_reach_stopped`), and the weakened
  counterexample `clearWakeBeforeCheck_loses_wakeup`.
- **[`Crucible.Protocol.SpscRing`](../../../formal/crucible/Crucible/Protocol/SpscRing.lean)**:
  models the bounded lock-free Lamport SPSC ring (`RingHeader`, monotonic
  `head`/`tail`, modular slot indexing, and reversible hot-fork producer and
  consumer admission barriers) matching
  `crates/crucible/crucible-qemu-shmem/src/shmem/ring_coverage.rs`. Proves
  `Inv.reach`, `live_count_bounded` (`head ≤ tail ∧ tail - head ≤ capacity`),
  exact FIFO preservation (`fifo_prefix_exact`, `drained_eq_pushed`),
  `can_reach_empty`, and the weakened counterexample
  `omitCapacityGuard_overwrites_unread_slot`.
- **[`Crucible.Protocol.Control`](../../../formal/crucible/Crucible/Protocol/Control.lean)**:
  models the 8-state `ControlLifecycle` state machine matching
  `crates/crucible/crucible-qemu-protocol/src/lifecycle.rs`, including
  `ControlFrameDuringRun` separation (`control_frame_during_run_rejected`),
  nonzero `SetupAck` rejection (`non_ready_setup_ack_rejected`), terminal
  `Quit` (`quit_is_terminal`), reachability (`normal_lifecycle_reaches_quit`,
  `can_reach_quit_from_any`), and the weakened counterexample
  `allowControlFrameDuringRun_corrupts_run_phase`.
- **[`Crucible.Vm.RrBoundary`](../../../formal/crucible/Crucible/Vm/RrBoundary.lean)**:
  models QEMU's exact 8-state `RRCrucibleSimExecState` (`0..7`), durable
  control-boundary generations (`request`, `ack`, `complete`, `scheduleToken`),
  wake-claim ABA epochs, and `qemu_crucible_fault_active_mask` conservativity
  matching `accel/tcg/tcg-accel-ops-rr.h` and
  `crates/crucible/crucible-qemu-host/src/supervision/rr_control_boundary_trace.rs`.
  Proves `Inv.reach`, `RrExecState.discriminant_injective`,
  `generation_monotonic_order`, `fault_mask_conservative` (no false negatives
  on fast-path inline fault checks), deadlock-free completion
  (`can_reach_control_complete`, `can_reach_idle_settled`), and the weakened
  ABA counterexample `skipAbaGenCheck_loses_published_generation`.

### Authoritative scheduler spine (`Crucible.Engine.Scheduler.*`)

- **[`Crucible.Engine.Scheduler.Horizon`](../../../formal/crucible/Crucible/Engine/Scheduler/Horizon.lean)**:
  models `SchedulerIcountRounding::ConservativeFloor` and
  `SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA = 1`. Proves
  `conservativeFloor_le_target`, `conservativeFloor_ceiling_safe`
  (`publishedCeiling ≤ minPendingDelivery`), `restrictedWith` absorption,
  `Inv.reach`, `can_reach_control_applied`, and the weakened `ExactCeil`
  overshoot counterexample `exactCeil_can_overshoot_pending_delivery`.
- **[`Crucible.Engine.Scheduler.Concurrent`](../../../formal/crucible/Crucible/Engine/Scheduler/Concurrent.lean)**:
  models `SchedulerConcurrentRunSet` parallel host-worker execution vs serial
  1-worker execution. Proves **`host_worker_confluence`** (any permutation of
  independent worker completions yields a bit-identical committed `WorldState`
  and canonical `DeliveryKey`-ordered event log), `parallel_equals_serial`,
  and the weakened arrival-order counterexample `commitInArrivalOrder_diverges`.
- **[`Crucible.Engine.Scheduler.Admission`](../../../formal/crucible/Crucible/Engine/Scheduler/Admission.lean)**:
  models `PreparedRunAdmission` sealing and input-boundary replanning. Proves
  `Inv.reach`, `dispatch_never_exceeds_semantic_horizon`,
  `stale_epoch_replan_rejected`, `cannot_widen_beyond_semantic_horizon`,
  `can_reach_idle`, and the weakened counterexample
  `ignoreEpochOnReplan_accepts_stale_plan`.
- **[`Crucible.Engine.Scheduler.HeldStop`](../../../formal/crucible/Crucible/Engine/Scheduler/HeldStop.lean)**:
  models `HeldHostStop` committed guest-stop settlement and fail-closed
  poisoning. Proves `Inv.reach`, `poisoned_blocks_resume`,
  `poisoned_blocks_settle`, `poisoned_is_non_checkpointable`,
  `failed_release_with_mutation_poisons`, `can_reach_clear_via_teardown`, and
  the weakened counterexample `allowResumeWhenPoisoned_resumes_poisoned_stop`.
- **[`Crucible.Engine.Scheduler.RunJournal`](../../../formal/crucible/Crucible/Engine/Scheduler/RunJournal.lean)**:
  models single-writer `RunJournal` 8 MiB (`8 * 1024 * 1024` bytes)
  size-and-stop-only sealing. Proves `seal_target_is_8mib`, `Inv.reach`,
  `checkpoint_preserves_journal`, `pause_preserves_journal`,
  `fork_preserves_journal`, `wall_clock_invariance`,
  `worker_count_invariance`, `sealing_invariant_under_non_sealing_ops`,
  `can_reach_stopped`, and the weakened counterexample
  `sealOnPause_breaks_segment_invariance`.

## M2 modules: `Crucible.Workload` User SDK and `spatial-pacing-oracle`

M2 opens Crucible's formal verification stack to user-authored workload
invariants. Users import `Crucible.Workload` (re-exported by
[`Crucible/Workload.lean`](../../../formal/crucible/Crucible/Workload.lean) and
installed as a zero-dependency Lake library under
`$out/share/crucible/formal/`) to prove domain-specific invariants in Lean 4
and compile a standalone `crucible.formal-oracle.v1` oracle binary in ten lines
of code.

### SDK modules (`Crucible.Workload.*`)

- **[`Crucible.Workload.Env`](../../../formal/crucible/Crucible/Workload/Env.lean)**:
  canonical `WorldObs` observation types and JSON wire codecs matching
  `FormalTraceEvent`:
  - `NetFrame` → `"net_frame_observed"` (`net_frames`)
  - `LinkStateChange` → `"link_state_changed"` (`net_frames`)
  - `DiskOp` → `"disk_op_observed"` (`disk_io`)
  - `NodeLifecycleObs` → `"node_lifecycle_observed"` (`lifecycle`)
  - `AppliedFaultObs` → `"applied_fault_observed"` (`fault_signal`)
  - `GuestMarkerObs` → `"guest_marker_observed"` (`guest_markers`)
- **[`Crucible.Workload.Spec`](../../../formal/crucible/Crucible/Workload/Spec.lean)**:
  defines `WorkloadSpec` (`oracleId`, `oracleDigest`, `requiredChannels`,
  `optionalChannels`, `init`, `project`, `machine`, `inv`, `inv_init`,
  `inv_step`, `describeRefusal`) and structured `Violation` diagnostics
  (`machine`, `invariant`, `failedGuard`, `reason`). Proves generic safety
  transport theorems (`WorkloadSpec.inv_reach`,
  `WorkloadSpec.check_preserves_inv`, `WorkloadSpec.attempt_preserves_inv`,
  `WorkloadSpec.replay_preserves_inv`,
  `WorkloadSpec.replayStrict_preserves_inv`,
  `WorkloadSpec.stepObs_preserves_inv`).
- **[`Crucible.Workload.NetQueue`](../../../formal/crucible/Crucible/Workload/NetQueue.lean)**:
  reusable proven networking primitives for satellite, robotic, IoT, and mobile
  topologies:
  - `TokenBucket` (`tokens_le_capacity`, `tokens_le_capacity_refill`,
    `send_respects_budget`)
  - `PriorityQueue` (`queue_depth_bounded`, `dequeue_preserves_inv`,
    `high_priority_not_starved_by_low`, weakened counterexample
    `allowLowBeforeHigh_inverts_priority`)
  - `InFlightWindow` (`inflight_le_bdp`, `ack_decreases_inflight`,
    `updateBdp_preserves_inv`, weakened counterexample
    `skipBdpGuard_exceeds_bdp`)
  - `HandoverState` (`no_duplicate_delivery_across_handover`,
    `deliver_preserves_inv`, `monotonic_seq_per_beam`)
- **[`Crucible.Workload.Storage`](../../../formal/crucible/Crucible/Workload/Storage.lean)**:
  proven crash-consistency and `fsync` durability model (`DurableLog` with
  `write`, `fsync`, `discard`, `powerLoss`, `recover`), proving `Inv.reach`,
  `fsynced_survives_power_loss`, `no_unwritten_durable_entry`,
  `can_reach_recovered`, and the weakened counterexample
  `dropDurableOnCrash_loses_fsynced_write`.
- **[`Crucible.Workload.Main`](../../../formal/crucible/Crucible/Workload/Main.lean)**:
  drop-in `Crucible.Workload.serveMain` executable runtime implementing the
  full `crucible.formal-oracle.v1` CLI (`serve` and `check-trace` over both
  NDJSON and `binary_v1` / `length_prefixed` framing) with causal event-sequence
  tracking (`causal_event_seqs`) and structured violation JSON.

### Pilot oracle: `spatial-pacing-oracle`

[`Crucible.Workload.SpatialPacing`](../../../formal/crucible/Crucible/Workload/SpatialPacing.lean)
and [`SpatialPacingMain.lean`](../../../formal/crucible/SpatialPacingMain.lean)
compose `TokenBucket`, `PriorityQueue`, `InFlightWindow`, and `HandoverState`
into a proven `WorkloadSpec` grounded in Crucible's two-node spatial-network
workload (`tests/crucible/phase9-spatial-network-workload-vm.nix`). It proves
`inv_init`, `inv_step`, `inv_reach`, and the weakened BDP counterexample
`allowBdpOvershoot_violates_inv`, and compiles into a standalone
`spatial-pacing-oracle` executable:

```text
spatial-pacing-oracle check-trace [--framing ndjson|length-prefixed|binary_v1]
spatial-pacing-oracle serve [--framing ndjson|length-prefixed|binary_v1]
```

### Break-on-violation workflow

When a workload oracle rejects a live trace event over `serve` (`step` or
`step_batch`) or `check-trace`, it emits a structured violation record naming
the exact formal guard and causal event sequence indices:

```json
{
  "ok": false,
  "step_index": 3,
  "machine": "Crucible.Workload.SpatialPacing",
  "invariant": "bdp_inflight_ceiling",
  "failed_guard": "window.inFlightBytes + bytes <= window.bdpBytes",
  "reason": "bdp_ceiling_exceeded",
  "causal_event_seqs": [0, 1, 3, 4],
  "violation": {
    "machine": "Crucible.Workload.SpatialPacing",
    "invariant": "bdp_inflight_ceiling",
    "failed_guard": "window.inFlightBytes + bytes <= window.bdpBytes",
    "reason": "bdp_ceiling_exceeded",
    "step_index": 3,
    "causal_event_seqs": [0, 1, 3, 4]
  }
}
```

The Crucible debugger consumes this refusal to halt simulation at the violating
event boundary, surface the violated invariant and guard predicate, and link
back to the causal predecessor events in `causal_event_seqs` without perturbing
the deterministic replay trajectory.

## M3 modules: Lean-guided exploration (`Crucible.Workload.Guidance`)

M3 extends `Crucible.Workload` and `crucible.formal-oracle.v1` so formal
workload oracles actively steer Crucible's hot-fork campaign search toward
invariant cliffs, handover boundaries, and priority contention without
sacrificing determinism or completeness.

### Guidance contract and deduplication proofs

- **[`Crucible.Workload.Guidance`](../../../formal/crucible/Crucible/Workload/Guidance.lean)**:
  defines the pure, deterministic guidance types shared across the wire
  protocol:
  - `AbstractDedupMode` (`soft | hard`) and `DedupDecision`
    (`explore | deprioritize | prune`) evaluated by `decideDedup` and simulated
    over finite traces by `exploreTrace`.
  - `ForkInterest` (`priority`, `tags`, `recommendedAnchor`),
    `InvariantMargin` (`name`, `margin : Int`),
    `AdversarialSeed` (`seedId`, `targetInvariant`, `tags`, `events`),
    `GuidanceSnapshot` (`abstractStateKey`, `transitionKind`, `margins`,
    `forkInterest`, `causallyRelevantSeqs`), and `WorkloadGuidance σ ε`.
  - Proved theorems:
    - `soft_dedup_never_prunes`: under `AbstractDedupMode.soft`, `decideDedup`
      never returns `.prune`, preserving completeness for implementation-level
      bugs that collapse to the same abstract key.
    - `soft_dedup_penalizes_revisit`: revisiting an already-seen abstract key
      under `.soft` returns `.deprioritize` with a strictly positive revisit
      count.
    - `hard_dedup_prunes_seen`: revisiting an already-seen abstract key under
      `.hard` returns `.prune`.
    - `hard_dedup_preserves_abstract_coverage`: pruning duplicate abstract keys
      under `.hard` still visits every distinct abstract key reachable in a
      finite trace.
    - `soft_dedup_visits_all_concrete`: `.soft` deduplication visits every
      concrete state in a finite trace without pruning.
    - `hard_dedup_can_skip_distinct_concrete_state`: weakened/contrast theorem
      exhibiting two distinct concrete states `c1 ≠ c2` sharing one abstract
      key where `.hard` prunes `c2` while `.soft` still explores `c2`.
    - `guidance_deterministic`: equal inputs `(s, e, causalSeqs)` always yield
      identical `GuidanceSnapshot`s.
    - `causal_filter_subset`: filtering an event sequence by
      `causallyRelevant` always produces a `List.Sublist` of the original
      sequence.

### `SpatialPacing` guidance implementation

[`Crucible.Workload.SpatialPacing`](../../../formal/crucible/Crucible/Workload/SpatialPacing.lean)
pairs `SpatialPacing.spec` with `SpatialPacing.guidance`:

- **Canonical `abstractStateKey`**: deterministic key summarizing
  `(beamId, linkUp, inflightBucket, highQueueDepth, lowQueueDepth, faultActive)`
  in the form
  `beam=<beam>|link=<up|down>|inflight=<zero_bdp|empty|low|high|critical>|hq=<n>|lq=<n>|fault=<clean|fault>`.
- **Signed `invariantMargins`**: reports `bdp_headroom = bdpBytes - inFlightBytes`,
  `queue_headroom = maxDepth - depth`, and `token_headroom = tokens`. The
  theorem `spatialPacing_guidance_margins_nonneg_under_inv` proves that
  whenever `SpatialPacing.Inv s` holds, `bdp_headroom ≥ 0`,
  `queue_headroom ≥ 0`, and every reported margin is non-negative.
- **Deterministic `forkInterest`**: assigns high priority (`850..950`,
  `recommended_anchor: true`) with tags `near_bdp_cliff`,
  `priority_contention`, and/or `beam_handoff` when near BDP saturation,
  with both Class 0 and bulk frames queued, or across beam handovers; assigns
  low priority (`100`, `recommended_anchor: false`, tags `["idle"]`) when idle.
- **Deterministic `adversarialSeeds`**: exports three canonical `WorldObs`
  prefixes (`spatial-pacing/bdp-cliff`,
  `spatial-pacing/handover-priority-contention`, and
  `spatial-pacing/handover-duplicate-delivery`) that drive the workload
  directly onto recommended fork anchors.
- **Causal relevance (`causallyRelevant`)**: retains link, beam, queue, frame,
  fault, and lifecycle transitions while filtering benign non-state-mutating
  guest markers (`"heartbeat"`, `"noop"`, `"metrics"`, `"log"`).

### Guidance wire protocol (`crucible.formal-oracle.v1`)

Both `spatial-pacing-oracle serve` and `crucible-model serve spatial-pacing`
advertise `"supports_guidance": true` in `hello` and attach guidance payloads
to accepted `step` and `step_batch` responses:

```json
{
  "ok": true,
  "step_index": 4,
  "abstract_state_key": "beam=beam-a|link=up|inflight=critical|hq=0|lq=1|fault=clean",
  "margins": {"bdp_headroom": 100, "queue_headroom": 63, "token_headroom": 3696},
  "fork_interest": {"priority": 925, "tags": ["near_bdp_cliff", "beam_handoff"], "recommended_anchor": true},
  "causally_relevant_seqs": [0, 2, 3, 4],
  "guidance": {
    "abstract_state_key": "beam=beam-a|link=up|inflight=critical|hq=0|lq=1|fault=clean",
    "transition_kind": "emit_high",
    "margins": {"bdp_headroom": 100, "queue_headroom": 63, "token_headroom": 3696},
    "fork_interest": {"priority": 925, "tags": ["near_bdp_cliff", "beam_handoff"], "recommended_anchor": true},
    "causally_relevant_seqs": [0, 2, 3, 4]
  },
  "state": { "...": "..." }
}
```

Campaign hosts can also query guidance metadata out-of-band via `query`:

- `{"op": "query", "field": "adversarial_seeds"}`: returns the oracle's
  deterministic `AdversarialSeed` list to seed initial campaign branches.
- `{"op": "query", "field": "guidance"}`: returns the current
  `GuidanceSnapshot` (plus direct projections for `"abstract_state_key"`,
  `"margins"`, `"fork_interest"`, and `"causally_relevant_seqs"`).

## M4 Part 1 modules: VM lifecycle, RAM paging, devices, protocols, and RAM tracking

### VM lifecycle and host RAM paging (`Crucible.Vm.*`)

- **[`Crucible.Vm.Registration`](../../../formal/crucible/Crucible/Vm/Registration.lean)**:
  models the exact 10-step `PluginRegistrationStep` order from
  `crates/crucible/crucible-qemu-plugin/src/time_control.rs`. Proves
  `RegistrationStep.index_injective`, `Inv.reach`, `exact_sequential_order`,
  `setupAck_requires_callbacks_registered`, `can_reach_registered`, and the
  weakened counterexample `allowOutOfOrder_skips_callbacks`.
- **[`Crucible.Vm.IdlePlan`](../../../formal/crucible/Crucible/Vm/IdlePlan.lean)**:
  models `compute_idle_wake_plan` precedence (`deviceIoCompletion` >
  `timerDeadline` > `inboundFrame`) and `PluginDeviceIoFreeze` release safety
  from `crates/crucible/crucible-qemu-plugin/src/idle_loop/planning.rs` and
  `device_io.rs`. Proves `computeIdleWakePlan_rejects_ceiling_behind`,
  `computeIdleWakePlan_frozen_suppresses_timer_and_inbound`,
  `computeIdleWakePlan_tie_breaks_device_first`,
  `computeIdleWakePlan_no_stuck_freeze_when_wake_due`, `Inv.reach`,
  `freeze_released_when_idle`, `can_reach_unfrozen`, and the weakened
  counterexample `leakShmemFlagOnRelease_causes_stuck_freeze`.
- **[`Crucible.Vm.Checkpoint`](../../../formal/crucible/Crucible/Vm/Checkpoint.lean)**:
  models `QmpCheckpointEpochState` monotonic epoch progression and `!= PAUSED`
  candidate invalidation from `crates/crucible/crucible-qemu-host/src/qmp/ram_delta.rs`.
  Proves `Inv.reach`, `epoch_monotonic`, `epoch_monotonic_star`,
  `non_paused_invalidates_candidate`, `can_reach_committed`, and the weakened
  counterexample `allowUnpausedCommit_commits_while_running`.
- **[`Crucible.Vm.HotFork`](../../../formal/crucible/Crucible/Vm/HotFork.lean)**:
  models the 8-phase hot-fork template setup transaction and reverse-order
  unwind on failure from `crates/crucible/crucible-qemu-host/src/qmp/hot_fork/template.rs`.
  Proves `Inv.reach`, `failed_template_leaves_zero_leaks`,
  `prepared_has_all_eight_phases`, `can_reach_prepared`,
  `can_reach_blocked_clean`, and the weakened counterexample
  `skipUnwindOnFailure_leaks_resources`.
- **[`Crucible.Vm.RamPaging`](../../../formal/crucible/Crucible/Vm/RamPaging.lean)**:
  models paused-only backing-file writeback before `madvise(MADV_DONTNEED)` and
  `MemoryBudgetPermit` conservation matching `PagedRamRegion` and
  `ProductionVmRamPagingAuthority`. Proves `Inv.reach`, `evicted_always_backed`,
  `permits_conserved`, `no_eviction_while_running`,
  `can_reach_evicted_and_restored`, and the weakened counterexample
  `dontneedBeforeBackingWrite_loses_dirty_page`.
- **[`Crucible.Vm.Guest`](../../../formal/crucible/Crucible/Vm/Guest.lean)**:
  models the bounded white-box doorbell ABI (`maxDoorbellBytes = 4608`),
  strictly monotonic marker sequence, and read-only non-interference matching
  `crucible-guest`. Proves `Inv.reach`, `doorbell_payload_bounded`,
  `marker_seq_monotonic`, `read_only_noninterference`, `can_reach_emitted`, and
  the weakened counterexample `allowOversizedDoorbell_exceeds_abi_limit`.

### Deterministic devices (`Crucible.Device.*`)

- **[`Crucible.Device.IoCore`](../../../formal/crucible/Crucible/Device/IoCore.lean)**:
  models `IoCore` COMPUTE-then-DELIVER, transactional `published == 0`
  rollback on full outbox (`zero_published_rollback`), and idle-vs-busy-poll
  clock equivalence (`idle_vs_busy_poll_equivalent`), with `Inv.reach`,
  `can_reach_delivered`, and the weakened counterexample
  `dropOnFullOutbox_loses_response`.
- **[`Crucible.Device.Block`](../../../formal/crucible/Crucible/Device/Block.lean)**:
  models the bounded deterministic block device queue, flush-barrier durability,
  and uncommitted power-loss discard (`Inv.reach`, `queue_depth_bounded`,
  `power_loss_discards_uncommitted_preserves_durable`,
  `can_reach_flushed_and_survived`, and weakened counterexample
  `dropDurableOnPowerLoss_loses_flushed_data`).
- **[`Crucible.Device.Ninep`](../../../formal/crucible/Crucible/Device/Ninep.lean)**:
  models `NinepVisibilityState::compact()` and proves the lookup bisimulation
  theorem (`compact_lookup_bisimulation`: compacted lookup equals uncompacted
  lookup for every path and every session frontier `≥ minDataFrontier`),
  together with `Inv.reach`, `can_reach_compacted`, and the weakened
  counterexample `compactPastFrontier_breaks_lookup`.
- **[`Crucible.Device.NetLink`](../../../formal/crucible/Crucible/Device/NetLink.lean)**:
  models `NetLink` with `MIN_LINK_LATENCY = 1000` (`> 0`) strictly advancing
  delivery (`strictly_advancing_delivery`) and direction-independent
  `LinkFrameDrawSite` addressing (`draw_site_address_injective`,
  `draw_site_direction_disjoint`), plus `Inv.reach`, `can_reach_delivered`, and
  the weakened counterexample `zeroLatency_allows_same_tick_loop`.

### Protocols and RAM tracking (`Crucible.Protocol.*`, `Crucible.Ram`)

- **[`Crucible.Protocol.FaultArena`](../../../formal/crucible/Crucible/Protocol/FaultArena.lean)**:
  models the circular `FaultPayloadArena` contiguous tail-skipping reservations
  and ABI-invalid drain liveness. Proves `Inv.reach`, `arena_non_overlap`,
  `abi_invalid_still_drains`, `can_reach_drained`, and the weakened
  counterexample `wedgeOnAbiInvalid_blocks_drain`.
- **[`Crucible.Protocol.Cnp`](../../../formal/crucible/Crucible/Protocol/Cnp.lean)**:
  models the CNP/1 session handshake and `PeerCredPolicy` fail-closed
  empty-allowlist denial (`empty_allowlist_denies_all`,
  `unconstrained_policy_never_authenticates`, `Inv.reach`,
  `can_reach_ready_and_closed`) and the weakened counterexample
  `openEmptyAllowlist_admits_untrusted_peer`.
- **[`Crucible.Ram`](../../../formal/crucible/Crucible/Ram.lean)**:
  models the 4-consumer `DirtyTracker` (`fingerprint`, `checkpoint`, `paging`,
  `transfer`) with `PageVersion` receipt fencing and fork incarnation isolation
  (`Inv.reach`, `ack_preserves_other_consumers`,
  `fork_incarnation_isolates_receipts`, weakened counterexample
  `skipIncarnationFence_accepts_stale_receipt`), plus sparse opaque Merkle
  hydration proving `hydration_preserves_updated_leaf`.

## M5 Part 1 Backfill B modules: Topology, fault signals, triggers, and temporal graph

### Dynamic topology (`Crucible.Engine.Topology`)

- **[`Crucible.Engine.Topology`](../../../formal/crucible/Crucible/Engine/Topology.lean)**:
  models monotonic `TopologyEpoch` transitions, positive-latency active route
  validity, and route-checked frame queueing matching
  `crates/crucible/crucible-engine/src/scheduler/topology.rs`. Proves
  `Inv.reach`, `epoch_monotonic`, `epoch_monotonic_star`, `can_reach_epoch`,
  and the weakened counterexamples `allowEpochRegression_breaks_monotonicity`
  and `allowInvalidRouteQueue_queues_on_down_link`.

### Fault-signal pipeline (`Crucible.Engine.FaultSignal.*`)

- **[`Crucible.Engine.FaultSignal.Evaluator`](../../../formal/crucible/Crucible/Engine/FaultSignal/Evaluator.lean)**:
  models acyclic exact-rational signal DAG evaluation (`Rat` as
  `(num : Int, den : Nat, den > 0)`), topological determinism
  (`evalDag_deterministic`, `isAcyclic_iff_acyclic`), **inert-route fast-path
  bisimulation** (`inert_fast_path_bisimulation`,
  `inert_fast_path_bisimulation_all`), and the weakened counterexample
  `skipActiveRoute_diverges`.
- **[`Crucible.Engine.FaultSignal.Binding2PC`](../../../formal/crucible/Crucible/Engine/FaultSignal/Binding2PC.lean)**:
  models the fault-binding 2PC prepare/commit/rollback/poison state machine.
  Proves `Inv.reach`, `failed_prepare_zero_committed`,
  `poisoned_rejects_commit`, `poisoned_is_absorbing`, `can_reach_committed`,
  `can_reach_rolledBack`, `can_reach_poisoned`, and the weakened counterexample
  `commitWithoutPrepare_leaks_partial_effect`.
- **[`Crucible.Engine.FaultSignal.MirroredSink`](../../../formal/crucible/Crucible/Engine/FaultSignal/MirroredSink.lean)**:
  models `MirroredFaultActionSink` coupling live backend adapter state with
  canonical shadow state. Proves `Inv.reach`,
  `live_equals_shadow_after_commit`, `abort_preserves_committed_mirror`,
  `can_reach_committed_mirror`, and the weakened counterexample
  `skipShadowMirror_diverges`.
- **[`Crucible.Engine.FaultSignal.ReplayMode`](../../../formal/crucible/Crucible/Engine/FaultSignal/ReplayMode.lean)**:
  models `LockedEffect` vs `RecomputedCause` replay verification soundness.
  Proves `locked_effect_matches_recomputed_cause`,
  `mismatch_rejected_fail_closed`, `Inv.reach`, `can_reach_verified_replay`,
  and the weakened counterexample `ignoreMismatch_accepts_divergent_replay`.

### Triggers and assertions (`Crucible.Engine.Trigger.*`)

- **[`Crucible.Engine.Trigger.Quantifiers`](../../../formal/crucible/Crucible/Engine/Trigger/Quantifiers.lean)**:
  models all 5 host assertion quantifiers (`always`, `never`, `eventually`,
  `alwaysBefore`, `leadsTo`) with terminal verdict absorption. Proves
  `terminal_verdict_stable`, `terminal_verdict_stable_star`, `Inv.reach`,
  `can_reach_terminal`, and the weakened counterexample
  `overwriteTerminalVerdict_flips_outcome`.
- **[`Crucible.Engine.Trigger.Deadlines`](../../../formal/crucible/Crucible/Engine/Trigger/Deadlines.lean)**:
  models 3-valued `TriggerDeadlineProjection` (`certainPass`, `certainFail`,
  `pending`) and `EventuallyObligation` arm/satisfy/expire lifecycle. Proves
  `expired_obligation_fails_closed`, `Inv.reach`, `can_reach_satisfied`,
  `can_reach_expired`, and the weakened counterexample
  `ignoreDeadlineExpiry_leaves_obligation_pending`.
- **[`Crucible.Engine.Trigger.OfflineBisim`](../../../formal/crucible/Crucible/Engine/Trigger/OfflineBisim.lean)**:
  proves **online-vs-offline bisimulation** (`online_equals_offline_verdict`):
  streaming step-by-step evaluation over an event log yields the exact same
  5-quantifier verdict as offline batch evaluation, plus the weakened
  counterexample `dropLastSample_diverges_offline_vs_online`.
- **[`Crucible.Engine.Trigger.Caches`](../../../formal/crucible/Crucible/Engine/Trigger/Caches.lean)**:
  models `HostConditionEvaluationCache` leaf memoization and evaluation-epoch
  invalidation. Proves `cached_eval_equals_uncached_eval`,
  `epoch_change_clears_cache`, `Inv.reach`, and the weakened counterexample
  `staleCache_returns_wrong_verdict`.

### Temporal search graph (`Crucible.Engine.TemporalGraph.*`)

- **[`Crucible.Engine.TemporalGraph.Dag`](../../../formal/crucible/Crucible/Engine/TemporalGraph/Dag.lean)**:
  models the acyclic temporal search graph DAG. Proves `Inv.reach`,
  `parent_strictly_older`, `no_self_parent`, `can_reach_child`, and the
  weakened counterexample `allowSelfParent_creates_cycle`.
- **[`Crucible.Engine.TemporalGraph.ReplayOracle`](../../../formal/crucible/Crucible/Engine/TemporalGraph/ReplayOracle.lean)**:
  models fat checkpoint materialization vs thin schedule replay. Proves
  `fat_equals_thin_replay`, `fat_materialization_eq_thin_from_root`,
  `Inv.reach`, and the weakened counterexample
  `skipDigestVerify_accepts_divergent_fat_checkpoint`.
- **[`Crucible.Engine.TemporalGraph.Por`](../../../formal/crucible/Crucible/Engine/TemporalGraph/Por.lean)**:
  models partial-order reduction canonicalization of commuting bare preemptions
  and bound `Selection → Preemption` pairs. Proves `canonicalize_idempotent`,
  `canonicalize_preserves_selection_preemption_order`, and the weakened
  counterexample `swapSelectionPreemption_breaks_order`.
- **[`Crucible.Engine.TemporalGraph.Symmetry`](../../../formal/crucible/Crucible/Engine/TemporalGraph/Symmetry.lean)**:
  models fail-closed symmetry orbit canonicalization and automorphism checking.
  Proves `orbit_canonical_invariant`, `non_automorphism_rejected`, and the
  weakened counterexample `admitNonAutomorphism_merges_distinct_worlds`.
- **[`Crucible.Engine.TemporalGraph.Minimization`](../../../formal/crucible/Crucible/Engine/TemporalGraph/Minimization.lean)**:
  models controllable-only failure schedule minimization. Proves
  `minimized_preserves_failure`, `uncontrollable_events_preserved`,
  `minimized_length_le`, and the weakened counterexample
  `dropUncontrollable_invalidates_schedule`.
- **[`Crucible.Engine.TemporalGraph.Bisection`](../../../formal/crucible/Crucible/Engine/TemporalGraph/Bisection.lean)**:
  models binary-search replay divergence bisection. Proves
  `bisect_finds_first_divergent_index`,
  `bisect_unique_first_divergent_of_monotone`, and the weakened counterexample
  `wrongMidpoint_misses_boundary`.

## M6 Part 1 modules: Store, authority, campaign, control, and debug gateway

- **[`Crucible.Store`](../../../formal/crucible/Crucible/Store.lean)**:
  models CoW `BTreeIndex` compaction (`maybe_compact`) crash-prefix safety
  (`crash_before_root_swap_preserves_committed_root`), `WriteBackJournal`
  children-before-journal completeness (`journal_children_present`),
  non-aliasing fenced physical repair (`repair_rejects_aliased_source_dest`),
  and `PageGranularRamStore` flush-before-manifest publication
  (`manifest_requires_flushed_pages`), together with `Inv.reach`,
  `can_reach_compacted`, `can_reach_journaled_repaired_and_manifest`, and the
  weakened counterexamples `swapRootBeforeWrite_corrupts_index` and
  `journalBeforeChildren_dangles`.
- **[`Crucible.Authority`](../../../formal/crucible/Crucible/Authority.lean)**:
  models the five-class `RunArena` partition and cross-tier `StateRootV0`
  equivalence (`state_root_v0_cross_tier_equivalent`), `RunAuthorityJournal`
  pre-retirement reverse-dependency startup reap, `AttemptRuntimeState`
  sole-writer CAS + ambiguous-error recovery, 9-phase hot-fork child
  reconciliation (`reconcile_phase_monotonic`), 7-tier `CampaignGc` global lock
  order and non-resumable `Applying` journal, deadlock-free dual-journal
  `CampaignTransfer` canonical lock ordering (`dual_journal_transfer_ordered`),
  and the `ExactCheckpoint` raw-to-promoted resume gate
  (`resume_requires_promoted_checkpoint`), with `Inv.reach`,
  `can_reach_promoted_resume`, `can_reach_gc_complete`, and the weakened
  counterexamples `resumeUnpromotedCheckpoint_leaks_raw` and
  `resumeApplyingGc_corrupts_sweep`.
- **[`Crucible.Campaign`](../../../formal/crucible/Crucible/Campaign.lean)**:
  models all 19 `CampaignFact` variants (`CampaignFactKind.all_length`,
  `CampaignFactKind.all_nodup`) with idempotent CAS
  (`duplicate_fact_idempotent`), `CampaignMode::Strict` fleet equivalence
  (`strict_planning_view_worker_invariant`), atomic `CampaignBudgetLedger`
  bounds (`budget_never_exceeds_limit`), and exact integer
  `ProgressiveWidening` / `PuctScore` / `StatisticalRational` SMC arithmetic
  (`widening_monotone`, `puct_deterministic`, `smc_bounds_valid`), with
  `Inv.reach`, `can_reach_fact_and_budget_spent`, and the weakened
  counterexamples `overspendBudget_violates_cap` and
  `workerCountInPlanningView_breaks_fleet_equivalence`.
- **[`Crucible.Control`](../../../formal/crucible/Crucible/Control.lean)**:
  models the total 4-state, 21-command `SessionLifecycle` transition table
  (`lifecycle_transition`, `can_reach_stopped_from_any`), read-only observer
  non-interference (`observer_cannot_mutate_state`), multi-holder
  `DebugController` lease exclusivity (`at_most_one_lease_holder`), and the
  strict `ReadOnlyGdbFilter` packet allowlist (`mutating_gdb_packet_rejected`),
  with `Inv.reach`, `can_reach_paused_leased_and_stopped`, and the weakened
  counterexamples `allowSecondLease_breaks_exclusivity` and
  `allowMutatingGdbPacket_corrupts_readonly`.
- **[`Crucible.DebugGateway`](../../../formal/crucible/Crucible/DebugGateway.lean)**:
  models the GPL-side `DebugGateway` two-phase atomic backend replacement
  protocol (staging -> verify & hydrate -> atomic swap -> release old, plus
  active-preserving rollback), proving `Inv.reach`, `generation_monotonic`,
  `generation_monotonic_star`, `no_half_swapped_backend`,
  `abort_preserves_active_backend`, `can_reach_atomic_swap_complete`,
  `can_reach_rollback_preserves_active`, and the weakened counterexample
  `partialSwap_exposes_inconsistent_backend`.

## M7 Part 4A modules: Pure Lean 4 crypto, exact `DecisionRng`, canonical codecs, and RAM Merkle

M7 Part 4A removes abstract cryptographic placeholders for bit-level wire and
content-addressing surfaces by implementing zero-dependency, bit-identical
executable Lean 4.35 models directly against the Rust crates:

- **[`Crucible.Crypto.Blake3`](../../../formal/crucible/Crucible/Crypto/Blake3.lean)**:
  complete pure Lean 4 BLAKE3-256 (`hash`, `keyedHash`, `deriveKey`) with full
  1 KiB chunk Merkle tree and CV stack reduction, unboxed 16-word scalar
  `UInt32` 7-round `compressWords`, typed `Blake3Digest` (`toHex`, `ofHex?`),
  and structural theorems (`words8ToBytes_size`, `hash_size`, `keyedHash_size`,
  `deriveKey_size`, `hash_deterministic`, `toHex_length`). Verified bit-for-bit
  against official BLAKE3 KAT lengths (`0`, `1`, `63`, `64`, `65`, `1023`,
  `1024`, `1025`, `2048`, `65536`), `keyed_hash`, and `derive_key`.
- **[`Crucible.Crypto.StableHasher`](../../../formal/crucible/Crucible/Crypto/StableHasher.lean)**:
  exact 4-lane SplitMix64 `StableHasher` (`StableDigest`) and `MaterialHash`
  matching `crates/crucible/crucible-determinism/src/lib.rs` and
  `crates/crucible/crucible-engine/src/model/canonical.rs` byte-for-byte
  (including `writeHexBytes` and `contentHashFromCanonicalMaterial`), with
  structural theorems (`finalize_size`, `finish_size`, `finishMaterial_size`,
  `deterministic`).
- **[`Crucible.Codec.Jcs`](../../../formal/crucible/Crucible/Codec/Jcs.lean)**:
  strict integer-only RFC 8785 (JCS) canonical JSON serializer with UTF-16
  code-unit key sorting (`cmpUtf16`, including supplementary surrogate pairs)
  and `"CNP/1\0"` domain-separated BLAKE3 framing (`cnpFrame`, `cnpHash`,
  `cnpJsonHash`) matching `crates/crucible/crucible-node-format/src/canonical.rs`.
  Proves `cmpUtf16_refl`, `cmpUtf16_lt_trans`, `cmpUtf16_antisymm`,
  `utf16_supplementary_before_e000` (`U+1F600 < U+E000` in UTF-16 order),
  `sortEntries_deterministic`, and `cnpHash_size`.
- **[`Crucible.Codec.Cbor`](../../../formal/crucible/Crucible/Codec/Cbor.lean)**:
  deterministic RFC 8949 CBOR encoder and strict minimal-length decoder
  (`CborValue`: `uint`, `nint`, `bytes`, `text`, `array`, `map`, `tag`, `bool`,
  `null`, including Tag 2 positive bignums via `CborValue.ofNat` for `u128 ≥ 2^64`)
  preserving map insertion order so Rust struct wire layouts (such as
  `RunJournal` `SegmentWire`) match `ciborium` byte-for-byte. Proves
  `encode_uint_header`, `encode_nint_header`, exact minimal header sizes
  (`encodeHeader_size_*`), `encode_ofNat_small`, `encode_ofNat_bignum_2_64`,
  `encode_ofNat_bignum_no_truncation`, `decode_encode_bignum_2_64`, and
  `decode_encode_bool` / `decode_encode_null`.
- **[`Crucible.Codec.ContentEnvelope`](../../../formal/crucible/Crucible/Codec/ContentEnvelope.lean)**:
  exact `CRUCOBJE` v1 binary content-envelope codec (`ContentEnvelope.encode` /
  `decode` with Rust `BTreeSet<ContentChild>` ordering) and `ContentId::for_bytes`
  (`"crucible.content-object.v1"`) matching
  `crates/crucible/crucible-store/src/content_envelope.rs` and
  `crates/crucible/crucible-store/src/content_store.rs`. Proves `magic_size`,
  `envelope_version_is_one`, `encode_prefix_magic_and_version`,
  `contentIdForBytes_size`, `decode_rejects_empty`, `decode_rejects_wrong_magic`,
  and `decode_rejects_wrong_version`.
- **[`Crucible.Core.RngExec`](../../../formal/crucible/Crucible/Core/RngExec.lean)**:
  concrete bit-identical `keyed-blake3-v2` `DecisionRng` and `DecisionStream`
  (`new`, `streamKey`, `streamSeedInDomain`, `forkInDomain`, `eventInDomain`,
  `drawAt`, `advanceBy`, `nextU64`, `drawForKey`) built on
  `Crucible.Crypto.Blake3`. Proves `worldKey_size`, `streamKey_size`,
  `drawAt_deterministic`, `advanceBy_nextU64_eq_drawAt`,
  `counter_and_event_preimages_disjoint`, and refinement of
  `Crucible.Core.Rng.DecisionKey` (`drawForKey_counter`, `drawForKey_event`).
- **[`Crucible.Ram.MerkleExec`](../../../formal/crucible/Crucible/Ram/MerkleExec.lean)**:
  concrete bit-identical `PageDigest` (`"crucible.ram.page.v1\0"`), `leafDigest`,
  `emptyLeafDigest`, `innerDigest`, `Geometry`, `RegionTree` (`zeroed`,
  `fromPageDigests`, `rootDigest`), `TopologyDigest`, and scoped `RamRootDigest`
  (`execution`, `exact`, `lifecycle`) matching
  `crates/crucible/crucible-ram/src/{digest,tree,topology,codec}.rs`. Proves
  `pageDigest_size`, `leafDigest_size`, `emptyLeafDigest_size`,
  `innerDigest_size`, `regionTreeDigest_size`, `topologyDigest_size`,
  `ramRootDigest_size`, fail-closed bounds rejections, and
  `empty_region_deterministic`.

Four new conformance vector commands in
[`Reference/CryptoCodecs.lean`](../../../formal/crucible/Reference/CryptoCodecs.lean)
expose golden bit-for-bit vectors (`crypto-blake3`, `rng-exec`, `codecs-exec`,
`ram-merkle-exec`).

## M8 Part 4B modules: Byte-exact device reference engines

M8 Part 4B lifts the deterministic device layer (`NetLink`, `BlockDevice`,
`NinepDevice`) into bit-exact, zero-dependency executable Lean 4 reference
engines built on M7's `Crucible.Crypto.Blake3` and `Crucible.Core.RngExec`,
enabling direct Rust-vs-Lean differential execution over arbitrary wire frames
and fault transcripts:

- **[`Crucible.Device.NetLinkExec`](../../../formal/crucible/Crucible/Device/NetLinkExec.lean)**:
  byte-exact model of `crates/crucible/crucible-device/src/netlink/link/` and
  `netlink/fault.rs`. Implements `LinkFrameDrawKey` (9-byte `direction || u64le`
  event key), `Probability::fires`, `LinkFaults` (`partitioned`,
  `addedLatencyTicks`, `jitterWindowTicks`, `reorderWindowTicks`, `u128`
  ceiling-division `bandwidthBitsPerSec`, primary + `additionalLoss`,
  `duplicate` + `duplicateGapTicks`, `corrupt` +
  `LinkCorruptionStrategy::{bitFlip, fieldMutation, truncation}`), fixed
  `FrameDraws` consumption order, `PastDeliveryPolicy::{failLoud,
  clampToFuture}`, canonical `FrameDeliveryKey` `InflightQueue`, and
  `emit`/`emitFromRng`/`emitWithEventRng`/`deliverDue`. Proves 14 theorems
  including `LinkFrameDrawKey.encode_size`, `LinkFrameDrawKey.encode_injective`,
  `bandwidth_serialization_monotone`, `partitioned_drops_frame`,
  `emit_deterministic`, `deliverDue_clock_monotone`, and
  `emit_delivery_strictly_after_emit`.
- **[`Crucible.Device.BlockExec`](../../../formal/crucible/Crucible/Device/BlockExec.lean)**:
  byte-exact model of `crates/crucible/crucible-device/src/block/`. Implements
  4 KiB `BaseImage` + sparse `Std.TreeMap UInt64 ByteArray` `CowOverlay`, exact
  little-endian binary `BlockRequest` (28-byte header) and `BlockResponse`
  (20-byte header) wire codecs (`BLOCK_ABI_VERSION = 4`), `BlockDurabilityConfig`
  (`controllerAccepted` / `volatileCacheAccepted` / `durable`,
  `deterministicZero` / `readsOldData` / `undefinedKeyed` BLAKE3 discard),
  `BlockFaultState` (volatile/controller caches, torn-write atomic spans,
  retained versions, duplicate completions, `loseStorageVolatile` /
  `loseStorageController`), `BlockServiceState` (`fifo` / `strictPriority` /
  `weightedRoundRobin` cumulative busy-epoch accounting), `BlockMediaState`,
  and `BlockFlashState`. Proves 13 theorems including `block_op_wire_roundtrip`,
  `block_status_wire_roundtrip`, `block_error_code_wire_roundtrip`,
  `read_after_write_durable`, `power_loss_preserves_flushed_pages`,
  `power_loss_drops_unflushed_volatile`, and `block_exec_deterministic`.
- **[`Crucible.Device.NinepExec`](../../../formal/crucible/Crucible/Device/NinepExec.lean)**:
  byte-exact model of `crates/crucible/crucible-device/src/ninep/`. Implements
  the 9P2000.L binary wire codec (`Tversion`/`Rversion` with `[290, 4608]`
  `msize` clamping, `Tattach`/`Rattach`, `Twalk`/`Rwalk`, `Tlopen`/`Rlopen`,
  `Tread`/`Rread`, `Treaddir`/`Rreaddir`, `Tgetattr`/`Rgetattr`,
  `Treadlink`/`Rreadlink`, `Tstatfs`/`Rstatfs`, `Twrite` -> `Rlerror(EROFS)`,
  `Tclunk`/`Rclunk`, `Tfsync`/`Rfsync`), `FsTree` + BLAKE3 `qidPath` and
  `canonicalBytes`, `NinepServer` fid table, and concrete-byte
  `NinepVisibilityState` with `commit`, `advanceVisibility`, `compact`,
  `lookupObject`, and `NinepResultDirective::{normal, errno, stale,
  misdirected}`. Proves 7 theorems including `qid_encode_decode_roundtrip`,
  `ninep_wire_roundtrip_header`, `msize_clamped_in_bounds`,
  `compact_preserves_visible_bytes`, and `ninep_exec_deterministic`.

[`Reference/DeviceExec.lean`](../../../formal/crucible/Reference/DeviceExec.lean)
exposes the `"device-exec"` vector command (`vectors/device-exec.json`, 20
golden transcript vectors across `"netlink_exec"`, `"block_exec"`, and
`"ninep_exec"`).

## M9 Part 4C modules: Complete exact-rational signal DAG and 3D spatial evaluator

M9 Part 4C expands the fault-signal specification into a complete, bit-exact,
zero-dependency executable Lean 4 evaluator covering every source kind, pure
operator, stateful operator, 3D spatial artifact, and signal-to-effect binding
mapping in `crates/crucible/crucible-engine/src/model/fault_signal/`:

- **[`Crucible.Engine.FaultSignal.Values`](../../../formal/crucible/Crucible/Engine/FaultSignal/Values.lean)**:
  complete closed `SignalValue` (12 types), `SignalVectorElementType` (5),
  `SignalUnit` (22 units), `SignalDomain` (6), `SignalRounding` (5 modes:
  `floor`, `ceiling`, `towardZero`, `awayFromZero`, `nearestTiesToEven`),
  `SignalOverflow` (`error`, `saturate`), canonical lowest-terms `ExactRatio`
  (`fromInt128` reducing by `gcd`), checked/saturating `i128`/`u128`/`i64`/`u64`
  arithmetic, and exact binary-search `integerSquareRoot` with rounding. Proves
  `gcd_pos_of_pos`, `integerSquareRoot_floor_spec`, `mkChecked_canonical`,
  `ratio_canonical_deterministic`, and `values_closed_enum_count`.
- **[`Crucible.Engine.FaultSignal.Spatial`](../../../formal/crucible/Crucible/Engine/FaultSignal/Spatial.lean)**:
  exact 3D integer Cartesian spatial artifacts (`PointSet` with line/triangle/
  tetrahedron barycentric weights, `RegularGrid` with 8-corner trilinear
  interpolation, `TiledGrid`, prioritized half-space `ZoneMap`, `PathProfile`,
  BLAKE3-keyed `SeededField`, and calibrated `TransmitterField`) plus pure
  `Distance` (`manhattan`, `euclidean-squared`, `euclidean`),
  `OrientationDelta` (`yaw-pitch-roll-millidegrees`), and `ZoneContains`.
  Proves `manhattan_nonneg`, `manhattan_symm`, `euclideanSquared_nonneg`,
  `euclideanSquared_symm`, and `spatial_query_deterministic`.
- **[`Crucible.Engine.FaultSignal.SourcesAndPure`](../../../formal/crucible/Crucible/Engine/FaultSignal/SourcesAndPure.lean)**:
  closed enumerations and bit-exact semantics for all **21 `SignalSourceKind`s**
  (`Constant`, waveforms `Step`/`Pulse`/`PeriodicPulse`/`Ramp`/`Triangle`/
  `Sawtooth`, `EventSequence`, normalized `Trace`, delayed `Telemetry`, all 7
  spatial sources, and keyed stochastic `Bernoulli`/`UniformInteger`/
  `ExponentialWait`/`WeibullWait` with inverse-CDF tables and M7 `RngExec`
  integration) and all **36 `PureSignalOperator`s**. Proves
  `sourceKind_all_length`, `sourceKind_all_nodup`, `sourceKind_all_complete`,
  `pureOp_all_length`, `pureOp_all_nodup`, `pureOp_all_complete`,
  `pure_eval_deterministic`, and `source_eval_deterministic`.
- **[`Crucible.Engine.FaultSignal.Stateful`](../../../formal/crucible/Crucible/Engine/FaultSignal/Stateful.lean)**:
  closed enumeration and bit-exact state machines for all **9
  `StatefulSignalOperator`s** (`Hysteresis`, `Debounce`, `Integrator` with
  cadence bucketing, `LeakyIntegrator` with fail-closed catch-up limits,
  `FiniteStateMachine` with timers and emitted events, `MarkovChain`,
  `BurstProcess`, `Counter`, and `QueueModel`), full multi-tick
  `SignalProgram` / `SignalEvaluatorState` DAG execution, and `BindingMapping`
  (`ThresholdComparison`, `MappedEffectParameter`, `CompositionAlgebra`, and
  exact `crucible.binding-hazard.v1` `StableHasher` hazard draws). Proves
  `statefulOp_all_length`, `statefulOp_all_nodup`, `statefulOp_all_complete`,
  `stateful_step_deterministic`, `dag_eval_deterministic`,
  `thresholdComparison_reverse_involutive`, and `binding_catalog_counts`.

[`Reference/SignalEval.lean`](../../../formal/crucible/Reference/SignalEval.lean)
exposes the `"signal-eval"` vector command (`vectors/signal-eval.json`, 24
golden vectors across `"catalog_manifest"`, `"eval_math"`, `"spatial_query"`,
`"eval_program"`, and `"binding_map"`).

## M10 Part 4D modules: Complete 71-effect fault adapters and QEMU Fault ABI v1

M10 Part 4D closes the fault-injection catalog, host-side network and
storage/9p adapters, and the permissive shared-memory QEMU Fault ABI v1
(covering both `x86_64` and `aarch64` targets), strictly grounded in the
Apache-2.0 `crucible-engine` and `crucible-qemu-shmem` crates across the
process boundary:

- **[`Crucible.Engine.FaultSignal.Catalog`](../../../formal/crucible/Crucible/Engine/FaultSignal/Catalog.lean)**:
  closed enumerations for all 3 `FaultAdapter`s (`network`, `storage`, `node`),
  20 `FaultTargetKind`s, 37 `FaultPhase`s, 4 `EffectLifetime`s, 6
  `FaultDirection`s, 67 `FaultOperation`s, and all **71 `EffectKind`s** (31
  network + 20 storage/9p + 20 node/QEMU) with full `EffectDescriptor` metadata
  (canonical key, owning adapter, allowed targets, phases, lifetimes,
  composition algebra, capability string, and replay evidence), plus
  `ResolvedFaultTarget` validation/canonicalization and bit-exact
  `FaultOpportunity.create` (`"crucible.fault-opportunity.v2"` via
  `StableHasher`). Proves 19 theorems including `effectKind_all_length`,
  `effectKind_all_nodup`, `effectKind_canonicalKey_injective`,
  `network_storage_node_partition`, `targetKind_all_length`,
  `host_vs_qemu_disjoint`, `descriptors_self_consistent`, and
  `opportunityId_deterministic`.
- **[`Crucible.Engine.FaultSignal.NetworkAdapter`](../../../formal/crucible/Crucible/Engine/FaultSignal/NetworkAdapter.lean)**:
  executable host-side adapter resolving all **31 `PRODUCTION_NETWORK_EFFECTS`**
  (availability, flap, negotiated mode, profile delta, propagation/access/jitter,
  service curve, token bucket, queue policy, loss, burst error, duplicate,
  reorder, payload transform, detected frame error, MTU, backpressure, recipient
  subset, forwarder lifecycle/mutation, route transition, control-plane service,
  firewall, conntrack, shared medium, RF channel, association, control result,
  contact, and custody queue) into M8's `NetLinkExec`
  `ResolvedNetworkFrameEffects` / `LinkFaults` and payload/recipient/deferral
  directives. Proves `networkAdapter_handles_all_31_effects`,
  `networkAdapter_deterministic`, `networkAdapter_rejects_non_network_effect`,
  and `networkAdapter_rateCap_min`.
- **[`Crucible.Engine.FaultSignal.StorageAdapter`](../../../formal/crucible/Crucible/Engine/FaultSignal/StorageAdapter.lean)**:
  executable host-side adapter resolving all **20 `PRODUCTION_STORAGE_EFFECTS`**
  (18 block/controller/array/media/flash effects + 2 ninep effects) into M8's
  `BlockExec` (`ResolvedBlockFaultDirective`, service/media/flash/cache rules)
  and `NinepExec` (`NinepResultDirective`, `NinepVisibilityPolicy`). Proves
  `storageAdapter_handles_all_20_effects`, `storageAdapter_deterministic`,
  `storageAdapter_rejects_non_storage_effect`,
  `storageAdapter_availability_offline_absorbs`, and
  `storageAdapter_reportedCapacity_monotone`.
- **[`Crucible.Protocol.FaultCommandAbi`](../../../formal/crucible/Crucible/Protocol/FaultCommandAbi.lean)**:
  byte-exact little-endian wire encoder/decoder and BLAKE3 payload authenticator
  modeled solely from `crates/crucible/crucible-qemu-shmem/src/shmem/fault_*`:
  216-byte `FaultCommandHeaderV1`, 256-byte `FaultCommandSlotV1`, 196-byte
  `FaultResultHeaderV2`, 256-byte `FaultResultSlotV2`, 60-byte
  `FaultCapabilityRowV1` and `faultCapabilityManifestDigest`, exact field offset
  tables, closed `x86_64` and `aarch64` target-manifest & evidence vocabularies
  (`FaultCommandKind` `1..3, 16..35`, 7 `FaultBoundaryPhase`s, 14
  `FaultResultStatus`es, 6 `FaultCapabilityScope`s, register groups/mutations,
  instruction mutations/outcomes/port-IO directions, hardware error
  records/classes/mechanisms, and `x86_64`/`aarch64` interrupt families), and
  1-to-1 bijection from the 20 Node `EffectKind`s to `FaultCommandKind` `16..35`.
  Proves 26 public theorems including `commandHeader_encode_size`,
  `commandSlot_encode_size`, `resultHeader_encode_size`,
  `resultSlot_encode_size`, `capabilityRow_encode_size`,
  `commandHeader_roundtrip`, `resultHeader_roundtrip`, `commandSlot_roundtrip`,
  `resultSlot_roundtrip`, `commandHeader_rejects_bad_digest`,
  `resultHeader_rejects_non_applied_mutation`, and
  `nodeEffect_maps_bijectively_to_commandKind`.

[`Reference/FaultAdaptersAbi.lean`](../../../formal/crucible/Reference/FaultAdaptersAbi.lean)
exposes the `"fault-adapters-abi"` vector command
(`vectors/fault-adapters-abi.json`, 25 golden vectors across
`"catalog_manifest"`, `"opportunity_id"`, `"network_adapter"`,
`"storage_adapter"`, and `"fault_command_abi"`).

## M11 Part 4E modules: Authoritative `WorldReducer`, 17-condition triggers, and `CRUCIBLE-ELOGSEG` v6 / `RunJournal` codecs

M11 Part 4E closes the authoritative world-reducer loop (`PICK → RUN → RESOLVE →
EMIT → STEP`), the executable 17-condition trigger/event-graph/assertion stack,
and bit-exact binary event-log and Run Journal wire codecs:

- **[`Crucible.Engine.Trigger.ConditionsExec`](../../../formal/crucible/Crucible/Engine/Trigger/ConditionsExec.lean)**:
  closed 17-variant `ConditionKind` / `Condition` AST (13 leaves + 4 combinators)
  matching `crates/crucible/crucible-engine/src/model/plan_properties.rs`,
  bit-exact `"crucible.predicate.v2\0"` compact binary codec (`toCompactBinary` /
  fail-closed `fromCompactBinary`), canonical `predicate_material` summary, KMP
  `ConsoleAutomaton` (`isPlainLiteralRegex`, `feed`, `feedDetectNewMatch`),
  `evaluateCondition`, `conditionDistanceToSatisfaction`, `EventGraphState`
  action firing + `"crucible.event-graph-state.v2\0"` compact binary codec, and
  `HostAssertionEvaluator` (all 5 host quantifiers + 4 guest assertion
  quantifiers) + `"crucible.host-assertion-continuation.v2\0"` CBOR
  `canonicalBytes`. Proves 13 public theorems including
  `conditionKind_all_length`, `conditionKind_partition_counts`,
  `conditionKind_all_nodup`, `conditionKind_tag_roundtrip`,
  `conditionKind_rejects_unknown_tag`, `condition_eval_deterministic`,
  `eventGraph_step_deterministic`, `compactBinary_deterministic`, and
  `hostAssertion_eval_deterministic`.
- **[`Crucible.Engine.Scheduler.EventCodec`](../../../formal/crucible/Crucible/Engine/Scheduler/EventCodec.lean)**:
  closed enumeration of all **56 canonical `EventKind`s** in `EVENT_KIND_CATALOG`
  v8 (43 Causal + 13 Observational, sorted alphabetically with exact `sources`,
  `attributes`, consumer dependency map, and BLAKE3 catalog hash matching
  `crates/crucible/crucible-engine/src/event_catalog/catalog.rs` bit-for-bit),
  byte-exact `CRUCIBLE-ELOGSEG` v6 (`EVENT_LOG_SEGMENT_BINARY_VERSION = 6`)
  little-endian encoder and strict fail-closed `decodeElogseg` (rejecting bad
  magic, version ≠ 6, unknown event kinds, class mismatches, invalid
  `backend_input` stamps, and trailing bytes),
  `"crucible.scheduler.event-log.entry.v5"` `MaterialHash` +
  `"crucible.scheduler.event-log.prefix.v2"` rolling `EventLogOffset` prefix
  chain, and `CRUCIBLE-RUN-JOURNAL-V1\0` CBOR 8 MiB segment codec +
  `ContentId(Trace, 1)` + O(1) BLAKE3 `EntryPrefixDigest`,
  `CausalPrefixDigest` (observational-invariant), and `SegmentChainDigest`.
  Proves 14 public theorems including `eventKind_all_length`,
  `eventKind_causal_observational_partition`, `eventKind_all_nodup`,
  `eventKind_name_injective`, `eventKind_decode_rejects_unknown`,
  `elogseg_magic_header`, `elogseg_decode_rejects_bad_magic`,
  `elogseg_decode_rejects_bad_version`, `elogseg_decode_rejects_unknown_tag`,
  `cborAttributeValue_u128_no_truncation`, `runJournal_prefix_deterministic`,
  and `causalPrefix_ignores_observational`.
- **[`Crucible.Engine.Scheduler.WorldReducer`](../../../formal/crucible/Crucible/Engine/Scheduler/WorldReducer.lean)**:
  closed-world authoritative `PICK → RUN → RESOLVE → EMIT → STEP` reducer
  composing M7 (`RngExec`, `Blake3`, `StableHasher`), M8 (`NetLinkExec`,
  `BlockExec`, `NinepExec`), M9 (`Stateful`), M10 (`Catalog`, `NetworkAdapter`,
  `StorageAdapter`, `FaultCommandAbi`), `ConditionsExec`, and `EventCodec`:
  `pickNextHorizon` (`ConservativeFloor` across `WorldLookaheadEdge`s),
  `applyGuestStep` (validating `reachedIcount ≤ publishedCeiling`, enforcing
  closed-world 56-`EventKind` and 71-`EffectKind` vocabularies, resolving
  emitted frames, block ops, and 9P ops against configured M8 devices and M10
  adapters fail-closed, evaluating `EventGraph` + `HostAssertionEvaluator`,
  appending to `RunJournalWriter`, and advancing node counters and frontier),
  `reduceWorld`, and canonical permutation-invariant `commitConcurrentGuestSteps`.
  Proves 7 public theorems: `pickNextHorizon_conservativeFloor_safe`,
  `worldReducer_step_deterministic`, `worldReducer_rejects_ceiling_overrun`,
  `worldReducer_rejects_unknown_event_kind`,
  `worldReducer_rejects_unknown_effect_kind`,
  `worldReducer_rejects_netlink_error`, and
  `worldReducer_concurrent_commit_order_invariant`.

[`Reference/WorldReducer.lean`](../../../formal/crucible/Reference/WorldReducer.lean)
exposes the `"world-reducer"` vector command (`vectors/world-reducer.json`, 22
golden vectors across `"catalog_manifest"`, `"condition_eval"`, `"event_codec"`,
and `"reduce_world"`).

## M12 Part 4F modules: Canonical `StateRootV0`, `crucible.guest-tape.v1`, and `crucible-model diff-run`

M12 Part 4F closes end-to-end differential verification between live Rust runs
and the Lean 4 reference engine by adding bit-exact `StateRootV0` hashing, the
closed-world `crucible.guest-tape.v1` replay schema, and the standalone
`crucible-model diff-run` CLI driver:

- **[`Crucible.Engine.StateRootV0`](../../../formal/crucible/Crucible/Engine/StateRootV0.lean)**:
  exact 10-part BLAKE3 `computeStateRootV0` matching
  `crates/crucible/crucible-daemon/src/vm_lifecycle/run_state.rs::compute_state_root_v0`
  byte-for-byte (`"crucible.state-root.v0\0"` 23-byte domain prefix, big-endian
  `u64` length-prefixed framing `updateLenPrefixed`, and all 10 canonical
  sections: configuration identity, scheduler canonical bytes, `JournalPosition`
  with sealed segments and open tail, trigger compact binary and assertion
  canonical bytes, terminal verdict/cause and pending lifecycle flag,
  `BTreeMap`-ordered node service states, failed host-I/O continuations,
  selectable catalog plans, fault runtime checkpoint identity, and recorded
  boundary controls with JSON framing), plus the closed-world
  `crucible.guest-tape.v1` `GuestTape` / `GuestStepRecord` / `PhysicalStop` (6
  canonical stop reasons: `horizon`, `idle`, `network_output`,
  `guest_selectable`, `campaign_marker`, `unclassified_pause`) types and pure
  `diffRun` evaluator driving M11's `WorldReducer` and M5's verified
  `Bisection.bisect`. Fails closed on any unrecognized schema, unknown
  `EventKind` (outside the 56 canonical kinds), unknown `EffectKind` (outside
  the 71 canonical effects), unknown `physical_stop`, unknown block/9P op,
  `reached_icount > published_ceiling_icount`, or 1-byte mismatch in
  `offset_prefix_hex`, `entry_prefix_digest_hex`, `causal_prefix_digest_hex`,
  `segment_chain_digest_hex`, `elogseg_hex`, or `state_root_v0_hex`. Proves 17
  public theorems including `stateRootV0_domain_size`, `stateRootV0_size`,
  `stateRootV0_deterministic`, `physicalStop_all_length`,
  `physicalStop_all_nodup`, `physicalStop_str_roundtrip`,
  `diffRun_deterministic`, `diffRun_rejects_unknown_schema`,
  `diffRun_rejects_unknown_physical_stop`, `diffRun_rejects_ceiling_overrun`,
  `diffRun_rejects_unknown_event_kind`, `diffRun_rejects_unknown_effect_kind`,
  `diffRun_rejects_digest_mismatch`, `prefixMatches_monotone`, and
  `diffRun_bisect_finds_first_divergence`.

[`Reference/DiffRun.lean`](../../../formal/crucible/Reference/DiffRun.lean)
exposes both the `"state-root-diff-run"` vector command
(`vectors/state-root-diff-run.json`, 20 golden vectors across `"state_root_v0"`
and `"diff_run"`, including `BTreeMap` ordering invariance, full 10-part
preimages, valid multi-quantum checkpointed tapes, fail-closed vocabulary/ceiling
rejections, and 1-byte `offset_prefix_hex` / `state_root_v0_hex` divergence
bisection) and the direct `crucible-model diff-run` CLI subcommand:

```text
crucible-model diff-run [--verify-every-quantum | --verify-checkpoints | --bisect] [--resolution | --formal-resolution event|fault-boundary] <TAPE_FILE | ->
```

`diff-run` reads a `crucible.guest-tape.v1` JSON tape from `<TAPE_FILE>` or
`stdin` (`-`), prints a structured JSON verdict (`{"ok": true, "schema":
"crucible.guest-tape.v1", "quanta": ..., "final": {...}}` with exit code `0` on
zero-byte divergence, or `{"ok": false, "divergence": {"quantum_index": ...,
"subsystem": ..., "field": ..., "expected": ..., "actual": ..., "bisected":
..., "last_matching_quantum": ...}}` with exit code `1` on any unknown event/op
or 1-byte mismatch).

## M13 Part 4G modules: Campaign DAG, content-store closure, and `crucible-model diff-campaign`

M13 Part 4G completes the end-to-end differential verification stack above
single-run `diff-run` by adding bit-exact persistent campaign encoding, hot-fork
continuation and `Fat == Thin` tape verification, content-addressed `CRUCOBJE`
store-closure auditing, `ExactManifest` extent completeness checks, GC
reachability soundness verification, and the standalone
`crucible-model diff-campaign` CLI driver:

- **[`Crucible.Campaign.Exec`](../../../formal/crucible/Crucible/Campaign/Exec.lean)**:
  bit-exact canonical binary encoding and domain-separated BLAKE3/`ContentId`
  derivation matching `crates/crucible/crucible-campaign/src/{codec,identity,model,formal_guidance/wire,choice,finding,finding_candidate}.rs`:
  `CampaignLineage` (v1 unguided and v2 with `FormalOracleLineagePin`,
  including `BTreeMap` protocol-version ordering, `TraceChannel` bit-index
  deduplication/sorting, `ObjectEnvelope::for_lineage` schema-1 framing, and
  fail-closed `verifyFormalOraclePin`), `ChoiceValue`/`Selection` and
  `deriveBranchEdge` (`"crucible.branch-edge.v1"`), `FindingSignature`
  (`"crucible.campaign.finding-signature.v1"`), `FindingReplaySignature`
  (`"crucible.campaign.finding-replay-signature.v1"`), two-pass
  `FindingCandidate` verification, hot-fork branch continuation DAG checks
  (`child.parentStateRootV0 == some parent.checkpointStateRootV0`, acyclicity,
  and lineage consistency), and `Fat == Thin` tape equivalence driving M12's
  `diffRun` on both fat-from-checkpoint and thin-from-root tapes and asserting
  identical terminal `StateRootV0` and `EntryPrefixDigest`. Proves 11 public
  theorems including `campaignHashDerive_size`,
  `campaignLineage_hash_deterministic`, `campaignLineage_v1_vs_v2_version`,
  `campaignLineage_pin_rejects_mismatch`, `selection_encode_deterministic`,
  `branchEdge_size`, `branchEdge_deterministic`,
  `replaySignature_clusterKey_size`, `replaySignature_deterministic`,
  `hotFork_continuation_rejects_mismatched_parent_root`, and
  `fat_thin_tape_diff_rejects_divergence`.
- **[`Crucible.Store.Exec`](../../../formal/crucible/Crucible/Store/Exec.lean)**:
  executable content-addressed `StoreGraph` verifier built on M7's `CRUCOBJE`
  v1 codec and `ContentId::for_bytes`: `verifyObjectHash` and
  `verifyRawObjectHash` (enforcing the closed 14-kind `ObjectKind` catalog),
  `verifyEnvelopeClosure` and `verifyStoreGraph` (authenticating every blob
  hash, decoding every child-bearing `CRUCOBJE` envelope, rejecting corrupt
  headers, missing/dangling children, and DAG cycles),
  `verifyExactCheckpointManifest` (requiring authenticated `RamExtent`,
  `DiskExtent`, and `DeviceState` children in the verified transitive closure),
  `computeReachableClosure` from root refs, and `verifyGcSweepSound` /
  `planSafeGcSweep` (asserting zero reachable objects deleted). Proves 12 public
  theorems: `objectKind_closed_14`, `verifyRawObjectHash_rejects_unknown_kind`,
  `verifyObjectHash_deterministic`, `closure_rejects_hash_mismatch`,
  `closure_rejects_corrupt_envelope`, `closure_rejects_dangling_child`,
  `closure_rejects_cycle`, `walkClosureList_rejects_dangling_child`,
  `walkClosureList_rejects_active_ancestor`,
  `verifyStoreGraph_exact_leaf_order_independent`,
  `manifest_requires_all_extents_present`, and
  `gc_sweep_preserves_all_reachable`.

[`Reference/DiffCampaign.lean`](../../../formal/crucible/Reference/DiffCampaign.lean)
exposes both the `"diff-campaign"` vector command
(`vectors/diff-campaign.json`, 22 golden vectors across `"campaign_lineage"`,
`"selection"`, `"finding_candidate"`, `"hot_fork_continuation"`,
`"fat_thin_tape"`, `"store_closure"`, `"exact_manifest"`, `"gc_sweep"`, and
`"bundle"`) and the direct `crucible-model diff-campaign` CLI subcommand:

```text
crucible-model diff-campaign <MANIFEST_OR_DIR | ->
```

`diff-campaign` accepts either a JSON campaign/store bundle file (or `-` stdin)
OR a live Crucible store directory (scanning `objects/` files on disk in either
`DirectoryBlobBackend` layout `objects/<prefix>/<kind>.<schema>.<digest>` or
`objects/<kind>/v<schema>/<prefix>/<digest>` plus optional `refs/`), verifying
every blob's `ContentId` hash and `CRUCOBJE` child closure, and printing a
structured JSON verdict (`{"ok": true, "objects_verified": ...,
"branches_verified": ..., "tapes_verified": ..., "reachable_count": ...}` with
exit code `0`, or fail-closed `{"ok": false, "error": ..., "details": ...}`
with exit code `1`).

## Quantum Tape & `diff-run` Closure

The quantum-level `crucible.guest-tape.v1` replay pipeline in
[`Crucible.Engine.StateRootV0`](../../../formal/crucible/Crucible/Engine/StateRootV0.lean),
[`Reference/GuestTape.lean`](../../../formal/crucible/Reference/GuestTape.lean),
and [`Reference/DiffRun.lean`](../../../formal/crucible/Reference/DiffRun.lean)
hydrates live Rust scheduler tapes end to end without abstracting away device,
event, or `StateRootV0` material:

- Hydrates full `WorldState` device maps (`links`, `blocks`, `nineps`),
  `event_graph`, host `assertions`, and `state_root_config` directly from
  `crucible.guest-tape.v1` headers and per-step overrides.
- Drives `NetLinkExec`, `BlockExec`, `NinepExec`, `NetworkAdapter`, and
  `StorageAdapter` on every emitted frame, block op, 9P op, and fault effect,
  recording causal/observational entries into `CRUCIBLE-ELOGSEG` v6 and
  `RunJournal` and authenticating `StateRootV0` at every checkpoint and at
  finalization.
- Covered by `vectors/state-root-diff-run.json` (20 cases) and live Rust-vs-Lean
  `diff-run` replay in `crucible-engine` and `crucible-daemon`.

## SHA-256, QEMU Fault Engine & `CRUC*` Payload Codecs

Three zero-dependency Lean 4 modules specify the cryptographic evidence digests,
binary wire codecs, and QEMU fault-injection engine lifecycle across the
Apache-2.0 / GPL-2.0-only boundary (modeling only public, pointer-free
shared-memory layouts and Apache host semantics):

- **[`Crucible.Crypto.Sha256`](../../../formal/crucible/Crucible/Crypto/Sha256.lean)**:
  pure Lean 4.35 FIPS 180-4 SHA-256 (`hash`, `hashDomain`) matching the Rust
  `sha2` crate bit-for-bit for QEMU fault evidence, memory-region identity,
  RAM-block identity, and `memory.mutation` precondition digests.
- **[`Crucible.Protocol.NodeFaultCodec`](../../../formal/crucible/Crucible/Protocol/NodeFaultCodec.lean)**:
  byte-exact encoders, fail-closed decoders, and roundtrip/rejection theorems
  for `CRUCNOD1` node fault payloads, `CRUCNEV1` node fault evidence,
  `CRUCMEM1`/`CRUMBAT1` memory mutation payloads & batches,
  `CRUCMER1`/`CRUMBAV1` memory evidence, `FaultEventHeaderV1`/`SlotV1`,
  `CRUCQFL1`/`CRUCLIM1` terminal evidence, `CRUCFTQ1` target-manifest queries,
  and all 6 target capability manifests (`CRUCRGM1`, `CRUCIRM1`, `CRUCHWM1`,
  `CRUCCLM2`, `CRUCACM1`, `CRUCFSM1`).
- **[`Crucible.Vm.FaultEngine`](../../../formal/crucible/Crucible/Vm/FaultEngine.lean)**:
  6-part `StepMachine` modeling QEMU's deterministic fault-injection engine
  (`received` → `validated` → `armed` → `reached` → `applying` → `applied` →
  `acknowledged`, plus `canceled`, `notApplicable`, `pastBoundary`, `rejected`),
  canonical `BoundaryOrderKey` permutation confluence, non-cancelable
  `applying` (`applying_cannot_cancel`), quiescent VMState snapshot/restore
  (`snapshot_forbidden_while_applying`), and three weakened counterexamples
  (`allowCancelWhileApplying_cancels_active_apply`,
  `orderByArrivalNotCanonicalKey_diverges`,
  `snapshotMidApply_captures_partial_state`).

[`Reference/FaultEngine.lean`](../../../formal/crucible/Reference/FaultEngine.lean)
exposes `crypto-sha256` (`vectors/crypto-sha256.json`, 9 cases),
`node-fault-codec` (`vectors/node-fault-codec.json`, 32 cases), `fault-engine`
(`vectors/fault-engine.json`, 7 cases), and the live stateful `fault-engine`
oracle (`required_channels: [fault_signal]`).

## Multi-vCPU RR Execution, Preemption, IPIs & Virtual Clocks

Two 6-part `StepMachine` modules model deterministic multi-vCPU round-robin
execution, preemption/IPI delivery boundaries, and architectural guest virtual
clocks:

- **[`Crucible.Vm.RrMachine`](../../../formal/crucible/Crucible/Vm/RrMachine.lean)**:
  models multi-vCPU deterministic round-robin cursor stepping, quantum-boundary
  vCPU switching, the scheduler-to-plugin `PreemptionMailbox` (strict
  authorization-window enforcement), deterministic IPI delivery boundary
  arithmetic (`deterministicIpiDeliveryIcount`), rational `cpu.service`
  capacity discipline (`work_conserving` vs `strict_cap`), `node.hang`
  watchdogs, `node.lifecycle` volatile/device state policies, and two weakened
  counterexamples (`clampOutOfWindowPreemption_violates_auth_window`,
  `exceedStrictCapServiceRatio_violates_cap`).
- **[`Crucible.Vm.ClockModel`](../../../formal/crucible/Crucible/Vm/ClockModel.lean)**:
  models architectural x86 4 GHz virtual TSC and AArch64 `CNTVCT_EL0` generic
  timer projections, all 9 closed `ClockSourceKind` families, all 6 clock
  transform mutations, bounded wander, monotonicity policies (`allow_backward`,
  `clamp_monotonic`, `fault_on_backward`), overdue timer resolution
  (`fire_at_boundary`, `drop`, `reschedule_periodic`), source failure/fallback
  transitions, and the weakened counterexample
  `skipMonotonicClamp_regresses_clock`.

[`Reference/RrClock.lean`](../../../formal/crucible/Reference/RrClock.lean)
exposes `rr-machine` (`vectors/rr-machine.json`, 6 cases), `clock-model`
(`vectors/clock-model.json`, 4 cases), and the live stateful `rr-clock` oracle
(`required_channels: [shmem_rr, fault_signal]`).

## Fault-Interacting CPU & Memory Slices

Four executable 6-part `StepMachine` modules under `Crucible.Cpu.*` specify the
fault-interacting architectural memory, register, interrupt/exception, and
instruction-boundary slices along with their bit-exact binary evidence codecs:

- **[`Crucible.Cpu.MemoryFaultBus`](../../../formal/crucible/Crucible/Cpu/MemoryFaultBus.lean)**:
  sparse 4 KiB `PagedGuestRam`, atomic `AllOrNothing` `memory.mutation` batch
  execution with full read-only rollback, 6-phase fault-aware memory access bus
  (`fetch`, `cpu_load`, `cpu_store`, `dma_read`, `dma_write`,
  `page_table_walk`), retention decay, deterministic DRAM rowhammer,
  `memory.service` ticket ledger, `memory.ecc_event`, live 4 KiB `MerkleExec`
  page digest synchronization, and the weakened counterexample
  `partialBatchCommit_corrupts_atomicity`.
- **[`Crucible.Cpu.RegisterFile`](../../../formal/crucible/Crucible/Cpu/RegisterFile.lean)**:
  bit-exact 256-byte `CRUCREG1` register-mutation evidence codec,
  manifest-parameterized `ArchRegisterFile` 4-way bit-partition enforcement
  (`writable`, `reserved`, `ignored`, `read_only`), non-target register
  non-interference, and the weakened counterexample
  `mutateReadOnlyBit_violates_manifest`.
- **[`Crucible.Cpu.InterruptModel`](../../../formal/crucible/Crucible/Cpu/InterruptModel.lean)**:
  bit-exact 192-byte `CRUCEEV1` exception-delivery evidence codec, x86 MCE
  vector 18 and AArch64 RAS/GHES hardware-error validation, the complete
  13-family interrupt delivery pipeline (`edge` consume vs `level` repend on
  drop), bounded interrupt storms, and the weakened counterexample
  `dropLevelWithoutRepend_loses_level_irq`.
- **[`Crucible.Cpu.InstructionBoundary`](../../../formal/crucible/Crucible/Cpu/InstructionBoundary.lean)**:
  bit-exact 608-byte `CRUCIEV1` instruction evidence and 56-byte `CRUCIOP1` +
  24-byte x86 port-I/O transcript codecs, `skip`/`replay`/`result_corrupt`
  instruction transforms, `CRUCIBLE_FAULT_ACTIVE_INSTRUCTION` TB-split chaining
  prohibition (`goto_tb` forbidden past an armed PC), and the weakened
  counterexample `chainTbPastArmedPc_misses_transform`.

[`Reference/CpuFaultSlices.lean`](../../../formal/crucible/Reference/CpuFaultSlices.lean)
exposes `memory-fault-bus` (`vectors/memory-fault-bus.json`, 5 cases),
`register-file` (`vectors/register-file.json`, 6 cases), `interrupt-model`
(`vectors/interrupt-model.json`, 7 cases), `instruction-boundary`
(`vectors/instruction-boundary.json`, 11 cases), and the live stateful
`cpu-fault-slices` oracle (`required_channels: [fault_signal, shmem_rr]`).

## Co-Simulated Accelerator, Closed-World Composition & Multi-Resolution Validation Modes

Two final modules complete the unified closed-world formal specification above
guest CPU instruction execution and wire dual-resolution validation into both
`crucible-model` and the `crucible` CLI:

- **[`Crucible.Device.AcceleratorExec`](../../../formal/crucible/Crucible/Device/AcceleratorExec.lean)**:
  bit-exact 4,736-byte `AcceleratorEntry` wire codec (`entry_encode_size_4736`,
  `entry_roundtrip`, `entry_rejects_bad_protocol_version`), padding-independent
  `"crucible.accelerator-entry.v1\0"` durable bytes and BLAKE3 digest,
  `"crucible.accelerator-job.v1\0"` immutable job identity material and digest
  (excluding transport identity `sequence`, `generation`, and `device_id`),
  envelope-verified cancellation (`cancellation_repeats_job_identity`),
  deterministic integer-only 3-schema servicer execution (GPU `i32` vector add,
  TPU `i8 × i8 → i32` matrix multiply, FPGA 256-byte LUT), all four
  `accelerator.*` fault effects (`accelerator.lifecycle`,
  `accelerator.result_transform`, `accelerator.memory_event` with strict
  ECC-vs-transform mutual exclusivity, and `accelerator.service` rational
  capacity scaling), and the weakened counterexample
  `allowBothEccAndTransform_violates_exclusivity`.
- **[`Crucible.Engine.ClosedWorld`](../../../formal/crucible/Crucible/Engine/ClosedWorld.lean)**:
  composes every executable Crucible subsystem above guest instruction
  execution into a single deterministic `ClosedWorldState`, proving complete
  closed-world coverage of all **71 canonical `EffectKind`s** across **10
  subsystems** (`31 + 18 + 2 + 4 + 4 + 2 + 5 + 1 + 3 + 1 = 71`,
  `closedWorld_covers_all_71_effects`, `routeEffectKind_partition_counts`) and
  all **4 simulated device families** (`NetLinkExec`, `BlockExec`, `NinepExec`,
  `AcceleratorExec`):
  - **Dual execution resolutions (`ClosedWorldResolution`)**:
    - `.event`: fast quantum-level stepping via `WorldReducer` + `StateRootV0`.
    - `.faultBoundary`: high-resolution sub-quantum stepping composing inline
      `SignalEvaluator`, `FaultEngine`, `RrMachine`, `ClockModel`,
      `MemoryFaultBus` (with live 4 KiB `MerkleExec` RAM digest verification),
      `RegisterFile`, `InterruptModel`, `InstructionBoundary`,
      `AcceleratorExec`, `WorldReducer`, and `StateRootV0`.
  - Proves `closedWorld_preserves_submachine_invariants` (`ClosedWorldInv`
    across all 8 guarded `StepMachine` families), fail-closed schema/guard/ceiling
    rejection (`closedWorld_rejects_unknown_schema`,
    `closedWorld_faultBoundary_rejects_fault_engine_refusal`,
    `closedWorld_faultBoundary_rejects_ceiling_overrun`), and verified binary
    bisection completeness (`diffClosedWorld_bisect_finds_first_divergence`).

- **[`Crucible.Engine.AutonomousWorld`](../../../formal/crucible/Crucible/Engine/AutonomousWorld.lean)**:
  closes the remaining host/device feedback loops above guest CPU instruction
  execution so the formal model executes standalone without a pre-recorded
  tape, parameterized solely by a pluggable `GuestModel` (`GuestStepContext ->
  Except String (G × GuestStepEmission)`) plus a concrete built-in
  `AutomatonGuest`:
  - **Autonomous scheduler loop (`pickAutonomousHorizon`, `stepAutonomousWorld`,
    `runAutonomousWorld`)**: picks the next runnable, non-hung node via
    `WorldReducer.pickNextHorizon` (respecting lookahead edges, pending
    `NetLinkExec` deliveries, local deadlines, and `RrMachine.hangActive`),
    delivers inbound frames to the guest, enforces `[beforeIcount,
    publishedCeilingIcount]` bounds fail-closed, and records a replay-equivalent
    `ClosedWorldTape`.
  - **Internal fault-dispatch feedback pipeline (`FaultBindingRule`,
    `synthesizeFaultDispatch`)**: connects `SignalEvaluator` outputs directly to
    host `NetworkAdapter`/`StorageAdapter` effects and auto-synthesized 7-step
    guarded `FaultEngine` command lifecycles + target submachine transitions
    (`RrMachine`, `ClockModel`, `MemoryFaultBus`, `RegisterFile`,
    `InterruptModel`, `InstructionBoundary`, `AcceleratorExec`), checked against
    `routeEffectKind` and `FaultCommandAbi.nodeEffectToCommandKind`.
  - Proves `stepAutonomousWorld_deterministic`, `runAutonomousWorld_deterministic`,
    `stepAutonomousWorld_preserves_closedWorldInv`,
    `runAutonomousWorld_preserves_closedWorldInv`,
    `stepAutonomousWorld_replay_matches_closedWorld`,
    `stepAutonomousWorld_rejects_ceiling_overrun`,
    `stepAutonomousWorld_rejects_icount_regression`,
    `validateFaultBindingAction_aligns_routeEffectKind`, and
    `pickAutonomousHorizon_skips_hung_node`.

[`Reference/Accelerator.lean`](../../../formal/crucible/Reference/Accelerator.lean)
exposes `accelerator-exec` (`vectors/accelerator-exec.json`, 12 cases),
`closed-world` (`vectors/closed-world.json`, 8 cases), and the live stateful
`accelerator` oracle (`required_channels: [fault_signal]`).
[`Reference/AutonomousWorld.lean`](../../../formal/crucible/Reference/AutonomousWorld.lean)
exposes `autonomous-world` (`vectors/autonomous-world.json`, 8 standalone
scenarios with replay-equivalence verification) and the direct CLI driver
`crucible-model run-autonomous <SCENARIO_FILE | -> [--resolution | --formal-resolution event|fault-boundary] [--verify-replay]`.

### Multi-resolution validation modes & explicit ISA boundary

Both the `crucible` CLI (`--formal-resolution`) and `crucible-model diff-run`
(`--resolution` / `--formal-resolution`) expose explicit validation resolution levels:

- **`event`** (default): validates quantum-level control, scheduler, device,
  and explicitly attached workload/engine boundaries (`crucible.guest-tape.v1`
  or `crucible.closed-world-tape.v1` in `.event` resolution).
- **`fault-boundary`**: automatically attaches the four sub-quantum live
  oracles (`fault-engine`, `rr-clock`, `cpu-fault-slices`, `accelerator`) in
  `crucible run`/`debug`/`replay`, and drives `ClosedWorld.diffClosedWorld` in
  `.faultBoundary` resolution in `crucible-model diff-run --resolution
  fault-boundary`.
- **`instruction`** (explicit pause boundary): intentionally fails closed in
  both `crucible --formal-resolution instruction` and `crucible-model diff-run
  --resolution instruction`. Guest CPU ISA instruction-by-instruction semantics
  and microarchitectural execution remain outside the current specification
  envelope and are reserved for future ISA-execution layers (Layers 4–5);
  everything above guest instruction execution (all 71 fault effects, all 4
  device families, QEMU fault engine, RR/preemption/IPIs, clocks, fault-bound
  memory/register/interrupt/instruction-boundary slices, scheduler, triggers,
  journal, `StateRootV0`, campaigns, and content-addressed store closure) is
  closed and machine-checked here.

## Trace profiles and `crucible.formal-oracle.v1`

`crucible-model` exposes offline conformance vectors (50 vector files, 459
cases total), standalone autonomous closed-world execution (`run-autonomous`
with `--resolution | --formal-resolution event|fault-boundary` and
`--verify-replay`), closed-world differential tape replay (`diff-run` with
`--resolution | --formal-resolution event|fault-boundary`), campaign and content-store closure
auditing (`diff-campaign`), and 19 live stateful oracle backends implemented in
[`Reference/Protocol.lean`](../../../formal/crucible/Reference/Protocol.lean):

```text
crucible-model COMMAND INPUT
crucible-model replay DIRECTORY
crucible-model record DIRECTORY
crucible-model run-autonomous [--resolution | --formal-resolution event|fault-boundary] [--verify-replay] <SCENARIO_FILE | ->
crucible-model diff-run [--verify-every-quantum | --verify-checkpoints | --bisect] [--resolution | --formal-resolution event|fault-boundary] <TAPE_FILE | ->
crucible-model diff-campaign <MANIFEST_OR_DIR | ->
crucible-model check-trace [--framing ndjson|length-prefixed] MODEL
crucible-model serve [--framing ndjson|length-prefixed] MODEL
```

### Live oracle models

| Oracle model | Required channels | Accepted live `FormalTraceEvent` / QEMU trace `"kind"` prefixes |
| --- | --- | --- |
| `node-contract` | `barrier` | `barrier_*` (`WorldActivationBarrier` lifecycle events) and abstract `"op"` commands |
| `shmem-rr` | `shmem_rr` | `shmem_*` (`NodeSlot`, SPSC ring, control lifecycle), `rr_boundary_*`, `crucible_sim_rr_control_boundary`, and abstract `"op"` commands |
| `rr-boundary` | `shmem_rr` | `crucible_sim_rr_control_boundary`, `rr_boundary_transition`, `rr_boundary_exec_state`, `rr_boundary_fault_mask`, and abstract `"op"` commands |
| `rr-clock` | `shmem_rr`, `fault_signal` | `rr_machine_transition`, `clock_model_transition`, and abstract `"op"` commands |
| `cpu-fault-slices` | `fault_signal`, `shmem_rr` | `cpu_fault_slice_transition` (`memory`, `register`, `interrupt`, `instruction`) and abstract `"op"` commands |
| `accelerator` | `fault_signal` | `accelerator_transition` (`submit_job`, `complete_next_job`, `cancel_job`, `apply_lifecycle`, `arm_result_transform`, `apply_memory_event`, `configure_service`) and abstract `"op"` commands |
| `ram-paging` | `ram_paging` | `ram_paging_pass`, `memory_budget_delta`, and abstract `"op"` commands |
| `hot-fork` | `hot_fork_ckpt` | `hot_fork_phase_transition`, `checkpoint_epoch_transition`, and abstract `"op"` commands |
| `cnp-session` | `barrier` | `cnp_envelope_dispatched` and abstract `"op"` commands |
| `scheduler` | `scheduler` | `scheduler_*` (horizon, concurrent run set, admission, held stop, 8 MiB run journal) and abstract `"op"` commands |
| `fault-engine` | `fault_signal` | `fault_engine_command_transition`, `fault_engine_boundary_batch`, `fault_engine_vmstate_event`, and abstract `"op"` commands |
| `fault-signal` | `fault_signal` | `fault_binding_2pc_transition`, `fault_mirror_action_synced`, and abstract `"op"` commands |
| `triggers` | `triggers` | `trigger_assertion_transition`, `eventually_obligation_transition`, and abstract `"op"` commands |
| `temporal-graph` | `search_graph` | `search_graph_frontier_event` and abstract `"op"` commands |
| `storage-gc` | `storage_gc` | `store_compaction_transition`, `campaign_gc_tier_transition`, and abstract `"op"` commands |
| `authority` | `lifecycle` | `authority_attempt_cas` and abstract `"op"` commands |
| `campaign` | `campaign` | `campaign_fact_committed` and abstract `"op"` commands |
| `control-session` | `lifecycle` | `session_lifecycle_transition`, `debug_gateway_swap`, and abstract `"op"` commands |
| `spatial-pacing` (also standalone `spatial-pacing-oracle`) | `net_frames` (optional: `fault_signal`, `guest_markers`, `lifecycle`) | `net_frame_observed`, `link_state_changed`, `applied_fault_observed`, `guest_marker_observed`, `node_lifecycle_observed`, `disk_op_observed` |

### Wire framing

Both `serve` and `check-trace` support two wire framings:

- **`ndjson`** (default): one UTF-8 JSON object per newline (`\n`).
- **`length_prefixed`**: a 4-byte big-endian unsigned byte length (`u32be`)
  followed by that exact number of UTF-8 JSON bytes (bounded at 64 MiB).

Clients can either launch with `--framing length-prefixed` or start in NDJSON
and upgrade in-band via `hello`: the `hello` reply uses the pre-switch framing
and every subsequent frame uses the negotiated framing.

### `serve` operations

- `hello`: verifies `"protocol": "crucible.formal-oracle.v1"`, negotiates
  `"framing"` (`"ndjson"` or `"length_prefixed"`), and reports supported ops,
  `supports_guidance`, and `required_channels`.
- `reset`: reinitializes the model state from `"config"` and resets
  `step_count` to `0`.
- `step`: validates and applies `"event"`, returning `{"ok": true, ...}` (with
  `guidance`, `abstract_state_key`, `margins`, `fork_interest`, and
  `causally_relevant_seqs` when `supports_guidance` is `true`) on acceptance or
  `{"ok": false, "reason": ..., ...}` without mutating state on refusal.
- `step_batch`: applies `"events"` in order, stopping at the first refusal
  unless `"continue_on_error": true`, attaching per-entry and top-level
  guidance fields on accepted batches when `supports_guidance` is `true`.
- `query`: returns the full state snapshot or a single `"field"` projection,
  including `"adversarial_seeds"` and `"guidance"` on guidance-enabled oracles.

### `check-trace` verification

`check-trace` streams trace records on `stdin` (either bare event objects
expected to succeed, `{"op": "reset", ...}`, or explicit expectation wrappers
`{"event": ..., "expected_ok": ..., "expected_reason": ...}`), checks every
step against the model's `StepMachine`, prints a JSON summary on `stdout`, and
exits `0` if and only if zero mismatches occurred.

## Building, checking, and packaging

- **Nix formal check**: `nix-build -A checks.formal.crucible` compiles
  `formal/crucible/`, verifies `#audit_crucible_axioms`, replays every vector in
  `formal/crucible/vectors/`, and checks `Crucible.Programs` against the source
  and vector trees.
- **Standalone package**: `nix-build -A pkgs.crucible-model` builds both the
  Apache-2.0 `crucible-model` and `spatial-pacing-oracle` binaries and installs
  the complete zero-dependency Lean 4 formal library (including the
  `Crucible.Workload` User SDK and vectors) under `$out/share/crucible/formal/`.
- **Suite integration**: [`pkgs/tools/crucible/crucible.nix`](../../../pkgs/tools/crucible/crucible.nix)
  symlinks `bin/crucible-model`, `bin/spatial-pacing-oracle`, and
  `share/crucible/formal`, exports a default `CRUCIBLE_MODEL` environment
  variable from the `crucible` wrapper, and records both binaries in
  `$out/nix-support/crucible-build-info`.
