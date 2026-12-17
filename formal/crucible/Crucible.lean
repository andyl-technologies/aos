import Crucible.Authority
import Crucible.Campaign
import Crucible.Campaign.Exec
import Crucible.Codec.Cbor
import Crucible.Codec.ContentEnvelope
import Crucible.Codec.Jcs
import Crucible.Control
import Crucible.Core.Digest
import Crucible.Core.Machine
import Crucible.Core.Order
import Crucible.Core.Relation
import Crucible.Core.Rng
import Crucible.Core.RngExec
import Crucible.Core.Time
import Crucible.Core.Trace
import Crucible.Cpu.InstructionBoundary
import Crucible.Cpu.InterruptModel
import Crucible.Cpu.MemoryFaultBus
import Crucible.Cpu.RegisterFile
import Crucible.Crypto.Blake3
import Crucible.Crypto.Sha256
import Crucible.Crypto.StableHasher
import Crucible.DebugGateway
import Crucible.Device.AcceleratorExec
import Crucible.Device.Block
import Crucible.Device.BlockExec
import Crucible.Device.IoCore
import Crucible.Device.NetLink
import Crucible.Device.NetLinkExec
import Crucible.Device.Ninep
import Crucible.Device.NinepExec
import Crucible.Engine.AutonomousWorld
import Crucible.Engine.ClosedWorld
import Crucible.Engine.FaultSignal.Binding2PC
import Crucible.Engine.FaultSignal.BudgetsAndCoupledReset
import Crucible.Engine.FaultSignal.Catalog
import Crucible.Engine.FaultSignal.Evaluator
import Crucible.Engine.FaultSignal.FutureOverrides
import Crucible.Engine.FaultSignal.HazardSingleDraw
import Crucible.Engine.FaultSignal.MidQuantumCutpoints
import Crucible.Engine.FaultSignal.MirroredSink
import Crucible.Engine.FaultSignal.NetworkAdapter
import Crucible.Engine.FaultSignal.ReplayMode
import Crucible.Engine.FaultSignal.SourcesAndPure
import Crucible.Engine.FaultSignal.Spatial
import Crucible.Engine.FaultSignal.Stateful
import Crucible.Engine.FaultSignal.StorageAdapter
import Crucible.Engine.FaultSignal.Values
import Crucible.Engine.Minimization.CausalDdmin
import Crucible.Engine.Scheduler.Admission
import Crucible.Engine.Scheduler.Concurrent
import Crucible.Engine.Scheduler.EventCodec
import Crucible.Engine.Scheduler.HeldStop
import Crucible.Engine.Scheduler.Horizon
import Crucible.Engine.Scheduler.RunJournal
import Crucible.Engine.Scheduler.WorldReducer
import Crucible.Engine.StateRootV0
import Crucible.Engine.TemporalGraph.Bisection
import Crucible.Engine.TemporalGraph.Dag
import Crucible.Engine.TemporalGraph.Minimization
import Crucible.Engine.TemporalGraph.Por
import Crucible.Engine.TemporalGraph.ReplayOracle
import Crucible.Engine.TemporalGraph.Symmetry
import Crucible.Engine.Topology
import Crucible.Engine.Trigger.Caches
import Crucible.Engine.Trigger.ConditionsExec
import Crucible.Engine.Trigger.Deadlines
import Crucible.Engine.Trigger.OfflineBisim
import Crucible.Engine.Trigger.Quantifiers
import Crucible.NodeContract
import Crucible.Programs
import Crucible.Protocol.BlockFifoWake
import Crucible.Protocol.BlockRendezvous
import Crucible.Protocol.Cnp
import Crucible.Protocol.Control
import Crucible.Protocol.FaultArena
import Crucible.Protocol.FaultCommandAbi
import Crucible.Protocol.NodeFaultCodec
import Crucible.Protocol.Shmem
import Crucible.Protocol.SpscRing
import Crucible.Ram
import Crucible.Ram.MerkleExec
import Crucible.Store
import Crucible.Store.Exec
import Crucible.Vm.Checkpoint
import Crucible.Vm.ClockModel
import Crucible.Vm.FaultEngine
import Crucible.Vm.Guest
import Crucible.Vm.HotFork
import Crucible.Vm.IdlePlan
import Crucible.Vm.RamPaging
import Crucible.Vm.Registration
import Crucible.Vm.RrBoundary
import Crucible.Vm.RrMachine
import Crucible.Vm.RrQuantumWake
import Crucible.Workload
import Crucible.Workload.Env
import Crucible.Workload.Guidance
import Crucible.Workload.HotForkGuidancePool
import Crucible.Workload.Main
import Crucible.Workload.NetQueue
import Crucible.Workload.OracleV2
import Crucible.Workload.SpatialPacing
import Crucible.Workload.Spec
import Crucible.Workload.Storage

/-!
# Crucible formal model

Lean 4 specification of Crucible's deterministic simulation core, universal
node contract (`WorldActivationBarrier`), host/plugin process boundary
(`NodeSlot` rendezvous, bounded SPSC ring, `ControlLifecycle`, circular
`FaultPayloadArena`, CNP/1 session & `PeerCredPolicy`, QEMU 8-state
`RRCrucibleSimExecState` & fault-active mask), VM lifecycle & RAM paging
(10-step plugin registration, idle wake planning & `PluginDeviceIoFreeze`,
checkpoint epoch invalidation, 8-phase hot-fork template setup & reverse
unwind, paused-only `PagedRamRegion` + `MemoryBudgetPermit` conservation, and
guest doorbell ABI), deterministic devices (`IoCore`, `Block`, `Ninep`
compaction bisimulation, `NetLink`), RAM `DirtyTracker` & opaque Merkle
hydration, authoritative scheduler spine, dynamic topology, fault-signal DAG
evaluation / 2PC / mirrored sink / replay verification, 5-quantifier triggers
with deadlines, online-vs-offline bisimulation, and evaluation caches,
temporal search graph (acyclic DAG, fat-vs-thin replay oracle, POR
canonicalization, fail-closed symmetry reduction, controllable-only
minimization, divergence bisection), trace coverage policy, and nine-program
privilege and license boundaries.

## Module map

* `Crucible.Core.Relation` — reflexive-transitive closure (`Star`) and
  reachability (`CanReach`).
* `Crucible.Core.Machine` — reusable `StepMachine`, executable replay, and
  refinement/simulation combinators.
* `Crucible.Core.Time` — picosecond superdense coordinates, regular
  `QuantumGrid`, and fail-closed `TimingModel.verifyCeiling`.
* `Crucible.Core.Rng` — length-prefixed domain-separated `DecisionKey`,
  entity-insertion non-interference, legacy `splitmix64-v1` rejection, and the
  `noLengthPrefix` collision counterexample.
* `Crucible.Core.Order` — canonical cross-node `DeliveryKey` strict total order.
* `Crucible.Core.Digest` — domain-separated `ObjectKind` and `ContentTag`
  disjointness.
* `Crucible.Core.Trace` — 14 trace channels, 8 profiles, and fail-closed
  `validateCoverage`.
* `Crucible.NodeContract` — 6-part model of `WorldActivationBarrier` with
  ascending activation, descending rollback/shutdown, safety/reachability
  theorems, and the `skipReverseRollback` counterexample.
* `Crucible.Protocol.Shmem` — `NodeSlot` shared-memory rendezvous, ceiling
  non-overrun, idle preservation, lost-wakeup impossibility, and the
  `clearWakeBeforeCheck` counterexample.
* `Crucible.Protocol.BlockFifoWake` — multi-chunk `crucible-shmem` coroutine
  batching, `CoQueue` parking, `wake_generation` / `wake_bh` initial yield,
  strict FIFO head-order `poll_block`, and fixpoint `crucible_shmem_wake`,
  proving split-vs-unsplit invariance on `[A(3), B(2)]` and `[A(2), B(1)]`,
  general FIFO head-order preservation, fixpoint progress/quiescence, no lost
  wake via `wake_bh`, and pre-fix counterexamples for out-of-order demux and
  skipped initial yields.
* `Crucible.Protocol.BlockRendezvous` — coupled mid-quantum block-I/O
  rendezvous across `NodeSlot`, `SLOT_BLK_IO` rings, `crucible-block-host-work`
  worker, coordinator phases, and plugin coroutine/halt-edge state, proving
  causality, no premature virtual-time advance, no stale worker-deadline
  clobber, no pre-yield `block_poll` completion / deterministic batch
  submission order, progress/deadlock freedom, and concrete counterexamples
  for every unpatched variant.
* `Crucible.Protocol.SpscRing` — bounded lock-free SPSC ring occupancy, exact
  FIFO preservation, and the `omitCapacityGuard` overwrite counterexample.
* `Crucible.Protocol.Control` — `ControlLifecycle` state machine, run-phase
  `ControlFrameDuringRun` separation, and weakened counterexample.
* `Crucible.Protocol.FaultArena` — circular `FaultPayloadArena` non-overlap,
  ABI-invalid drain liveness, and weakened `wedgeOnAbiInvalid` counterexample.
* `Crucible.Protocol.Cnp` — CNP/1 session handshake, `PeerCredPolicy`
  fail-closed empty-allowlist denial (`empty_allowlist_denies_all`), and
  weakened `openEmptyAllowlist_admits_untrusted_peer` counterexample.
* `Crucible.Vm.RrBoundary` — exact 8-state `RRCrucibleSimExecState` machine,
  `qemu_crucible_fault_active_mask` conservativity, deadlock-free completion,
  and the `skipAbaGenCheck` counterexample.
* `Crucible.Vm.Registration` — exact 10-step `PluginRegistrationStep` sequential
  order, `CanReach` registered, and `allowOutOfOrder` counterexample.
* `Crucible.Vm.IdlePlan` — `compute_idle_wake_plan` precedence and
  `PluginDeviceIoFreeze` release safety, plus `leakShmemFlagOnRelease`
  counterexample.
* `Crucible.Vm.Checkpoint` — exact checkpoint epoch monotonicity and `!= PAUSED`
  candidate invalidation, plus `allowUnpausedCommit` counterexample.
* `Crucible.Vm.HotFork` — 8-phase hot-fork template setup with reverse-order
  unwind on failure, plus `skipUnwindOnFailure` counterexample.
* `Crucible.Vm.RamPaging` — paused-only backing-write-before-`MADV_DONTNEED`
  eviction, `MemoryBudgetPermit` conservation, and
  `dontneedBeforeBackingWrite_loses_dirty_page` counterexample.
* `Crucible.Vm.Guest` — bounded white-box doorbell ABI (`4608` bytes),
  monotonic marker sequence, read-only non-interference, and weakened
  counterexample.
* `Crucible.Device.IoCore` — COMPUTE-then-DELIVER, idle-vs-busy-poll
  equivalence, transactional `published == 0` rollback, and weakened
  counterexample.
* `Crucible.Device.Block` — deterministic block queue, flush-barrier durability,
  uncommitted power-loss discard, and weakened counterexample.
* `Crucible.Device.BlockExec` — byte-exact 4 KiB `BaseImage` + `CowOverlay`
  sparse page map, binary request/response wire codec, `BlockDurabilityConfig`,
  `BlockFaultState` (volatile cache, torn writes, duplicate completions,
  `loseStorageVolatile`), `BlockServiceState` (FIFO / StrictPriority / WRR),
  and `BlockMediaState`/`BlockFlashState`.
* `Crucible.Device.Ninep` — `NinepVisibilityState::compact()` lookup
  bisimulation and weakened `compactPastFrontier` counterexample.
* `Crucible.Device.NinepExec` — byte-exact 9P2000.L binary wire codec,
  `FsTree` + BLAKE3 `qidPath`, `NinepServer` fid table, and concrete-byte
  `NinepVisibilityState` with `compact()` bisimulation
  (`compact_preserves_visible_bytes`) and `ResolvedNinepRequestDirective`.
* `Crucible.Device.NetLink` — `MIN_LINK_LATENCY > 0` strictly advancing
  delivery, direction-independent `LinkFrameDrawSite` addressing, and
  `zeroLatency_allows_same_tick_loop` counterexample.
* `Crucible.Device.NetLinkExec` — byte-exact `NetLink` reference engine driven
  by `Crucible.Core.RngExec` (`LinkFrameDrawKey` 9-byte encoding, `Probability`,
  `LinkFaults`, `u128` bandwidth serialization delay, `FrameDraws`,
  `LinkCorruptionStrategy::{BitFlip, FieldMutation, Truncation}`,
  `PastDeliveryPolicy`, and canonical `InflightQueue` `FrameDeliveryKey` order).
* `Crucible.Ram` — 4-consumer `DirtyTracker` `PageVersion` receipt fencing,
  fork incarnation isolation (`fork_incarnation_isolates_receipts`), opaque
  Merkle hydration (`hydration_preserves_updated_leaf`), and
  `skipIncarnationFence_accepts_stale_receipt` counterexample.
* `Crucible.Engine.Topology` — monotonic `TopologyEpoch` transitions, route
  validity, frame queueing, `can_reach_epoch`, and weakened counterexamples.
* `Crucible.Engine.FaultSignal.Evaluator` — exact-rational acyclic signal DAG
  evaluation, determinism, `inert_fast_path_bisimulation`, and
  `skipActiveRoute_diverges`.
* `Crucible.Engine.FaultSignal.HazardSingleDraw` — single-draw hazard
  resolution carrying authoritative `ResolvedMappingOutput.hazard(p, fired)`
  across `BranchOutcome` overrides and `Fixed` bindings, with pre-fix
  double-draw counterexamples and positive soundness theorems.
* `Crucible.Engine.FaultSignal.BudgetsAndCoupledReset` — per-binding and
  plan-wide path fault budgets (`firesCommitted ≤ maxFiresPerPath`,
  `totalFiresCommitted ≤ maxTotalFaultFiresPerPath`), `BranchBurst` consecutive
  burst-window accounting preserved across checkpoint/restore, and atomic
  coupled `PowerCycle + VolatileCacheLoss` (`durable_frontier_only_after_coupled_power_cycle`)
  with pre-fix counterexamples for unbudgeted firing, dropped counters on
  restore, and uncoupled dirty-cache survival.
* `Crucible.Engine.FaultSignal.Binding2PC` — 2PC prepare/commit/rollback/poison
  state machine, `failed_prepare_zero_committed`, `poisoned_rejects_commit`,
  and `commitWithoutPrepare_leaks_partial_effect`.
* `Crucible.Engine.FaultSignal.MirroredSink` — `MirroredFaultActionSink` mirror
  invariant (`live_equals_shadow_after_commit`) and `skipShadowMirror_diverges`.
* `Crucible.Engine.FaultSignal.ReplayMode` — `LockedEffect` vs `RecomputedCause`
  replay verification soundness (`locked_effect_matches_recomputed_cause`),
  fail-closed mismatch rejection, and `ignoreMismatch_accepts_divergent_replay`.
* `Crucible.Engine.FaultSignal.FutureOverrides` — hot-fork future `SearchOverride`
  splicing (`hotFork_installFutureOverrides_equiv_coldGenesis`,
  `validateAndSpliceRestored_equiv_coldGenesis`), fail-closed validation against
  poisoned runtimes, consumed collisions, retroactive frontiers, duplicates, and
  resource bounds, plus pre-fix counterexamples
  (`hotFork_retroactiveOverride_breaks_coldGenesis_equiv`,
  `hotFork_consumedCollision_breaks_coldGenesis_equiv`).
* `Crucible.Engine.FaultSignal.MidQuantumCutpoints` — mid-quantum opportunity
  window collection `[quantum_start_frontier, at]` vs exact-boundary drop
  (`exactMatch_drops_midQuantum_opportunity`,
  `collectQuantumWindow_captures_midQuantum`,
  `collectQuantumWindow_no_double_count_adjacent_quanta`) and pre-op storage/
  network pause cutpoint determinism (`pause_triggers_only_when_unoverridden`,
  `preOpPause_hotFork_siblings_equiv_coldReplay`,
  `postCommit_pause_breaks_sibling_equiv`).
* `Crucible.Engine.FaultSignal.Values` — complete closed `SignalValue` (12 types),
  `SignalUnit` (22 units), `SignalRounding` (5 modes), `SignalOverflow`, exact
  reduced `ExactRatio` (`gcd`), checked/saturating arithmetic, and exact
  binary-search `integerSquareRoot` with `integerSquareRoot_floor_spec`.
* `Crucible.Engine.FaultSignal.Spatial` — exact 3D spatial artifacts (`PointSet`,
  `RegularGrid`, `TiledGrid`, `ZoneMap`, `PathProfile`, `SeededField`,
  `TransmitterField`), `Distance`, `OrientationDelta`, `ZoneContains`, and
  `FieldSample` with metric non-negativity/symmetry and determinism proofs.
* `Crucible.Engine.FaultSignal.SourcesAndPure` — closed enumerations and
  bit-exact semantics for all 21 `SignalSourceKind`s (including waveforms,
  traces, telemetry, spatial sources, and keyed stochastic sources) and all 36
  `PureSignalOperator`s.
* `Crucible.Engine.FaultSignal.Stateful` — closed enumeration and bit-exact
  state machines for all 9 `StatefulSignalOperator`s, full multi-tick
  `SignalProgram` DAG evaluation, and `BindingMapping` (`ThresholdComparison`,
  `MappedEffectParameter`, `CompositionAlgebra`).
* `Crucible.Engine.FaultSignal.Catalog` — complete closed 71-effect catalog
  (31 Network + 20 Storage/9p + 20 Node/QEMU), 20 `FaultTargetKind`s, 37
  `FaultPhase`s, 67 `FaultOperation`s, `ResolvedFaultTarget`, and bit-exact
  `FaultOpportunity` canonical digest (`"crucible.fault-opportunity.v2"`).
* `Crucible.Engine.FaultSignal.NetworkAdapter` — executable host-side adapter
  resolving all 31 `PRODUCTION_NETWORK_EFFECTS` into M8's
  `ResolvedNetworkFrameEffects` / `LinkFaults` with fail-closed rejection of
  non-network effects.
* `Crucible.Engine.FaultSignal.StorageAdapter` — executable host-side adapter
  resolving all 20 `PRODUCTION_STORAGE_EFFECTS` (18 block/flash/controller/array
  + 2 ninep) into M8's `ResolvedBlockFaultDirective` / `NinepResultDirective`
  with fail-closed rejection of non-storage effects.
* `Crucible.Protocol.FaultCommandAbi` — byte-exact little-endian codec and
  BLAKE3 payload authenticator for 216-byte `FaultCommandHeaderV1`, 256-byte
  `FaultCommandSlotV1`, 196-byte `FaultResultHeaderV2`, 256-byte
  `FaultResultSlotV2`, 60-byte `FaultCapabilityRowV1`, closed `x86_64` and
  `aarch64` target-manifest & evidence vocabularies, and 1-to-1 bijection from
  the 20 Node `EffectKind`s to `FaultCommandKind` `16..35`.
* `Crucible.Engine.Trigger.Quantifiers` — all 5 quantifiers (`always`, `never`,
  `eventually`, `alwaysBefore`, `leadsTo`), `terminal_verdict_stable`, and
  `overwriteTerminalVerdict_flips_outcome`.
* `Crucible.Engine.Trigger.Deadlines` — 3-valued `TriggerDeadlineProjection`
  and `EventuallyObligation` fail-closed expiry (`expired_obligation_fails_closed`)
  and `ignoreDeadlineExpiry_leaves_obligation_pending`.
* `Crucible.Engine.Trigger.OfflineBisim` — online-vs-offline 5-quantifier
  bisimulation (`online_equals_offline_verdict`) and
  `dropLastSample_diverges_offline_vs_online`.
* `Crucible.Engine.Trigger.Caches` — trigger leaf cache refinement
  (`cached_eval_equals_uncached_eval`), epoch-change invalidation, and
  `staleCache_returns_wrong_verdict`.
* `Crucible.Engine.Trigger.ConditionsExec` — executable 17-node `Condition` AST
  (13 leaves + 4 combinators) with `"crucible.predicate.v2\0"` binary codec,
  KMP `ConsoleAutomaton`, `conditionDistanceToSatisfaction`, `EventGraphState`
  (`"crucible.event-graph-state.v2\0"`), and `HostAssertionEvaluator`
  (`"crucible.host-assertion-continuation.v2\0"` CBOR `canonicalBytes`).
* `Crucible.Engine.TemporalGraph.Dag` — acyclic temporal graph DAG
  (`parent_strictly_older`, `no_self_parent`) and `allowSelfParent_creates_cycle`.
* `Crucible.Engine.TemporalGraph.ReplayOracle` — fat-vs-thin replay-oracle
  equivalence (`fat_equals_thin_replay`) and
  `skipDigestVerify_accepts_divergent_fat_checkpoint`.
* `Crucible.Engine.TemporalGraph.Por` — POR canonicalization idempotence
  (`canonicalize_idempotent`), `Selection → Preemption` ordering preservation,
  and `swapSelectionPreemption_breaks_order`.
* `Crucible.Engine.TemporalGraph.Symmetry` — fail-closed symmetry orbit
  equivalence (`orbit_canonical_invariant`, `non_automorphism_rejected`) and
  `admitNonAutomorphism_merges_distinct_worlds`.
* `Crucible.Engine.TemporalGraph.Minimization` — controllable-only schedule
  minimization (`minimized_preserves_failure`, `uncontrollable_events_preserved`,
  `minimized_length_le`) and `dropUncontrollable_invalidates_schedule`.
* `Crucible.Engine.Minimization.CausalDdmin` — `QuantumDecisionTraceIndex`
  trace-to-decision mapping (`traceIndex_maps_event_to_owning_decision`,
  `rawTraceSeq_misindexes_schedule_decisions`), deterministic Zeller `ddmin`
  over all controllable decisions (`ddmin_deterministic`,
  `ddmin_preserves_failure`, `ddmin_one_minimal`, `ddmin_bounded_length`,
  `ddmin_preserves_uncontrollable`), and
  `suffixOnly_fails_to_shrink_earlier_branches`.
* `Crucible.Engine.TemporalGraph.Bisection` — divergence bisection completeness
  (`bisect_finds_first_divergent_index`) and `wrongMidpoint_misses_boundary`.
* `Crucible.Engine.Scheduler.Horizon` — `ConservativeFloor` ceiling safety and
  `SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA = 1`.
* `Crucible.Engine.Scheduler.Concurrent` — `SchedulerConcurrentRunSet` parallel
  host-worker confluence (`host_worker_confluence`, `parallel_equals_serial`).
* `Crucible.Engine.Scheduler.Admission` — `PreparedRunAdmission` epoch/context
  replanning safety and semantic-horizon immutability.
* `Crucible.Engine.Scheduler.HeldStop` — `HeldHostStop` fail-closed poisoning.
* `Crucible.Engine.Scheduler.RunJournal` — `RunJournal` 8 MiB size-and-stop-only
  sealing invariance across checkpoint, pause, fork, wall-clock, and worker count.
* `Crucible.Engine.Scheduler.EventCodec` — closed 56-kind `EventKind` catalog
  (v8: 43 causal + 13 observational), byte-exact `CRUCIBLE-ELOGSEG` v6 binary
  encoder & fail-closed decoder, `"crucible.scheduler.event-log.prefix.v2"`
  rolling prefix hash, and `CRUCIBLE-RUN-JOURNAL-V1\0` CBOR 8 MiB segment codec
  with O(1) BLAKE3 `EntryPrefixDigest`/`CausalPrefixDigest`/`SegmentChainDigest`.
* `Crucible.Engine.Scheduler.WorldReducer` — closed-world authoritative
  `PICK → RUN → RESOLVE → EMIT → STEP` reducer composing M7–M11 with fail-closed
  ceiling/event/effect checks and concurrent commit permutation invariance.
* `Crucible.Engine.StateRootV0` — exact 10-part BLAKE3 `StateRootV0` matching
  `run_state.rs::compute_state_root_v0` byte-for-byte, closed-world
  `crucible.guest-tape.v1` `GuestTape` and `diffRun` differential replay
  evaluator with M5 binary-search divergence bisection.
* `Crucible.Programs` — nine-program architectural table and boundary theorems.
* `Crucible.Store` — CoW `BTreeIndex` compaction crash-prefix safety,
  `WriteBackJournal` children-before-journal invariant, non-aliasing fenced
  physical repair, `PageGranularRamStore` flush-before-manifest, and weakened
  counterexamples.
* `Crucible.Store.Exec` — executable content-addressed `StoreGraph` object
  hash authentication (`ContentId::for_bytes`), `CRUCOBJE` v1 child-bearing
  closure and cycle verifier, `ExactManifest` (`RamExtent` + `DiskExtent` +
  `DeviceState`) completeness verifier, and GC reachability sweep soundness.
* `Crucible.Authority` — 5-class `RunArena` & cross-tier `StateRootV0`
  equivalence, `RunAuthorityJournal` pre-retirement startup reap,
  `AttemptRuntimeState` sole-writer CAS + ambiguous recovery, 9-phase hot-fork
  child reconciliation, 7-tier `CampaignGc` lock order & non-resumable
  `Applying` journal, deadlock-free dual-journal `CampaignTransfer`, and
  `ExactCheckpoint` raw-to-promoted resume gate.
* `Crucible.Campaign` — 19 `CampaignFact` idempotent CAS, `CampaignMode::Strict`
  fleet equivalence (`planning_view` worker invariance), atomic
  `CampaignBudgetLedger`, and exact integer `ProgressiveWidening` / `PuctScore`
  / `StatisticalRational` SMC math.
* `Crucible.Campaign.Exec` — bit-exact canonical encoding and `ContentId`
  hashing for `CampaignLineage` (v1 unguided and v2 with
  `FormalOracleLineagePin`), `ChoiceValue`/`Selection`, `FindingSignature`/
  `FindingReplaySignature`/`FindingCandidate`, hot-fork branch continuation
  lineage (`parent_state_root_v0 == parent.checkpoint_state_root_v0`), and
  `Fat == Thin` tape equivalence verification driving M12's `diffRun`.
* `Crucible.Control` — total `SessionLifecycle` transition table, read-only
  observer non-interference, multi-holder `DebugController` lease exclusivity,
  and strict `ReadOnlyGdbFilter` allowlist.
* `Crucible.DebugGateway` — GPL `DebugGateway` two-phase atomic backend swap,
  monotonic generation, rollback safety, and weakened counterexample.
* `Crucible.Crypto.Blake3` — pure Lean 4.35 BLAKE3 (`hash`, `keyedHash`,
  `deriveKey`, full 1 KiB chunk Merkle tree and CV stack) with unboxed scalar
  7-round compression and structural digest-length/determinism theorems.
* `Crucible.Crypto.Sha256` — pure Lean 4.35 FIPS 180-4 SHA-256 (`hash`,
  `hashDomain`) for QEMU fault evidence and target-manifest authentication.
* `Crucible.Protocol.NodeFaultCodec` — byte-exact codecs and roundtrip/rejection
  proofs for `CRUCNOD1`, `CRUCNEV1`, `CRUCMEM1`, `CRUMBAT1`, `CRUCMER1`,
  `CRUMBAV1`, `FaultEventHeaderV1`/`SlotV1`, `CRUCQFL1`/`CRUCLIM1` terminal
  evidence, and all 6 target capability manifests (`CRUCRGM1`..`CRUCFSM1`).
* `Crucible.Vm.FaultEngine` — QEMU deterministic fault-injection engine
  lifecycle, canonical `BoundaryOrderKey` permutation confluence, non-cancelable
  `applying`, quiescent VMState snapshot/restore, and weakened counterexamples.
* `Crucible.Vm.RrMachine` — multi-vCPU deterministic RR execution, scheduler-to-plugin
  preemption mailbox, deterministic IPI delivery boundary arithmetic, rational CPU
  service capacity discipline, hangs/watchdogs, node lifecycle state policies, and
  weakened counterexamples.
* `Crucible.Vm.RrQuantumWake` — single-threaded RR quantum-wake and `halt_cond` /
  `idle_wait` rendezvous, proving single-cycle wake across all three sleep
  primitives, pending control-boundary preservation in `qemu_plugin_wake_fd_read()`,
  and pre-fix counterexamples for unbounded `halt_cond` stranding and pending
  control-boundary bypass.
* `Crucible.Vm.ClockModel` — architectural x86 TSC / AArch64 CNTVCT projections,
  closed 9-source clock families, 6-mutation transforms, bounded wander, monotonicity
  policies, overdue timer resolution, source transitions, and weakened counterexample.
* `Crucible.Cpu.MemoryFaultBus` — sparse 4 KiB `PagedGuestRam`, atomic `AllOrNothing`
  `memory.mutation` batch engine, 6-phase fault-aware memory access bus, retention decay,
  deterministic DRAM rowhammer, `memory.service` ticket ledger, `memory.ecc_event`,
  Merkle page digest sync, and weakened `partialBatchCommit_corrupts_atomicity`.
* `Crucible.Cpu.RegisterFile` — bit-exact 256-byte `CRUCREG1` register-mutation evidence
  codec, manifest-parameterized `ArchRegisterFile` 4-way bit partition enforcement,
  non-target register non-interference, and weakened `mutateReadOnlyBit_violates_manifest`.
* `Crucible.Cpu.InterruptModel` — bit-exact 192-byte `CRUCEEV1` exception-delivery evidence
  codec, x86 MCE vector 18 & AArch64 RAS hardware-error validation, 13-family interrupt
  delivery pipeline (`edge` consume vs `level` repend), bounded interrupt storms, and
  weakened `dropLevelWithoutRepend_loses_level_irq`.
* `Crucible.Cpu.InstructionBoundary` — bit-exact 608-byte `CRUCIEV1` instruction evidence
  and 56-byte `CRUCIOP1` + 24-byte x86 port-I/O transcript codecs, `skip`/`replay`/
  `resultCorrupt` transforms, `CRUCIBLE_FAULT_ACTIVE_INSTRUCTION` TB-split chaining
  prohibition, and weakened `chainTbPastArmedPc_misses_transform`.
* `Crucible.Device.AcceleratorExec` — bit-exact 4,736-byte `AcceleratorEntry`
  wire codec, `"crucible.accelerator-entry.v1\0"` and
  `"crucible.accelerator-job.v1\0"` BLAKE3 digests, deterministic integer-only
  GPU/TPU/FPGA host servicer, all four `accelerator.*` fault effects, and
  weakened `allowBothEccAndTransform_violates_exclusivity`.
* `Crucible.Engine.ClosedWorld` — unified closed-world executable specification
  above guest instruction execution composing all 71 canonical effects across
  10 subsystems, dual `.event` / `.faultBoundary` resolution, inline
  `SignalEvaluator`, live 4 KiB RAM Merkle verification, `ClosedWorldInv`, and
  verified `Bisection.bisect` divergence localization.
* `Crucible.Engine.AutonomousWorld` — autonomous closed-world executable
  host+device simulator above guest CPU instruction execution with pluggable
  `GuestModel`, built-in `AutomatonGuest`, fail-closed `FaultBindingRule`
  routing & 7-step `FaultEngine` synthesis, hung-node scheduling exclusion,
  `ClosedWorldInv` preservation, and exact `ClosedWorld` replay equivalence.
* `Crucible.Crypto.StableHasher` — exact 4-lane SplitMix64 `StableHasher` and
  `MaterialHash` matching `crucible-determinism` and `crucible-engine`.
* `Crucible.Codec.Jcs` — RFC 8785 (JCS) integer-only canonical JSON serializer
  with UTF-16 code-unit key ordering (BMP + supplementary surrogate pairs) and
  `"CNP/1\0"` domain-separated BLAKE3 framing.
* `Crucible.Codec.Cbor` — deterministic CBOR encoder and strict minimal-length
  decoder preserving map insertion order for Crucible `ciborium` wire codecs.
* `Crucible.Codec.ContentEnvelope` — exact `CRUCOBJE` v1 binary content-envelope
  codec and `ContentId::for_bytes` (`"crucible.content-object.v1"`).
* `Crucible.Core.RngExec` — concrete bit-identical `keyed-blake3-v2`
  `DecisionRng` and `DecisionStream` refining `Crucible.Core.Rng.DecisionKey`.
* `Crucible.Ram.MerkleExec` — concrete bit-identical `PageDigest`, `leafDigest`,
  `emptyLeafDigest`, `innerDigest`, `Geometry`, `RegionTree`, `TopologyDigest`,
  and scoped `RamRootDigest`.
* `Crucible.Workload` — barrel module re-exporting the zero-dependency Lean 4
  User SDK (`Env`, `Guidance`, `Spec`, `NetQueue`, `Storage`, `Main`,
  `SpatialPacing`).
* `Crucible.Workload.HotForkGuidancePool` — persistent-rope `AnchorFormalTraceCache`
  (`v2` checkpoint/restore vs `v1` rope replay vs cold-genesis equivalence),
  `HotForkAnchorScore` priority eviction with protected `max_templates / 2` cliff
  tier, and action-conditioned `"best-first"` choice guidance ordering.
-/
