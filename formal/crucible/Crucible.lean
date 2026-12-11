import Crucible.Core.Digest
import Crucible.Core.Machine
import Crucible.Core.Order
import Crucible.Core.Relation
import Crucible.Core.Rng
import Crucible.Core.Time
import Crucible.Core.Trace
import Crucible.Engine.Scheduler.Admission
import Crucible.Engine.Scheduler.Concurrent
import Crucible.Engine.Scheduler.HeldStop
import Crucible.Engine.Scheduler.Horizon
import Crucible.Engine.Scheduler.RunJournal
import Crucible.NodeContract
import Crucible.Programs
import Crucible.Protocol.Control
import Crucible.Protocol.Shmem
import Crucible.Protocol.SpscRing
import Crucible.Vm.RrBoundary
import Crucible.Workload
import Crucible.Workload.Env
import Crucible.Workload.Guidance
import Crucible.Workload.Main
import Crucible.Workload.NetQueue
import Crucible.Workload.SpatialPacing
import Crucible.Workload.Spec
import Crucible.Workload.Storage

/-!
# Crucible formal model

Lean 4 specification of Crucible's deterministic simulation core, universal
node contract (`WorldActivationBarrier`), host/plugin process boundary
(`NodeSlot` rendezvous, bounded SPSC ring, `ControlLifecycle`, QEMU 8-state
`RRCrucibleSimExecState` & fault-active mask), authoritative scheduler spine
(conservative horizon, concurrent host-worker confluence, sealed RUN admission,
fail-closed held-stop poisoning, and 8 MiB Run Journal sealing), trace coverage
policy, and nine-program privilege and license boundaries.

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
* `Crucible.Protocol.SpscRing` — bounded lock-free SPSC ring occupancy, exact
  FIFO preservation, and the `omitCapacityGuard` overwrite counterexample.
* `Crucible.Protocol.Control` — `ControlLifecycle` state machine, run-phase
  `ControlFrameDuringRun` separation, and weakened counterexample.
* `Crucible.Vm.RrBoundary` — exact 8-state `RRCrucibleSimExecState` machine,
  `qemu_crucible_fault_active_mask` conservativity, deadlock-free completion,
  and the `skipAbaGenCheck` counterexample.
* `Crucible.Engine.Scheduler.Horizon` — `ConservativeFloor` ceiling safety and
  `SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA = 1`.
* `Crucible.Engine.Scheduler.Concurrent` — `SchedulerConcurrentRunSet` parallel
  host-worker confluence (`host_worker_confluence`, `parallel_equals_serial`).
* `Crucible.Engine.Scheduler.Admission` — `PreparedRunAdmission` epoch/context
  replanning safety and semantic-horizon immutability.
* `Crucible.Engine.Scheduler.HeldStop` — `HeldHostStop` fail-closed poisoning.
* `Crucible.Engine.Scheduler.RunJournal` — `RunJournal` 8 MiB size-and-stop-only
  sealing invariance across checkpoint, pause, fork, wall-clock, and worker count.
* `Crucible.Programs` — nine-program architectural table and boundary theorems.
* `Crucible.Workload` — barrel module re-exporting the zero-dependency Lean 4
  User SDK (`Env`, `Guidance`, `Spec`, `NetQueue`, `Storage`, `Main`,
  `SpatialPacing`).
* `Crucible.Workload.Env` — canonical `WorldObs` types and
  `crucible.formal-oracle.v1` JSON wire codecs (`net_frame_observed`,
  `link_state_changed`, `disk_op_observed`, `node_lifecycle_observed`,
  `applied_fault_observed`, `guest_marker_observed`).
* `Crucible.Workload.Guidance` — Lean-guided exploration types, soft vs hard
  abstract-state deduplication policy, JSON wire encoders, and soundness/contrast
  theorems.
* `Crucible.Workload.Spec` — `WorkloadSpec` interface, `Violation` metadata,
  and generic invariant/replay preservation proofs.
* `Crucible.Workload.NetQueue` — proven `TokenBucket`, `PriorityQueue`,
  `InFlightWindow`, and `HandoverState` networking primitives with weakened
  counterexamples.
* `Crucible.Workload.Storage` — proven `DurableLog` crash-consistency and
  `fsync` durability primitives with weakened counterexample.
* `Crucible.Workload.Main` — drop-in `Crucible.Workload.serveMain` executable
  runtime for `serve` and `check-trace` with structured break-on-violation JSON.
* `Crucible.Workload.SpatialPacing` — pilot spatial-network packet pacing & QoS
  `WorkloadSpec` compiled into `spatial-pacing-oracle`.
-/
