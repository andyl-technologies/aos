# Scheduling

The scheduler (`SingleScheduler` in `crates/crucible/crucible-engine/src/scheduler/`)
is the sole timing and cross-node ordering authority in a Crucible run. Every
frame delivery, I/O completion, control operation, topology change, and
explorer-supplied preemption passes through it; ordering is a pure function of
virtual time and stable identities, never wall clock or host thread scheduling.

See [virtual-time.md](virtual-time.md) for tick units, [shmem-abi.md](shmem-abi.md)
for the ceiling/futex handoff, [event-log.md](event-log.md) for log encoding,
and the [glossary](glossary.md) for shared terms.

## Core commitments and ownership

1. **One scheduler**: Exactly one `SingleScheduler` owns all clocks, effective
   topology, pending `ScheduledEvent`s, per-pair `EventSequenceState`, decision
   RNG cursor, queued topology/preemption requests, control inbox, and event-log
   prefix. Control applies only between quanta.
2. **Conservative PDES (Chandy-Misra-Bryant)**: Nodes advance only where no peer
   can still deliver an earlier event. No speculative rollback (Time Warp).
3. **Hybrid exact + conservative horizon**:
   `horizon(n) = min(next_exact_local_event(n), vt(n) + lookahead(n))`. Host-computed
   timers and device completions need zero conservative slack; only guest-to-guest
   network traffic pays lookahead.
4. **Rendezvous frequency != ordering exactness**: Events always deliver at
   their exact delivery tick. Changing the rendezvous interval changes only
   quantum count, never instruction-visible order.

`crucible-session` drives the scheduler exclusively through `QuantumLoop` /
`ConcurrentQuantumLoop` (`BackendQuantumLoop` wraps `SingleScheduler` +
`SimulationBackend`; `SchedulerActor` provides a message-only handle that drains
all queued control messages before any `drive_quantum`). No lock spans a RUN:
planning happens inside a `SchedulerCriticalSection`, which drops before
`advance_node_after_yield` (`BoundaryViolation` / `LockHeldAcrossAdvance` if
violated).

## Scheduler graph, lookahead, and horizon

Participants are `SchedulerNodeId { node: NodeId, kind: Vm | Disk | NineP | Network | ControlPlane }`
(total `Ord`). Activity states are `Runnable`, `Idle` (treated as `Runnable`
while any vCPU is unhalted or has pending input), `Halted` (`+inf` horizon), and
`Done` (terminal).

### Lookahead and exact local events

`SchedulerLookaheadGraph` (sorted, deduplicated directed edges; no self-loops)
computes:

```text
lookahead(n) = min { edge.minimum_latency : edge.to == n, edge.from != n }
             = NetworkLookahead::Infinite  (when no inbound edge exists)
```

Symmetric world links yield two directed edges with `latency - jitter`. Nodes
with no inbound edges run independently up to exact local events and time limits.

`ExactLocalEvent` captures host-predictable wakeups — `TimerDeadline`,
`IoCompletion`, `SignalFaultEvaluation`, `TriggerEvaluation`, `NoArmedTimer`
(ties broken in that rank order, then sub-node name; guest-to-guest
`BackendInput` is excluded). Before every PICK, `refresh_device_horizons` folds
in-flight device completion heads, per-vCPU deadlines, signal-fault wakeups, and
trigger wakeups. Device horizons bound execution only; actual delivery happens
solely in RESOLVE.

### Counter projection and conservative guard

Projecting virtual time to a node counter preserves exact ticks
(`ExactCeil` for exact local events; `ConservativeFloor` for network,
rendezvous, time-limit, dependency, and pending-input caps). A positive
conservative window with no representable counter boundary fails loudly rather
than issuing a zero-progress RUN, and `advance_plan_draft` rejects any target
overshooting any cap (`BoundaryViolation`).

`authorize_conservative_advance` guards every runnable advance: targets before
`current_time` fail as rollback, earliest unresolved cross-node `BackendInput`
dependencies cap the target, and any dependency already due at or before
`current_time` fails loudly.

### PICK and effective horizon

PICK computes `effective_horizon(node)` (`+inf` for `Halted`/`Done`; exact idle
wake capped by time limit/rendezvous for `Idle`; full advance window for
`Runnable`), sorts finite strictly-forward candidates by
`(target_time, node, key_vt, index)`, and skips unrepresentable candidates only
in favor of a representable peer at the exact same minimum target. Idle nodes
with no wake still advance to pending topology activations.

Nodes stopped by exact timer/I/O quiescence park `Idle` (unless further device
completions remain owed). Nodes stopped by the moving network cap stay
`Runnable` so they never freeze waiting for a non-existent wake.

## The quantum

Each quantum executes five phases in `drive_authoritative_quantum`:

```text
QuantumRequest { configuration, control }
  |  require configuration == frontier; refresh_device_horizons;
  |  admit_control_at_boundary; drain_control_events; apply_topology_changes_at_boundary
  v
PICK     pick_global_minimum_horizon_node (none -> control-only or advance_inactive_clock)
  v
RUN      SchedulerCriticalSection: plan, RR subdivision, publish ONE ceiling + optional preemption
         advance_node_after_yield (no lock held)
  v
RESOLVE  resolve_due_scheduled_events + resolve_device_completions -> merge_node_deliveries
  v
EMIT     emit_quantum_decisions -> emit_quantum_event_log (canonical, content-addressed)
  v
STEP     try_step per decision; update frontier, quanta += 1, yield_to_control_inbox
  v
QuantumOutcome
```

The **frontier** is the minimum virtual time over non-terminal nodes. A RUN
publishes exactly one `SchedulerRunCeilingPublication` (`max_advance_icount`),
never recomputed mid-RUN; reached counters must stay in
`[before, max_advance_icount]`. On QEMU (`crucible-qemu-host/src/quantum.rs`),
`start_quantum` clamps to the earliest pending inbound delivery and calls
`NodeSlot::publish_scheduler_inbox_and_advance` (validate -> write inbox ->
publish ceiling -> futex wake) so the woken plugin always sees a consistent
`(ceiling, pending-inputs)` snapshot.

## Event ordering

Every resolved event carries a total-order `ScheduledEventKey`:

```text
(virtual_time, consumer node_id, producer node_id, sequence)
```

`virtual_time` is delivery time (never emit time); `sequence` is a monotonic
per-`(producer, consumer)` counter stored in `EventSequenceState` (overflow
fails). Control events use `control-plane` (`ControlPlane`) as both producer and
consumer at the current frontier. Payload classes are `BackendInput`
(`FrameDelivery`), `IoCompletion` (`delivery_tick == key.virtual_time`), and
`Control`. No ordering path uses `HashMap`, `HashSet`, or randomized hashers
(`checks.crucible.phase3.schedulerOrderingLint`).

### RESOLVE, late delivery, and EMIT/STEP

`resolve_due_scheduled_events` drains all events for the advanced node with
`delivery_time == advanced_to` in canonical key order, merges device completions
via `merge_node_deliveries`, and fails loudly (`BoundaryViolation`, "late
scheduled event") if any event's delivery time is behind `advanced_to`.
Probabilistic link/device draws come solely from name-hash-forked seeded streams
recorded as `Decision::RngDraw`.

`emit_quantum_decisions` records `Decision::DeliveryOrder`, network/device
decisions, and explorer `Decision::Preemption` stably sorted by time.
`emit_quantum_event_log` appends resolved happenings, black-box observations,
decisions, and a `Quantum` boundary. STEP folds decisions via `try_step` and
commits control/preemption applications only on success.

## Idle fast-forward, quiescence, and liveness

`effective_clocks` projects an `Idle` node's peer-facing clock to its finite
`idle_wake_target` (min of exact local event, pending input, and native
boundary). PICK jumps an idle node directly to its clamped wake in one RUN with
zero wall-clock cost and no added schedule decisions. On QEMU, the plugin runs
the matching `compute_idle_wake_plan` (tie order: device, timer, inbound,
ceiling).

`SingleScheduler::quiescence` computes quiescence solely from scheduler state
(never host timeouts), reporting canonical blockers: `PendingControl`,
`PendingPreemption`, `PendingTopologyChange`, `PendingEvent`,
`DeviceCompletionInFlight`, `RunnableNode`,
`ActiveVcpu`/`PendingVcpuTimer`/`PendingVcpuInput`, `PendingExactLocalEvent`,
and `PendingGlobalEvaluation`. `check_scheduler_liveness` terminates on
`Quiescent` or `TimeLimitReached`, failing loudly on `Deadlock`, `Livelock`,
`LockHeldAcrossAdvance`, or `EmptyScenario`. Progress is guaranteed because the
minimum-clock live node has strictly positive lookahead (from the link-latency
floor) and no peer behind it.

## Rendezvous and topology changes

`SchedulerRendezvous` (`disabled()` or `every(I)` with `I > 0`) computes a
global cap from the frontier: `(floor(frontier / I) + 1) * I`.
`shared_rendezvous_cap` takes the min of that cap, the earliest pending topology
activation, and runtime branch/stop caps. Rendezvous-only quanta append no
decisions and do not advance RNG cursors. Allowed `SchedulerRendezvousPurpose`
values are `AssertionDrain`, `TriggerEvaluation`, `TopologySwap`, and
`SnapshotControl` (never event delivery); a `SchedulerRendezvousRecord` requires
zero skew across all non-terminal nodes.

### Topology changes and send authorization

`SchedulerTopologyChange` (`ReplaceEffectiveEdges`, `RemoveEffectiveEdges` /
partition, `RestoreEffectiveEdges` / heal, `UpdateEffectiveEdges`) queues at the
scheduler (`TopologyActivationInPast` if behind frontier), ordered by
`(sequence, trigger, activation_time)`. Changes apply only at quantum boundaries
before PICK, recomputing `NetworkLookahead` and bumping the topology epoch.
Timed changes contribute to `shared_rendezvous_cap` and apply atomically at a
`TopologySwap` rendezvous once every non-terminal node reaches `activation_time`
(overshoot is a `BoundaryViolation`).

`SchedulerSendAuthorizer::authorize_cross_node_send` rejects sends while any
topology change is pending or when no effective edge exists.
`schedule_link_latency_recompute` consumes `NetLink`'s one-shot recompute flag
to queue `LatencyChange` updates (jitter/reorder/bandwidth add >= 0 delay and
never lower the scalar minimum).

## Link-latency floor

Every guest-to-guest link requires strictly positive latency:
`MIN_LINK_LATENCY = 1 ns = 1,000 ticks` (`crucible-engine/src/model.rs`),
included in canonical World identity (`min_link_latency_ticks`).

- **Declared values** below the floor (or `latency - jitter` below the floor)
  are rejected at construction/lowering (`WorldLinkLatencyBelowFloor`,
  `WorldLinkJitterBelowLatencyFloor`, `DeviceError::LinkLatencyBelowFloor`),
  never silently clamped.
- **Latency-reducing faults** on an existing link are clamped to the floor by
  `NetLink` so a fault cannot collapse lookahead to zero or break liveness.

## Host concurrency

`SingleScheduler::concurrent_run_set` identifies nodes that can execute on host
threads in parallel without altering order: if the canonical first PICK
candidate is not at the common frontier, only that node runs; otherwise every
candidate sharing the minimum target and starting at the common frontier runs in
parallel. Host worker count never enters semantic selection.
`BackendQuantumLoop` (`ConcurrentQuantumLoop`) publishes ceilings before
dispatch, runs nodes concurrently, and commits completions through RESOLVE,
EMIT, and STEP serially in canonical order, yielding identical frontiers,
configurations, and event-log hashes as single-worker execution.

## Control, multi-vCPU nodes, and preemption

- **Control responsiveness**: `ControlOperation` (`Pause`, `Resume`, `Step`,
  `Snapshot`, `Fork`, `Query`) applies at quantum boundaries within
  `SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA = 1` (enforced by
  `drain_control_events`; feeds `gate:control-responsive`).
- **Multi-vCPU round-robin**: Multi-vCPU nodes run single-threaded TCG under
  `-accel sim,thread=single` with deterministic `-icount ...,rr_switch_quantum=N`
  (default `DEFAULT_RR_SWITCH_QUANTUM = 4096`; see
  [qemu-integration.md](qemu-integration.md#multi-vcpu-launch)). No per-vCPU
  slots exist in shmem; `scheduler_rr_run_subdivision` partitions
  `[current_icount, max_advance_icount)` into deterministic ascending
  `vcpu = (cursor / quantum) % vcpu_count` slices matching the plugin's
  `RoundRobinRunState`. A node is idle only when all vCPUs in `0..N` are halted,
  timer-free, and input-free; its wake is the min per-vCPU deadline.
- **Explorer preemption**: Default round-robin switches emit no schedule
  entries. Explorer-supplied `PreemptionDecision` (`VcpuSwitch` or
  `InterruptAt`) is admitted at most once per node per RUN inside
  `[current, horizon]` (never clamped or deferred), recorded as
  `Decision::Preemption`, and blocks quiescence until applied.

## Verification

Focused Rust suites live in `crates/crucible/crucible-engine/tests/scheduler_*.rs`
and `gate_scheduler_liveness.rs`, wired under `checks.crucible.phase3`
(`schedulerActor`, `schedulerLookahead`, `schedulerConservativePdes`,
`schedulerHorizon`, `schedulerExactLocalEvent`, `schedulerRendezvous`,
`schedulerEventOrder`, `schedulerOrderingLint`, `schedulerLinkLatencyFloor`,
`schedulerQuiescence`, `gates.schedulerLiveness`, `schedulerQuantumLoop`,
`schedulerRunCeiling`, `schedulerIdleFastForward`, `schedulerResolve`,
`schedulerEmitStep`, `schedulerTopologyChange`, `schedulerConcurrency`,
`schedulerControlResponsive`, `schedulerRrSubdivision`,
`schedulerAllVcpusIdle`, `schedulerPreemptionResolve`). See
[testing-and-gates.md](testing-and-gates.md).
