# Conditions, triggers, and fault injection

A scenario's `Plan` combines two distinct parts: an **event graph** (`EventGraph`,
non-fault control flow binding optional trigger conditions to actions and firing
policies) and a **fault signal plan** (`FaultSignalPlan`, signal-driven fault
bindings applied at deterministic adapter opportunities). Conditions use one
shared `Predicate` vocabulary (`pub type Condition = Predicate`) consumed by
both assertions ([assertions.md](assertions.md)) and triggers.

Authoritative sources: `crucible-engine/src/model/plan_properties.rs` (`Plan`,
`Predicate`), `crucible-engine/src/trigger/` (`EventGraph`, `EventGraphState`,
`evaluate_condition`, `ConditionEventLogPrefix`, deadlines),
`crucible-engine/src/scheduler/{control_state,event_codec,single_scheduler_state}.rs`,
`crucible-daemon/src/vm_lifecycle/runtime.rs`, `crucible-device/src/fault.rs`,
and `crucible-qemu-host/src/{fault_action_sink,production_fault_sink}.rs`. See
also [fault-model/README.md](fault-model/README.md),
[event-log.md](event-log.md), and the [scenario reference](../../users/crucible/reference.md).

## Core invariants

- **One graph, one predicate type, one evaluator**: `EventGraphState` is the
  sole producer of `EventFiring` values; `apply_trigger_firings` is the sole
  applier. Both assertions and triggers execute the single sealed
  `evaluate_condition`.
- **Black-box first**: Every leaf except `GuestMarker` derives from host-side
  observation of unmodified guests (`BlackBoxObservationKind`: `NetworkTraffic`,
  `DiskOrNinePIo`, `ConsoleSerialOutput`, `ArchitecturalStateSample`,
  `RunOutcome`, `CrashOrHangDetection`, `BasicBlockCoverage`). Removing all
  `GuestMarker` leaves leaves a valid graph.
- **Pure log function, not `Decision`s**: Trigger firings and applied actions
  are causal event-log entries derived purely from the checked log prefix —
  never schedule `Decision`s, so exploration branches only on genuine choices.
- **Plan identity**: `Plan` hashes (`crucible.model.plan.v6`) events in declared
  order (evaluation and application order) plus `FaultSignalPlan` id, always
  validated against `World` and `Properties`. No `Action` mutates faults.

## The shared condition vocabulary

| Variant | True at evaluation point `t` when |
| --- | --- |
| `At { at }` | `t == at` |
| `After { duration, of }` | event `of` last fired at `f` and `f + duration == t` (checked add) |
| `Timer { name }` | armed fire time of timer `name` equals `t` |
| `NetworkMatch { link, predicate }` | `NetworkDelivered` at `t` matches `FramePredicate` (`Any`, `Exact`, `Contains`, `Prefix`) on `link` (or any) |
| `ConsoleMatch { node, regex }` | `regex::bytes::Regex` match over `node`'s cumulative console stream ends inside bytes added at `t` |
| `CoveragePoint { node, point }` | first-ever `CoverageBlock` at `t` on `node` with `guest_pc <= addr < guest_pc + block_len` |
| `MemoryPredicate { node, place, cmp, value }` | `MemorySample` at `t` for resolved place satisfies unsigned `cmp` (`U8`..`U64`, `Eq`/`Ne`/`Lt`/`Le`/`Gt`/`Ge`) |
| `IoPattern { node, kind }` | `IoCompletion` at `t` on `node` matches `kind` (`Any`, `BlockRead`, `BlockWrite`, `Fsync`, `NineP`, `Network`) |
| `NodeState { node, state }` | `NodeState` at `t` reports `Started`, `Crashed`, `Hung`, or `Exited` |
| `AssertionState { name, state }` | `AssertionStateChanged` at `t` reports `Satisfied` or `Violated` |
| `Quiescent` | authoritative `SchedulerQuiescence` evidence is present with zero blockers |
| `Named { name, nodes }` | answered by `ConditionLeafOracle` (false in production for unrecognized names) |
| `GuestMarker { marker }` | `GuestMarker` / `GuestSemanticMarker` at `t` on a `WhiteBoxPolicy::Enabled` node (never `GuestAssertionMarker`) |
| `AllOf`, `AnyOf`, `Once`, `Not` | non-short-circuiting combinators; `Once` latches by inner predicate value; empty `AllOf`/`AnyOf` rejected |

**Pulse semantics**: All observational and time leaves are exact point matches
(`event.at() == t`), not "at or after". Wrap edges in `Once` to latch them.
`AllOf`/`AnyOf` evaluate all children without short-circuiting so nested `Once`
latches fire on first occurrence. `CodePoint::Symbol` and
`MemPlace::{VirtualAddress,Symbol}` resolve only via host-supplied tables
(unresolved -> false, never an ad-hoc guest walk). `GuestMarker` requires at
least one white-box-enabled node (`GuestMarkerWithoutWhiteBoxOptIn`).

### Named predicates and the DSL

Bare string predicates in TOML parse to `Predicate::Named` and expand against
the world before validation (`resolve_event_graph_dsl_for_world`) using the
shared table in [assertions.md](assertions.md#predicate-dsl). Unrecognized names
remain `Named` and evaluate false under the production trigger oracle.

## Deterministic evaluation

### The checked log prefix

`ConditionEventLogPrefix` validates scheduler event-log entries fail-closed,
rejecting `EmptyEventLogPrefix`, `NonPrefixEventLogSequence`,
`InvalidEventLogEntryHash`, `OutOfOrderEventLogEntry`, `FutureEventLogEntry`,
`InvalidBlackBoxObservationClass` (must be `Observational`), and
`InvalidBlackBoxObservationStamp`. Polled backend observations normalize their
log boundary (`normalize_backend_poll_boundary`) while preserving physical
icount in payload. RNG draws, host worker state, and wall clock are never
exposed.

Evaluation points (`EventEvaluationPoint`) derive from the prefix's last entry:
`Genesis` (trigger-less entrypoints fire here only), `EventBoundary`,
`QuantumBoundary`, `RendezvousBoundary`, or synthetic `AssertionDeadline`.

### Production settlement order

`crucible-daemon/src/vm_lifecycle/runtime.rs` runs:

1. `settle_genesis_entrypoints`: evaluates trigger-less events at genesis before
   initial node-state observations.
2. `settle_trigger_graph` (up to `MAX_TRIGGER_SETTLE_BATCHES = 1024`; overflow
   is `BoundaryViolation`): recompute and install trigger wakeup/activation
   deadlines -> observe prefix with assertion evaluator and append
   `AssertionStateChanged` -> evaluate event graph at frontier -> stop if
   nothing fired and no assertion changed -> apply firings atomically, then
   queued topology changes.

`apply_trigger_firings` rejects firings whose evaluation point, log offset, or
armed-timer map disagrees with current scheduler state.

### Time-leaf deadlines

`EventGraphState` projects two deadlines from durable state (recomputed on
restore, never trusted from cache):

- `next_evaluation_deadline`: next exact time transition of any unconsumed
  event, including falling edges `t + 1` so repeatable events see `false`
  between pulses and `Not` can fire.
- `next_activation_deadline`: next time the complete condition **can** be true
  (ignoring pure bookkeeping edges so `AllOf([At(t), Quiescent])` still sees
  quiescence at `t`).

`set_trigger_wakeup` caps all live nodes to this pair (requiring strictly after
frontier and not passed by any live node). When a leading node reports an
observation ahead of the shared frontier, `evaluate_event_graph_at_frontier`
skips triggers containing time leaves (`requires_global_time`) without consuming
or latching them.

## Events, actions, and verdict composition

Each `Event { id, trigger, action, policy }` fires in declared order: `Once`
(default) fires once and is consumed; `Repeatable` fires on each false/unknown
-> true edge (entrypoints cannot be `Repeatable`). `EventGraphState` checkpoints
as `crucible.event-graph-state.v2\0` (LE counts capped at `1 << 20` for
`consumed_once`, `previous_truth`, `last_firing`, `once_latches`; fail-closed on
duplicates, bad UTF-8, or trailing bytes).

| Action | Effect in `TriggerActionState` |
| --- | --- |
| `ArmTimer { name, after }` / `CancelTimer` | Set `armed_timers[name] = at + after` (overflow -> `BoundaryViolation`) / remove |
| `StartNode` / `StopNode` | Set `node_states[node]` to `Started` / `Exited` (pre-baked static participants only; never changes topology/RNG/bake set) |
| `CreateSavepoint` / `Fork` | Append `TriggerLabelRecord` to `savepoints` / `forks` |
| `Pass` / `Fail { reason }` | Record terminal verdict (first `Fail` is sticky) and set `termination_requested` |
| `Log { level, message }` | Emit observational `trigger.log` diagnostic |
| `Group(actions)` | Flatten recursively and apply atomically at the firing virtual time |

`apply_trigger_firings` appends causal `trigger_fired` and
`trigger_action_applied` entries (folded back into `ConditionEventLogPrefix` so
offline replay reconstructs `After` and `Timer` state).

**Verdict composition**: `compose_run_verdict` combines sorted assertion
failures with any trigger `Fail`. A violated assertion always fails the run even
if `Pass` fired; the first `Fail` is sticky; `compose_run_verdict_from_event_log`
recomputes the identical verdict offline after checking entry hashes.

## Validation and serialization

All `EventGraph` constructors validate deterministically in fixed order:
duplicate ids / repeatable entrypoints -> unknown event/timer/assertion/node/link
references, empty compounds, invalid regex, `GuestMarker` without white-box
opt-in -> unbaked/undeclared `StartNode`/`StopNode` targets -> DFS cycle
detection over hard dependencies of `Once` events (`Repeatable` loops allowed)
-> fixpoint reachability (`UnreachableEvent`).

Plans serialize identically in TOML (`[[plan.event]]`, exact `*_ticks`, hex
frames) and compact binary (`crucible.plan.v6\0`, `crucible.predicate.v2\0` with
1-byte tags `0..=16`, `crucible.action.v2\0`), both decoding through world
validation and id verification and rejecting unknown tags or trailing bytes.

## The fault plan and deterministic injection

`Plan::fault_signals` (`fault_model = "signal_bindings_v2"`,
`fault_signal_semantic_version = 2`) drives three closed `EffectKind` adapters:
`Network` (31 kinds), `Storage` (20 kinds), and `Node` (20 kinds); see
[fault-model/effects-and-taxonomy.md](fault-model/effects-and-taxonomy.md).

- **Exact math & seeded draws**: Zero floats on fault paths.
  `crucible_device::fault::Probability` fires iff `draw % denom < num`.
  Device/link cores use `DeviceRng` (name-hash-forked `DecisionStream`, cursor
  checkpointed). Signal-runtime stochastic nodes are stateless keyed digests
  (`keyed_u64` over scenario seed, node, consumer, opportunity; see
  [fault-model/README.md](fault-model/README.md#invariants)).
- **Host-owned effects at RESOLVE**: `crucible-device` perturbs delivery ticks
  and payloads in fixed draw order: base latency (sub-floor faults clamped to
  `MIN_LINK_LATENCY`; see [scheduling.md](scheduling.md#link-latency-floor)) ->
  bandwidth serialization -> jitter -> reorder -> loss -> duplicate -> corrupt.
- **Node effects at exact icount**: Patched QEMU receives `FaultCommandHeaderV1`
  over the shmem fault ring (`target_icount == authorization_ceiling_icount ==
  current tick`, bound to binding/opportunity/precondition/payload hashes;
  `PastBoundary` rejects drift). Commits are two-phase (`PREPARE_ONLY` checks
  before-state digest -> mutating commit records `CommittedQemuActionEvidence`).
  `ProductionFaultActionSink` prepares the whole batch, commits live QEMU first,
  then commits the infallible host ledger; ambiguous QEMU visibility is terminal.
- **Icount-stamped injection**: Frames carry `delivery_icount` in band; see
  [shmem-abi.md](shmem-abi.md#frameentry-and-deliverability).

## Verification

Covered by `checks.crucible.phase4.{sharedConditionVocabulary,timeConditionLeaves,triggerRelativeTimers,observableConditionLeaves,coverageConditionLeaf,memoryConditionLeaf,assertionQuiescenceLeaves,guestMarkerLeaf,compoundConditionCombinators,deterministicConditionEvaluation,eventGraphControlFlow,triggerFiringCausalLog,triggerActionApplication,triggerNodeScheduling,triggerGraphValidator,eventGraphSerialization,triggerPlanLowering,triggerVerdictComposition,blackBoxFirstGuarantee,gates.replayOracle}` and `phase1.{layer1Injection,icountStampedInjection}`.
