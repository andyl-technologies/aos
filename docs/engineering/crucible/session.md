# Session control plane

A session (`crates/crucible/crucible-session`) turns the pure execution model
([execution-model.md](execution-model.md)) and single scheduler
([scheduling.md](scheduling.md)) into a live, controllable run. The crate is
generic over `QuantumLoop` and contains zero QEMU or shared-memory code, so the
same actor runs identically over production QEMU, `SimDouble`, and test loops.

**Organizing invariant**: `SessionActor<L>` owns all mutable runtime state on
one task and services commands and execution one bounded scheduler quantum at a
time. Control applies only at quantum boundaries (never mid-quantum behind a
long-held mutex), and observers read a lock-free seqlock mirror without entering
the mailbox. Responsiveness is measured in quanta, never wall clock.

Authoritative modules under `crates/crucible/crucible-session/src/session/`:
`core.rs` (states, step modes, breakpoints, `SessionDriver`), `commands.rs`
(`SessionCommand`, `lifecycle_transition`), `engine.rs` + `engine/terminal.rs`
(`Engine<L>`), `actor.rs` + `actor/recoverability.rs` (`SessionActor<L>`),
`streams.rs` (`SessionEventLog`, `SessionStateTransitionBus`), `exploration.rs`
(`LiveSnapshot`, fork/resume, control replay), `debug_coordinator.rs`, and
`breakpoint_metadata.rs`.

## Lifecycle state machine

A session occupies one of four closed `EngineState` variants:

```text
               Start                 Continue / Step
  +--------+ ----------> +--------+ -------------> +---------+
  | Loaded |             | Paused |                | Running |
  +--------+             +--------+ <------------- +---------+
      |                      |   Pause / breakpoint /   |
      | Stop / ExhaustBudget |   step complete / Fork   | Stop / ExhaustBudget /
      v                      v                          v quiescence / verdict / crash
  +----------------------------------------------------------------+
  |                   Stopped { outcome }  (terminal)              |
  +----------------------------------------------------------------+
```

- **`PauseReason`**: `Instantiated` (`Start`, resumed/forked child),
  `UserRequested` (`Pause`, `Fork` while `Running`), `Breakpoint { id }`
  (`Suspend` breakpoint), `StepComplete { mode }`.
- **`Outcome`**: `Passed` (continuous quiescence when no step/breakpoints are
  active, or `Pass` verdict/breakpoint), `Failed { violations }`, `Timeout`
  (`ExhaustBudget`), `Crashed { detail }` (backend or autonomous actor error),
  `Stopped` (operator `Stop`).
- **Terminal entry (`Engine::enter_stopped`)**: Always prepares a terminal
  checkpoint on the live quiesced quantum loop, saves `terminal_savepoint` into
  the temporal graph, drops debugger attachment, and only then shuts down the
  quantum loop.

## Commands and transition model

Every interaction is a closed `SessionCommand` sent to the actor's `mpsc`
mailbox (`CommandReply<T>` oneshots are excluded from command equality/hashing;
`with_observation` optionally holds the actor until the caller consumes the
reply or drops it). Faults are scenario identity, never imperative session
commands.

`lifecycle_transition(LifecycleStateKind, SessionCommandKind)` is a pure total
`const fn` over all 21 command kinds:

| From \ command | `Start` | `Continue` | `Pause` | `Step*` | `Stop`/`ExhaustBudget` | set/rm bp | `CreateSavepoint` | `Fork` | `Query` | debugger |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `Loaded` | Paused | reject | reject | reject | Stopped | Loaded | reject | reject | Loaded | reject |
| `Running` | reject | reject | Paused | Running | Stopped | Running | Running | Paused | Running | Paused (`GuestIntrospection`: Running) |
| `Paused` | reject | Running | Paused | Running | Stopped | Paused | Paused | Paused | Paused | Paused |
| `Stopped` | reject | reject | reject | reject | reject | reject | reject | Stopped | Stopped | reject |

`QueryKind` reads `Snapshot`, `BreakpointFirings`, `State`, `EventLogLength`,
`SearchFrontier`, `ResolvedEffectTrace`, `ExecutionFingerprint { node }`, and
`DebugOperatorEndpoint`.

**Rejection & recoverability**: Inapplicable commands return a typed
`SessionError` with zero partial state mutation. `Acknowledge`-wrapped commands
(used by all control API calls), rejected debugger commands, and reverse steps
past available history keep the actor alive. Engine/scheduler failures,
event-log offset regressions/mismatches, breakpoint evaluation failures, and
reposition mismatches terminalize the actor as `Crashed`.

## Actor loop and step modes

In `SessionActor::run`:

- **`Loaded`/`Paused`**: Awaits the mailbox (no spin; 10 ms poll only for
  debugger run-control packets).
- **`Running`**: Services any pending debugger run-control packet -> `try_recv`
  at most one mailbox command (control always wins over stepping, so pause/stop
  is at most one quantum away) -> otherwise drives exactly one quantum via
  `QuantumLoop::drive_quantum`, validates event-log offsets, evaluates
  breakpoints, syncs reproduction log, checks continuous quiescence, publishes
  `LiveSnapshot` -> `tokio::task::yield_now()`.
- **`Stopped`**: Drains terminal-accepted commands (`Fork`, `Query`), or stays
  alive serving them until acknowledged `Stop` when
  `with_terminal_command_keepalive(true)` is enabled.

### Step modes

`Step { mode }` installs a one-shot `Suspend` breakpoint over a deterministic
stop condition and pauses with `PauseReason::StepComplete { mode }`:

| `StepMode` | Completes when |
| --- | --- |
| `Quantum` | After 1 quantum |
| `Event` | Quantum emits a resolved external event (`BackendInput`/`IoCompletion`/`NetworkDelivered`) |
| `Assertion` | Quantum emits `AssertionStateChanged` |
| `Timer` | Quantum emits a trigger firing with `predicate=timer` |
| `Duration(d)` | Authoritative global scheduler frontier reaches `start + d` |

Steps advance by bounded quanta and are interruptible by `Pause`/`Stop`.

## Boundary-deferred application

Commands arriving while `Running` execute only between quanta, so wall-clock
arrival time cannot perturb state. Steering commands are recorded in
`Engine::boundary_control_log` as `SessionControlLogEntry { sequence, command,
payload, frontier, quanta, event_log_sequence_before, result, scheduler_batch,
scheduler_control }`:

- Always logged: `Step`, `Stop`, `ExhaustBudget`.
- Logged once >= 1 quantum ran: `Continue`.
- Logged only while `Running`: `Pause`, `Fork`, `SetBreakpoint`,
  `RemoveBreakpoint`, `CreateSavepoint`, `Query`.

A `Query` while `Running` is admitted as `ControlOperationKind::Query` (resolved
within 1 quantum) and recorded with its scheduler batch for replay.

### Determinism and control replay

`Engine::control_replay_artifact` packages
`SessionControlReplayArtifact { initial_configuration, final_snapshot, control_log }`
(exposed as API reproduction context; see
[control-api.md](control-api.md#reproduction-context)).
`replay_control_replay_artifact` validates contiguous sequences, scheduler
batches, initial configuration, frontier, and event-log boundaries at every
replayed step, failing closed on any mismatch and verifying `final_snapshot`
equality.

## Breakpoints

`BreakpointSpec { predicate: Condition, disposition: Suspend | Trace | Action(Action), policy: OneShot | Repeatable }`
reuses the shared `Condition` vocabulary
([conditions-and-triggers.md](conditions-and-triggers.md)). `Engine::evaluate_breakpoints`
evaluates the checked event-log prefix after each quantum using data-only
`BreakpointHostMetadata` (no wall clock or live process reads) and fires on
false-to-true transitions:

- `Suspend`: `Running -> Paused(Breakpoint { id })`, clears active step.
- `Trace`: Records `BreakpointFiring` and keeps running.
- `Action`: Accepts only `Pass`, `Fail`, and `Group` of those
  (`UnsupportedBreakpointAction` otherwise).

`Suspend` and `Trace` breakpoints never alter configuration, schedule, or causal
event log.

## Save, resume, fork, and debugger commands

All realization delegates to `TemporalGraph`
([execution-graph.md](execution-graph.md)):

- **`CreateSavepoint`**: Calls `TemporalGraph::save_checkpoint` with boundary
  virtual time and any loop-captured execution closure (`SavepointInfo`).
- **`Start` / `Resume`**: Calls `TemporalGraph::resume` / `resume_checkpoint`,
  landing in `Paused(Instantiated)`.
- **`Fork`**: Records a branch via `TemporalGraph::fork` (empty delta from a
  checkpoint) and spawns an independent paused child actor (`SESSION_FORK_MAILBOX_CAPACITY = 8`).
  With `new_with_fork_loop_factory`, children run as leaf actors (no recursive
  fork spawning) to keep exploration trees bound to canonical replay. See
  [exploration.md](exploration.md#fork).
- **Debugger commands**: `AttachGdb`, `DebugGoto`, `DebugReverseStep`, and
  `DebugReverseContinue` are read-only and reposition over checkpoint + replay
  without entering the schedule. After reposition, mutating/forward commands
  fail with `DebugNonCanonicalBranchRequired` until `DebugForkNonCanonical`.
  `DebugCoordinator` manages roles (`Observe`, `Control`, `Mutate`, `Shell`,
  `Admin`) and the exclusive controller lease; see
  [time-travel-debugging.md](time-travel-debugging.md).

## Lock-free observation

### `LiveSnapshot`

`LiveSnapshot` (`.../session/exploration.rs`) is an `Arc`-shared seqlock of
atomics (`epoch`, `state_kind`, `outcome_kind`, `terminal_savepoint`,
`configuration`, `virtual_time_ticks`, `event_log_len`, `quanta_stepped`,
`control_acknowledgements`, `state_transition_sequence`). The actor bumps
`epoch` odd, `Release`-stores fields, then bumps even; readers retry until both
`Acquire` epoch loads match and are even. Published after every quantum and
command; answers `Status`, `State`, and `EventLogLength` without touching the
mailbox.

### Event-log stream

`SessionEventLog` retains appended entries under a short-lived mutex (never held
across a quantum) and fans out on a bounded `broadcast` channel:

1. `subscribe_with_replay_tail(cursor)` subscribes first, then replays retained
   entries in batches (`SESSION_EVENT_LOG_REPLAY_BATCH_SIZE`) up to tail before
   switching to live broadcast (suppressing duplicates).
2. Lagged subscribers recover via `resume_from_retained_log()` without
   back-pressuring the actor.
3. Debug truncation bumps a generation counter so streams adopt the new
   generation and rewind cursor. `snapshot_through(cursor)` builds attach
   snapshots without enqueuing a command.

`SessionStateTransitionBus` broadcasts `SessionStateTransitionFrame` separately
(`recv_latest` coalesces lag with a monotone sequence floor).
`ExplorationLifecycleDriver` polls `LiveSnapshot` for exploration `Pause`/
`Continue`/`Stop` acknowledgements; see
[exploration.md](exploration.md#lifecycle-control-for-exploration-drivers).

## Backends

The session drives `QuantumLoop`, which drives `SimulationBackend`
(`step_to`, `apply`, `snapshot`, `restore`, `now`, `fingerprint`, `shutdown`,
plus defaulted capabilities returning `BackendError::Unsupported`; `open_gdbstub`
never fakes an endpoint). Three backends satisfy this contract: production QEMU
(`crucible-qemu-host` via `crucible-daemon`), `SimDouble` (real shmem + codec,
synthetic guest), and `MockSimulationBackend` (tests). `gate:control-responsive`
runs entirely against `SimDouble` (`CONTROL_RESPONSIVE_REQUIRES_REAL_QEMU = false`).

## Constants

| Constant | Value | Meaning |
| --- | --- | --- |
| `SESSION_EVENT_LOG_BROADCAST_CAPACITY` | 1024 | Live event-log broadcast frames |
| `SESSION_EVENT_LOG_REPLAY_BATCH_SIZE` | 64 | Retained frames cloned per replay batch |
| `SESSION_STATE_BROADCAST_CAPACITY` | 256 | Live state-transition frames |
| `SESSION_FORK_MAILBOX_CAPACITY` | 8 | Mailbox of a forked or resumed child |
| `EXPLORATION_LIFECYCLE_RESPONSE_BOUND_QUANTA` | 1 | Exploration lifecycle acknowledgement bound |
| `EXPLORATION_LIFECYCLE_MAX_ACTOR_YIELDS` | 128 | Exploration acknowledgement polling budget |

Covered by `checks.crucible.phase5.session*` and
`crucible-session/tests/gate_control_responsive.rs` ([testing-and-gates.md](testing-and-gates.md)).
