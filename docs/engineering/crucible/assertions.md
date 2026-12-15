# Assertions and properties

Crucible checks runs using a closed five-quantifier temporal vocabulary folded
deterministically over the run's event log. The same `HostAssertionEvaluator`
fold runs online as entries append and offline over a retained log, so amended
or post-hoc properties grade historical logs identically. There is no in-runtime
exhaustive or symbolic model checker or LTL/CTL evaluator; out-of-process
`crucible.formal-oracle.v1` live trace oracles (`--formal-model`,
`--workload-oracle`) and offline differential checkers (`crucible-model
diff-run`, `crucible-model diff-campaign`) complement this closed property fold
(see [formal-model.md](formal-model.md) and [cli.md](cli.md#formal-oracle-flags)).

Authoritative sources: `crucible-engine/src/model/{plan_properties,guest_assertion,validation,toml}.rs`,
`crucible-engine/src/trigger/{assertions,evaluation,evidence,guest_assertion_declarations,guest_assertion_observation,conditions,conditions/host_oracle}.rs`,
and `crucible-daemon/src/vm_lifecycle/runtime.rs`. (Note:
`crucible_test_support::assertion` / `crucible-assert.v1` is a separate
test-only gate vocabulary.) See also [event-log.md](event-log.md),
[conditions-and-triggers.md](conditions-and-triggers.md), and
[guest-host-channel.md](guest-host-channel.md).

## Property vocabulary

`AssertionDef { id, message, property }` holds one of five closed `Property`
quantifiers (`PROPERTY_SCHEMA_VERSION = 2`, domain
`crucible.model.properties.v2`, `PropertyKind::ALL`):

| `PropertyKind` | Tag / TOML | Holds when | Fails when |
| --- | --- | --- | --- |
| `Always` | `0` / `always` | Predicate true at every evaluation point after genesis | First point where false (`NeverEvaluated` if empty log) |
| `Sometimes` | `1` / `sometimes` | Predicate true at least once (satisfied at first witness) | Run ends without a true point |
| `Eventually` | `2` / `eventually` | After first trigger at `t0`, property holds within `[t0, t0 + deadline]` (saturating) | Deadline passes or run ends open (`NeverTriggered` if trigger never holds) |
| `AfterQuiescence` | `3` / `after_quiescence` | Predicate true at single terminal evaluation (with terminal quiescence evidence) | False at terminal evaluation |
| `Reachable` | `4` / `reachable` | `Reachable`: true >= once; `Unreachable`: never true | `Reachable`: unreached with `on_unreached = Fail` (`Warn` warns); `Unreachable`: first true point |

`Condition` is a type alias for `Predicate`; properties and triggers share one
evaluator over checked event-log prefixes. Property validation rejects
trigger-only leaves (`After`, `Timer` -> `PropertyPredicateTriggerOnly`), while
triggers can consume `AssertionState` leaves (`Satisfied`/`Violated`) to close
the grading-to-steering loop.

### Predicate DSL

Bare TOML predicate strings parse to `Predicate::Named` and expand against the
`World` before validation and hashing (recursing through `AllOf`, `AnyOf`,
`Once`, `Not`; shared with triggers):

| DSL name | Expands to |
| --- | --- |
| `no_crashed_nodes` | `Not(AnyOf([NodeState{n, Crashed} for each VM node]))` (or always-true if no VMs) |
| `quiescent` | `Quiescent` |
| `node_alive:<n>` | `Not(NodeState{<n>, Crashed})` |
| `node_crashed:<n>` | `Once(NodeState{<n>, Crashed})` |

Unrecognized names remain `Named` and delegate to a host oracle.

## Validation, identity, and TOML

`Properties::from_assertions_for_world` sorts assertions canonically by `id`
(ties by canonical material) and rejects `PropertyDuplicateAssertionId`,
`PropertyPredicateUnknownNode`, `PropertyPredicateUnknownAssertion`,
`PropertyPredicateGuestMarkerRequiresWhiteBoxOptIn`,
`PropertyPredicateEmptyCompound`, `PropertyPredicateTriggerOnly`, and
`PropertyPredicateInvalidRegex`.

The bundle hash covers length-prefixed ids/messages, quantifier labels,
predicate material, `deadline_ticks`, and reachability expectations, and enters
`ScenarioDef` as `properties_ref`. `PropertyToml` uses `deny_unknown_fields`:
deadlines exist only as virtual-time `deadline_ticks` (wall-clock fields fail
parsing); `on_unreached` defaults to `warn`.

## Read-only views, host oracles, and guest markers

Predicates read a checked `ConditionEventLogPrefix`
([conditions-and-triggers.md](conditions-and-triggers.md#the-checked-log-prefix))
through `ObservedState` (`Copy` read-only slice of `ObservableEvent` and
`ObservedOrderingFact`). Raw scheduler entries, RNG draws, preemptions, worker
state, and wall clock are excluded, so assertions never perturb execution or
fingerprints.

- **Host-side assertions (black-box default)**: Built-in leaves evaluate
  directly over the prefix. `Named` and `GuestMarker` delegate to sealed
  `HostAssertionOracle`: `BlackBoxHostOracle` answers `false` for all delegated
  leaves; custom `HostAssertionPredicate`s require `LintedHostAssertionOracle`
  proven clean by `lint_host_assertion_harness_source` (banning clocks, RNG,
  hash maps/sets, env/fs/net/threads, interior mutability, and `unsafe`).
- **Guest-side marker assertions (opt-in white-box)**: `AssertionDef::guest_{always,sometimes,reachable,unreachable}`
  and `with_guest_assertion_catalog` pre-seed guest marker states keyed by id.
  Markers arrive as icount-stamped `GuestAssertionMarker { id, message, kind,
  condition, must_hit, details, location }`. Nodes without
  `WhiteBoxPolicy::Enabled` are ignored; message/kind mismatches violate;
  `Always(false)` and `Unreachable(true)` violate immediately; at finalization
  untouched `Always`/`Unreachable` pass, unsatisfied `Sometimes` violates, and
  unreached `Reachable` yields `NeverReachedFail` (when `must_hit`) or
  `NeverReachedWarn`.

## Evaluation timing, lifecycle, and verdicts

`HostAssertionEvaluator` streams `observe_prefix(&prefix, &mut oracle)` at each
log boundary and `finalize_prefix(&terminal_prefix, &mut oracle)` once at run
end:

- **Synthetic deadline points**: Before observing a new prefix, pending
  `Eventually` deadlines strictly between the previous and new prefix times
  evaluate at synthetic `AssertionDeadline` points in deadline order.
- **Deterministic order & caching**: Host and guest states merge in stable-id
  order; a point-local `BTreeMap` leaf cache resolves each leaf once per point;
  `Once` latches persist across prefixes.
- **Checkpointing**: `HostAssertionEvaluatorCheckpoint` serializes under
  `crucible.host-assertion-continuation.v2\0` (256 MiB cap); `restore_into`
  rejects mismatched assertion ids or prefixes.

Lifecycle transitions: `Declared -> Passing -> Satisfied | Violated`, with
`Eventually` moving `Passing -> Failing -> Satisfied | Violated`. Distinct
terminal `HostAssertionOutcomeKind` values — `Passed`, `Satisfied`, `Warning`,
`NeverEvaluated`, `NeverTriggered`, `NeverReachedWarn` (non-failing) vs
`Violated`, `NeverReachedFail` (failing) — are never conflated. `finalize_prefix`
produces `HostAssertionReport` with sorted outcomes, `HostAssertionViolation`
records (attributed to exact predicate evidence `event_kind`, `at_icount`,
`at_virtual_time`, `node`, `detail`, and `reproduction_artifact`), proximity
records, and `AssertionRunVerdict`.

### Violation reproduction

`check_assertion_violation_reproduction` binds replayed logs via
`AssertionViolationArtifactReplay::from_artifact` (unforgeable constructor),
re-runs the reduction oracle, re-grades recorded and replayed logs, rebinds
violation artifact links on equality, and emits an `AssertionViolationDivergence`
+ `AssertionViolationBisectionRequest` for `gate:divergence-bisect` on mismatch.

## Online evaluation

In `crucible-daemon/src/vm_lifecycle/runtime.rs`, each scheduler boundary runs
`evaluator.observe_prefix` -> appends `Satisfied`/`Violated` outcomes as
`assertion_state_changed` entries -> evaluates the trigger graph over the
extended prefix -> repeats until quiescence. Offline checking
(`OfflineAssertionChecker::check_run` / `check_run_with_oracle` over
`RecordedAssertionLog::from_segments`) drives the exact same
`HostAssertionEvaluator` with identical segment `EventLogOffset`s, guaranteeing
online == offline for identical `(log, properties)` and supporting post-hoc
re-grading with amended properties.

## Assertion-proximity gradient

Steering-only `u128` distance-to-satisfaction (`HostAssertionReport::proximities`)
is emitted for violated `Sometimes`, triggered-and-violated `Eventually`, and
unreached `Reachable` properties (never affecting outcomes, verdicts, or
fingerprints):

- `MemoryPredicate`: threshold gap (`Eq`: abs diff; `Lt`/`Gt`: gap + 1;
  `Le`/`Ge`: gap; `Ne`: 0/1; unresolved/unsampled -> `u128::MAX`).
- `AllOf`: saturating sum; `AnyOf`: min (1 if empty); `Once`: 0 once latched
  else child; all other leaves and `Not`: 0 if true else `1`.

Minimum distance across all checked prefixes (including deadline points; ties by
earlier time then offset) is recorded as observational `assertion_proximity`
entries; see [event-log.md](event-log.md#assertion-proximity-projection).

## Formal trace export

`ExternalFormalTraceExporter::export_event_log` validates a dense, hash-valid
entry slice and emits deterministic UTF-8 (`format=crucible.external-formal-trace.v1`,
previous prefix hash, count, and per-entry sequence, ticks, class, hash, and
typed payload) plus its BLAKE3 `content_hash` for external formal checkers. For
live out-of-process checking and offline tape/campaign verification against the
Lean 4 specification, see the `crucible.formal-oracle.v1` protocol (`--formal-model`,
`--workload-oracle`) and `crucible-model diff-run` / `diff-campaign` in
[formal-model.md](formal-model.md).

**Determinism & black-box guarantee**: Properties enter `ScenarioDef` via
`properties_ref`, but evaluation is read-only and guest markers are
observational, so adding/removing/amending properties leaves schedules and
execution fingerprints byte-identical. Covered by
`checks.crucible.phase4.{propertyVocabulary,propertyConfiguration,propertyFingerprintNeutrality,observedStateMaterialization,hostSideAssertions,guestMarkerAssertions,offlineAssertionChecker,assertionLogFold,assertionEvaluationTiming,assertionEvaluationOrder,assertionLifecycle,assertionDeterminismNonPerturbation,assertionViolationRecords,assertionViolationReproduction,assertionProximityGradient,formalTraceExport}`.
