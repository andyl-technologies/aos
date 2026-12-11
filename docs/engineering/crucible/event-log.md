# Event log

Every Crucible run produces exactly **one** densely sequenced, content-addressed
stream of typed entries (`crates/crucible/crucible-engine/src/scheduler/event_log.rs`,
`event_codec.rs`, `event_catalog.rs`, `tracing_bridge.rs`). There is no separate
determinism trace, assertion log, debug log, or coverage stream; every consumer
reads a deterministic projection of this single log.

See [scheduling.md](scheduling.md), [assertions.md](assertions.md),
[conditions-and-triggers.md](conditions-and-triggers.md),
[execution-graph.md](execution-graph.md), and [determinism.md](determinism.md).

## Entry schema and invariants

`SchedulerEventLogEntry` holds private fields accessed via getters and verified
by `has_valid_content_hash()` and `class_matches_catalog()`:

- **`sequence: u64`**: Gap-free append-order cursor shared by causal and
  observational entries (session streaming cursor; never compared raw across
  runs because observational interleaving can differ).
- **`at: EventLogTime`**: `virtual_time: VirtualTime` plus
  `EventLogTickStamp { node: Option<NodeId>, tick: SimInstant, retired: Option<Icount> }`.
  Resolved `backend_input` entries must carry `EventSource::Node` matching the
  stamped node and the exact pre-rebase raw retired-instruction count (decoded
  fail-closed).
- **`source: EventSource`** (closed, derived from payload): `Scenario { event }`,
  `Engine`, `Node { node }`, `Guest { node }`, or `Command { command_id }`
  (correlates scheduled control ops without altering class).
- **`level: EventLevel`** (`Trace`, `Debug`, `Info`, `Warn`, `Error`): display
  verbosity only, independent of determinism class.
- **`class: SchedulerEventLogClass`** (`Causal` | `Observational`): fixed per
  kind in the versioned catalog — never a caller flag.
- **`event_payload: EventPayload`**: open-set catalog kind + sorted
  `BTreeMap<String, EventAttributeValue>` (`Bool`, `U64`, `U128`, `String`,
  `Bytes`, `Node`, `Event`, `VirtualTime`, `Icount`, `Level`), projected from
  typed `SchedulerEventLogPayload`. `diagnostic` is the observational escape
  hatch.

## Event-kind catalog (`EVENT_KIND_CATALOG_VERSION = 8`)

`crucible_engine::event_catalog` is the single versioned registry of all 56
kinds, their fixed class, allowed sources, typed attribute names, and consumer
dependency map (`fault-signal-recording`, `guest-measurement`, `assertions`,
`session`, `control-api`, `exploration`, `determinism-harness`). Any addition or
class/attribute change bumps the catalog version and regenerates golden bytes.
`EventLog::append_entries` rejects any entry whose kind is unknown or whose
class disagrees with the catalog (`BoundaryViolation`).

| Class | Kinds |
| --- | --- |
| Causal: scheduler | `backend_input`, `io_completion`, `control`, `delivery_order`, `rng_draw`, `override`, `preemption`, `campaign_selection`, `app_random`, `evaluation_boundary`, `execution_budget_exhausted`, `probabilistic_effect` |
| Causal: triggers & structure | `trigger_fired`, `trigger_action_applied`, `event_activated`, `savepoint`, `fork` (`fork_marker` only), `tick`, `state_transition` |
| Causal: lifecycle & assertions | `node_{started,crashed,completed}`, `timer_{armed,fired,cancelled}`, `message_{delivered,dropped}`, `assertion_evaluated`, `assertion_state_changed` |
| Causal: signal faults | `signal_sample`, `signal_transition`, `signal_state_transition`, `binding_{activation,deactivation}`, `association_transition`, `fault_opportunity`, `effect_{choice,combined,committed,applied,rejected}`, `network_profile`, `trace_alignment` |
| Observational | `network_delivered`, `console_output`, `memory_sample`, `observed_io_completion`, `node_state`, `coverage` (`basic_block` or `named`), `guest_marker` (`assert` or `event`), `guest_measurement_{begin,end}`, `guest_metric_sample`, `guest_semantic_marker`, `diagnostic`, `assertion_proximity` |

Trigger firings are causal (derived deterministically from the prefix) and are
not schedule decisions. Black-box observations and guest markers are
observational even when icount-stamped.

## Append path and binary segments (v5)

`EventLog::append_entries` is the sole append path: validates dense sequences
and catalog classes -> encodes one binary segment chained to `previous_prefix`
and round-trip decodes it -> writes segment bytes to the shared `DagStore` and
verifies BLAKE3 key equality -> advances byte/event counts with overflow checks,
computes the new `EventLogOffset { prefix, appended_segment, bytes, events }`,
and extends `ConditionEventLogPrefix`. Any failure aborts the whole batch before
writing.

Binary segment layout (little-endian, `u64`-length UTF-8, `0|1` optionals;
older versions and trailing bytes rejected):

```text
magic[16] = "CRUCIBLE-ELOGSEG" | version: u32 = 5 | previous_prefix[32] | entry_count: u64
entries[]: sequence, at_virtual_time_ticks, at_tick, opt at_raw_retired, opt at_node,
           source, level: u8, class: u8, payload_kind, payload_attr_count,
           content_hash[32], entry_material
```

Hash domains: entry = `crucible.scheduler.event-log.entry.v5`; segment key =
BLAKE3(bytes); prefix = `crucible.scheduler.event-log.prefix.v2` (`empty=true`
or chaining `previous_prefix`, `appended_segment`, cumulative `bytes`/`events`).
Checkpoints store only `EventLogOffset`; forks share prefix segments by
reference in `DagStore`. `segment_text` (`segment-text.v5`) is a derived
display view only.

## Determinism comparison and projections

- **Causal comparison**: `event_log_causal_projection` strips `Observational`
  entries, renumbers surviving `Causal` entries from `0`, recomputes hashes, and
  encodes one segment from the empty prefix. `compare_event_log_determinism`
  requires byte-identical causal segments (used by replay oracle and e2e gates).
  Mismatches return `EventLogCausalDivergencePoint { raw_index, at, source,
  kind }` for `gate:divergence-bisect`.
- **Assertion fold**: Live `EventLog::condition_prefix()` and offline
  `OfflineAssertionChecker` drive the identical `HostAssertionEvaluator` fold
  ([assertions.md](assertions.md)).
- **Coverage projection**: `event_log_coverage_projection` hashes the sorted
  unique `BasicBlock` / `Named` observations under
  `crucible.scheduler.event-log.coverage-projection.v1` (empty -> default hash),
  feeding both search and fuzzing without touching causal comparison.

### Assertion-proximity projection

Observational `assertion_proximity` entries (`id`, `quantifier`, `u128`
distance, optional `node`; see
[assertions.md](assertions.md#assertion-proximity-gradient)) are folded by
`event_log_assertion_proximity_projection`, hashing the minimum-distance entry
per `(assertion, quantifier, node)` under
`crucible.scheduler.event-log.assertion-proximity-projection.v1`. Guided search
reads this digest from checkpoint metadata (`with_assertion_proximity_from_event_log`)
without altering checkpoint identity or causal comparison.

- **Reproduction metadata**: `ReproductionEventLogArtifact` binds
  `reproduction_artifact`, `fork_point`, `causal_subsequence` digest/bytes/count,
  `coverage_fingerprint`, and sorted `shared_store_segments` keys so replay
  detects causal drift without embedding the full log.
- **Control-plane streaming**: `SessionEventLog` replays retained entries in
  64-frame batches then streams live frames (capacity 1024, generation bumped on
  debug truncation; lag recovers from retained log without blocking the actor;
  [session.md](session.md), [control-api.md](control-api.md)).
- **`tracing` bridge**: Opt-in `TracingBridge` (disabled by default) mirrors
  observational `diagnostic` entries to `crucible::tracing_bridge` inside
  `catch_unwind` without reading subscriber state, leaving causal projections
  subscriber-independent.

Verified by `checks.crucible.phase4.eventLog*` and `eventKindCatalogFreeze`.
