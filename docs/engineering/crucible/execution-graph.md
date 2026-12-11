# Execution graph

The temporal execution graph (`TemporalGraph` in
`crates/crucible/crucible-engine/src/model/temporal_graph/`, `materialized.rs`,
`dag_store.rs`) is a content-addressed DAG whose nodes are checkpoints
(`Configuration::id()`) and whose edges are single `Decision`s. Recording a
configuration records its full parent chain down to the scenario's baked genesis
root; there is no cold-boot node.

See [execution-model.md](execution-model.md) for the algebra and
[exploration.md](exploration.md) for search strategies.

## Structure and `Checkpoint`

`TemporalGraph` keeps five content-addressed maps: `recorded_configurations`,
`checkpoint_nodes` (source-of-truth thin DAG + baked genesis roots),
`cached_snapshots` (non-genesis fat snapshot cache), `baked_genesis` (one per
scenario id), and `non_canonical_debug_branches`
([time-travel-debugging.md](time-travel-debugging.md)).

`Checkpoint` carries `id == configuration == Configuration::id()`,
`scenario_ref`, `parent` (`None` only at genesis), `schedule_delta`,
`virtual_time`, `node_icounts`, optional `state: MaterializedState`,
observational `coverage_fingerprint` / `assertion_proximity_fingerprint`,
`metadata`, `node_blobs`, optional `execution_closure` (production continuation
closure), and `kind: Fat | Thin`. Mutating state, fingerprints, or metadata
never changes checkpoint identity; walking `parent` to genesis reconstructs the
exact schedule. Edge validation rejects `genesis-has-parent`,
`descendant-missing-parent`, `parent-scenario-mismatch`,
`parent-not-schedule-prefix`, and `empty-descendant-delta`.

### `MaterializedState`

A fat checkpoint caches everything needed to instantiate without ancestor replay
(hashed under `crucible.materialized-state.v2`, excluding retained segment key
lists and never storing read-only base images):

- `vm_snapshots`: per-VM `NodeBlobRef` (baked or CoW delta) + capture icount.
- `device_overlays`: per-device `DeviceOverlayDelta { parent, delta, resolved, rng }`.
- `scheduler`: `SchedulerState` (`horizons`, `pending_frames`,
  `network_link_cursors`, `event_sequences`, `topology_epoch`,
  `effective_topology_edges`, `pending_topology_changes`, `timers`,
  `pending_device_decisions`, `search_frontier`).
- `decision_rng`: `DecisionRngState` per-stream positions.
- `event_log`: `EventLogOffset { prefix, appended_segment, bytes, events }` +
  `event_log_segments`.

Omitting any required piece causes the replay oracle to fail.

## Thin and fat checkpoints

- **Thin (`state = None`)**: Canonical DAG node `(parent, schedule_delta)`;
  always correct, cheap to store, realized by ancestor replay.
- **Fat (`thin + MaterializedState`)**: Advisory cache; fast to realize, trusted
  only after passing `TemporalGraph::replay_checkpoint` against thin replay
  ([execution-model.md](execution-model.md#the-replay-oracle),
  [execution-model.md](execution-model.md#reduce-the-pure-meaning)). Cached
  ancestors are admitted genesis-outward; mismatches evict the fat entry back to
  thin and return `ReplayOracleMismatch` without silently overwriting.

`MaterializationPolicy { max_fat_checkpoints }` materializes only hot triggers
(`RepeatedForkSource`, `SharedReplayPath`, `InteractiveTarget`) within budget;
`Cold` nodes and `thin_only()` stay thin. Eviction is always safe.

**Copy-on-write sharing**: `CowDeltaKind` namespaces (`VmMemory`,
`DeviceOverlay`, `ScheduleDelta`, `EventLogSegment`) store only parent-relative
deltas keyed by content hash (`CowSharingStats`,
`marginal_fork_cow_delta_objects`), so fork cost scales with delta rather than
total state size.

## The DAG store

`crucible_engine::DagStore` (`put`, `get`, `exists`, `delete` keyed by BLAKE3)
ships `MemoryDagStore` and `LocalDagStore` (`{root}/{xx}/{hex}`, temp-file +
rename, re-hashes on `get`/`exists` -> `ContentMismatch`).

`TemporalGraph::persist_checkpoint_closure(store, frontier)` writes in order:
scenario record (`crucible.dag-store.scenario-def.v2`), baked genesis, every
root-to-frontier `checkpoint-node.v2` + fat snapshot, and CoW deltas
(`schedule-delta.v3`, `cow-delta-ref.v2`, and already-persisted event-log
segments; missing segments error), returning `TemporalGraphStoreKeys` and
`DagStoreReproductionArtifact`. For multi-writer fleet/campaign storage
(`crucible-store::SharedDagStore`), see
[distributed-exploration.md](distributed-exploration.md).

### Garbage collection

Reachability mark-and-sweep over `TemporalGraphGcRoots { live_tips,
pinned_checkpoints }` (plus implicit baked genesis roots):

- Missing roots fail before any sweep (`CheckpointNotRecorded`).
- Shared deltas reachable from any live sibling are retained; store deletion
  removes only the unreferenced difference (`garbage_collect_store`).
- `collect_cached_snapshot` / `collect_cached_snapshot_store` evict fat cache
  entries back to thin without deleting checkpoint identity.
- Pinned checkpoints keep their full ancestor chain and deltas replay-oracle
  realizable.

## Frontier expansion and reduction

- `enumerate_frontier` steps candidate decisions via `try_step`, deduplicates by
  configuration id, and returns children in content-address order.
- `enumerate_frontier_reduced` applies sound graph-level deduplication via
  `FrontierReductionPolicy` (never rewriting children; missing proof material
  always falls back to exploring):
  - **Partial-order reduction**: Skips non-canonical orderings only when an
    explicit `PartialOrderIndependenceProof` covers adjacent decisions with
    disjoint node sets and no shared ordered resource, after recording the
    canonical representative.
  - **Symmetry reduction**: Covers cached checkpoints only when explicit
    `SymmetryReductionClasses`, non-default coverage fingerprint, and full
    loadable materialized state yield an unambiguous canonical-relabeling key.

## Operations on the graph

| Operation | Graph entry point |
| --- | --- |
| `save` | `TemporalGraph::save`: materialize replay-checked fat checkpoint + persist closure |
| `resume` | `TemporalGraph::resume`: record thin closure, then `instantiate` |
| `fork` | `TemporalGraph::fork`: resume base, apply decisions, record thin branch |
| `replay` | `TemporalGraph::replay`: verify stored fat checkpoint against thin derivation |
| `search` | `TemporalGraph::search`: expand reduced frontier, materialize hot children |

Production exact closures (`Checkpoint::execution_closure`) are realization
artifacts for the same configuration ids
([execution-model.md](execution-model.md#production-realization-routes)).
Verified by `checks.crucible.phase1.{gates.contentAddress,gates.replayOracle,executionGraphOperations,executionCacheEviction}`.
