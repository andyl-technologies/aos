# Execution model

Crucible's execution model (`crates/crucible/crucible-engine/src/model/`) is a
small pure algebra that unifies start, resume, fork, replay, save, and search
behind one code path and one correctness check:

```text
Configuration = (ScenarioDef, Schedule)       the only identity-bearing state
try_step:    &Configuration x Decision   -> Result<Configuration>
reduce:      &ScenarioDef x &Schedule    -> Result<State>
instantiate: &TemporalGraph x &Configuration -> Result<RuntimeState>
bake:        &World                      -> Result<GenesisCheckpoint>
```

## `Configuration`, `Decision`, and `Schedule`

- **`Configuration`** (`model/configuration.rs`): `(def, schedule)` hashed under
  `crucible.configuration.v2` (`Configuration::id()`). `genesis(def)` is
  `(def, [])`. Materialized QEMU runtimes, device overlays, and queues are
  caches and never enter identity. Reduction is prefix-closed: every schedule
  prefix is a valid fork point.
- **`Schedule`**: Append-only sequence of totally ordered `Decision`s (hashed
  under `crucible.schedule.v2`; compact binary `crucible.schedule.v5\0`).
- **`Decision`** (closed 5-variant enum with fixed hash tags):
  - `DeliveryOrder` (tag 0): resolved `EventKey` order at one virtual time ([scheduling.md](scheduling.md#event-ordering)).
  - `RngDraw` (tag 1): raw `u64` draw from a name-hash-forked `DecisionStream` ([determinism.md](determinism.md#intended-randomness-the-seeded-decision-source)).
  - `Override` (tag 2): search/fuzzing override at a `SchedulingPoint`.
  - `Preemption` (tag 3): `VcpuSwitch` or `InterruptAt` at an exact tick.
  - `Selection` (tag 5): typed campaign/explorer selection retaining producer
    evidence.

**Recorded vs recomputed**: Default round-robin switches are derived
deterministically by `DecisionRecorder::default_rr_preemption` without schedule
entries. Explorer preemptions record `Selection` + `Preemption` with bounded
`PreemptionBranchConfig` producer evidence (max 4,096 alternatives, re-validated
by `validate_preemption_branch_schedule` on every `instantiate`/replay).
App-requested guest randomness admits `BackendRngEvidence` as `RngDraw` +
`Selection`, bounded by `app_random_draw_cap` (`AppRandomDrawCapExceeded`).
`try_step` checks the draw cap and appends a decision without executing
anything.

## `reduce`: the pure meaning

`reduce(def, schedule) -> Result<State, EngineError>` (`model/runtime.rs`)
validates the app-random cap and returns `State { id }` hashed under
`crucible.reduce.state.v2` over `(scenario_id, seed, schedule)`. Every
`RuntimeState` returned by `instantiate` carries `id == reduce(def, schedule).id`,
and `ReproductionArtifact::replay` reduces directly. Concrete guest bytes are
realized by the backend and proven equivalent across routes by the replay
oracle.

## `instantiate` and `bake`

`instantiate(graph, config)` validates preemption producer evidence, then
executes one recursive resolution (branch choice is purely performance; all
branches produce content-equal `RuntimeState`s):

```text
1. genesis?                      -> load baked genesis (MissingBakedGenesis if absent)
2. exact cached snapshot?        -> run replay_checkpoint if genesis exists, then load
3. nearest cached ancestor?      -> instantiate(ancestor) + replay_suffix
4. else                          -> instantiate(genesis) + replay_suffix
```

Start (`instantiate((def, []))`), resume (`instantiate((def, schedule))`), and
fork (`instantiate((def, prefix))` + `try_step`) are the same operation
([execution-graph.md](execution-graph.md#operations-on-the-graph)).

`bake(world)` validates World topology and produces a `Fat` `GenesisCheckpoint`
with per-node `NodeBlobRef::Baked(hash)` (`crucible.model.node-baked-blob.v1`),
so cold boot happens once per World (`crucible-daemon/src/qemu_baked_genesis.rs`
for production QEMU). Later checkpoints reference `NodeBlobRef::CowDelta {
parent, delta, resolved }`; `content_hash()` returns the resolved hash uniformly.

### The ready point

Each VM declares one `ReadyPoint` (validated per
[scenario-model.md](scenario-model.md#validation)) defining `t = 0`:

| Policy | Snapshot when | Notes |
| --- | --- | --- |
| `FixedIcount { icount }` | Exact retired instruction count | Black-box; sensitive to image changes |
| `NetworkIdle { window }` | First network-idle span after activity | Black-box; requires incident links |
| `ConsoleMarker { marker }` | Exact console string match | Black-box; depends on boot output |
| `AgentSignal` | White-box guest readiness signal | Highest precision; requires `WhiteBoxPolicy::Enabled` |

## The replay oracle

For any fat checkpoint, loading the snapshot must equal thin re-derivation from
an ancestor or genesis (`TemporalGraph::replay_checkpoint` compares checkpoint
id, per-node `NodeBlobRef`s, per-node icounts, event-log offset, and
`MaterializedState` id -> `ReplayOracleMismatch` or
`CheckpointMaterializedStateIncomplete`).

- Runs automatically in `instantiate`, `replay_oracle_admit_cached_snapshot`
  (genesis-outward so corrupt ancestors cannot validate corrupt descendants),
  `validate_cached_snapshots_with_replay_oracle`, and on-demand `replay`.
- Rejected fat snapshots are evicted back to thin and returned as errors — never
  repaired or silently fallen back to replay. Search sampling localizes
  mismatches via `localize_replay_oracle_mismatch` ([failure-triage.md](failure-triage.md)).

## Production realization routes

In `crucible-daemon`, live QEMU realization implements the same three routes
with fail-closed authentication (never silently switching routes):

- **Fresh execution**: Boots to baked ready boundary and captures genesis.
- **Exact resume**: Authenticates a complete
  `PRODUCTION_EXACT_CLOSURE_SCHEMA_VERSION = 9` closure (root, manifest,
  snapshot, artifacts, ordered RAM layers `<= MAX_EXACT_CHECKPOINT_RAM_LAYERS`;
  `crucible-engine/src/exact_checkpoint.rs`) before launch.
- **Baked replay**: Admits a replay-only baked genesis and replays the schedule.

At the session layer (`crucible-session`), `Engine` holds the source-of-truth
`Configuration`, optional rebuildable `RuntimeState` cache (`evict_runtime_cache`
/ `refresh_runtime_cache`), `TemporalGraph`, and `QuantumLoop`, driven by
`SessionActor` at quantum boundaries with lock-free `LiveSnapshot` observation
([session.md](session.md)).

Verified by `checks.crucible.phase1.execution*`, `decisionRecording`,
`gates.replayOracle`, and `gates.divergenceBisect`.
