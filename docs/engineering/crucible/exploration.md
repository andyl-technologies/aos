# Exploration

Exploration walks the schedule space around a deterministic run: fork, save and
restore, state-space search, coverage feedback, coverage-guided fuzzing, guided
and adaptive ordering, preemption and app-random branching, reproduction
artifacts, and minimization. Every feature operates on one content-addressed
`TemporalGraph` (`crates/crucible/crucible-engine/src/model/temporal_graph/`)
and realizes every state through the single `instantiate` function
(`model/runtime.rs`).

```text
fork      = instantiate recorded Configuration, append Decisions, record thin node
save      = materialize replay-oracle-checked fat checkpoint keyed by config.id()
resume    = instantiate tip
replay    = rebuild cached fat checkpoint via thin replay and compare identities
search    = enumerate genuine choices, step each, dedup by id, cover redundant children
fuzz      = seeded, coverage-biased sampling of ScenarioFamily into pinned scenarios
reproduce = self-contained (ScenarioDefForm, Schedule) artifact; minimize = shrink schedule
```

See [execution-model.md](execution-model.md),
[execution-graph.md](execution-graph.md), [testing-and-gates.md](testing-and-gates.md),
and [../../users/crucible/exploration.md](../../users/crucible/exploration.md).

## Shared determinism invariants

- Every state-affecting choice is a recorded `Decision` from the seeded decision
  source; no exploration path reads wall clock or thread RNG.
- Every ordering is total over content addresses (`BTreeMap`, ties broken by
  configuration id, deterministic BLAKE3/FNV digests).
- Feedback (coverage, rarity, assertion proximity, bandit rewards) is read-only:
  it changes expansion order only and never enters configuration, checkpoint, or
  artifact identity.
- Scores and weights use integer micro-units (`GUIDANCE_SCORE_ONE_MICRO =
  1_000_000`); floating point is statically banned on ordering paths by
  `lint_guidance_determinism_source` (`gate:harness-lint`).

## Lifecycle control for exploration drivers

Search and fuzz drivers control sessions exclusively via
`ExplorationLifecycleDriver` (`crucible-session/src/session/exploration.rs`),
which holds only the actor mailbox sender and `Arc<LiveSnapshot>`. It sends
`SessionCommand::{Pause, Continue, Stop}` and polls `LiveSnapshot`:

- `EXPLORATION_LIFECYCLE_RESPONSE_BOUND_QUANTA = 1`
  (`AcknowledgementExceededBound` if exceeded).
- `EXPLORATION_LIFECYCLE_MAX_ACTOR_YIELDS = 128` (`AcknowledgementTimeout`).

`ExplorationLifecycleAcknowledgement` records pre/post state, quanta, and
canonical log length so callers prove lifecycle commands never mutate the
canonical log. Pause + continue is bit-identical to uninterrupted execution
([session.md](session.md)).

## Fork

`TemporalGraph::fork(base, decisions)` realizes any recorded configuration `base`
via `resume` (`instantiate`), steps each decision via `try_step` (enforcing the
per-scenario app-random draw cap), and records a thin node via
`record_thin_checkpoint`. At the session layer, `Engine::fork_child` and
`fork_child_from_checkpoint` require a paused/stopped parent and spawn an
independent paused child `SessionActor`. Fork and save never detach to a
free-running wall-clock QEMU (mutating debugger branches are separate; see
[time-travel-debugging.md](time-travel-debugging.md)).

## Save, restore, and replay oracle

A configuration realizes via **thin replay** (`instantiate_thin_replay` from
nearest cached ancestor or baked genesis — always authoritative) or **exact
restore** (cached fat checkpoint keyed by `config.id()`).

- `materialize_checkpoint` records the thin node first, realizes the state,
  builds the fat checkpoint, verifies `replay_checkpoint` against thin replay,
  and only then caches it (`save` also persists the closure).
- On `EngineError::ReplayOracleMismatch`, the rejected cache entry is evicted to
  thin (`evict_fat_checkpoint_to_thin`) before returning the error; `instantiate`
  never silently falls back. Mismatches are localized by
  `localize_replay_oracle_mismatch` (`crucible-test-support/src/replay_oracle.rs`).
- See [execution-model.md](execution-model.md#the-replay-oracle) and
  [execution-graph.md](execution-graph.md#thin-and-fat-checkpoints).

## State-space search

### Expansion and strategies

`TemporalGraph::search` realizes the frontier via `resume`, extracts only
genuine branches (`is_genuine_search_frontier_decision`: `Decision::Selection`
with `is_campaign_branch()` set; delivery orders, raw RNG draws, and control
decisions are replay material, not branches), steps each child, deduplicates and
reduces via `enumerate_frontier_reduced`, and materializes hot children within
`MaterializationPolicy` (covered children stay unmaterialized).
`search_with_replay_oracle_sampling` samples fat checkpoints inline and fails
with `SearchReplayOracleMismatch` on drift.

`search_with_strategy` orders pending frontiers by `SearchStrategy` (bounded by
`SearchBudget` and optional `max_depth`; all ties break by configuration id):

| Strategy | Ordering key |
| --- | --- |
| `BreadthFirst` | ascending schedule depth |
| `DepthFirst` | descending schedule depth |
| `Priority { seed }` | FNV-1a over `crucible.search.strategy.priority.v1`, seed, depth |
| `CoverageGuided` | `(coverage unknown, coverage fingerprint)` |

`SearchFailureOracle` is a read-only observer capturing
`SearchDiscoveredFailure` + `FindingReproductionArtifact` (`StateSpaceSearch`).
For multi-host work-stealing, see
[distributed-exploration.md](distributed-exploration.md).

### Symmetry and partial-order reduction

Both reductions are sound graph-level deduplication over the content-addressed
DAG ([execution-graph.md](execution-graph.md#frontier-expansion-and-reduction));
missing proof material always falls back to exploring the candidate:

- **Symmetry (`SymmetryReductionClasses`)**: `symmetry_reduction_key` hashes
  checkpoint coverage + node-local state under canonical class relabeling (only
  when coverage, materialized state, and unambiguous relabeling all exist) and
  matches representatives at graph scope.
- **Partial order (`PartialOrderReductionPolicy`)**: `Decision::is_independent_from`
  requires an explicit `PartialOrderIndependenceProof`, disjoint node sets, and
  no shared ordered resource; canonical representatives are picked by
  `Decision::reduction_order_key` and always scheduled so reduced graphs are
  strategy-independent.

## Guided and adaptive exploration

- **Guidance signals** (`model/exploration/guidance.rs`, `guidance_search.rs`):
  Read-only integer micro-unit scorers (`CoverageGuidanceSignal`,
  `NoveltyRarityGuidanceSignal`, `AssertionProximityGuidanceSignal`) composed by
  `GuidanceSignalComposition` (sorted by signal identity, `u128` weighted
  average). Coverage-only default reproduces `SearchStrategy::CoverageGuided`
  exactly. `GuidanceSearchState` lives outside `TemporalGraph`, reading
  observational coverage and assertion-proximity projections from the event log.
- **Adaptive bandit (`search_adaptive_campaign`)**: Off by default. When
  enabled, runs a deterministic integer UCB bandit over sorted
  `AdaptiveStrategyArm`s (`BreadthFirst`, `CoverageGuided`, `Priority`) with an
  optional `breadth_first_floor_interval` fairness floor, rewarding coverage,
  novelty, proximity, and confirmed failures (`1_000_000_000_000`). Campaign
  runs are deterministic as a unit, while each finding emits a bare
  scenario-and-schedule reproduction artifact.

## Coverage feedback and fuzzing

- **Basic-block coverage**: Black-box TCG hook (`BasicBlockCoverageConfig::Off`
  installs nothing; `On` uses 65,536-entry map; `affects_execution_fingerprint()
  == false`). Observational log entries project via
  `event_log_coverage_projection` (`crucible.scheduler.event-log.coverage-projection.v1`,
  unique sorted observations; empty -> `ContentHash::default()`), feeding both
  search and fuzzing identically without affecting `reduce`. See
  [qemu-plugin.md](qemu-plugin.md) and [event-log.md](event-log.md).
- **Coverage-guided fuzzing** (`model/family/instances.rs`):
  `ScenarioFamily::fuzz_coverage_guided` deterministically hashes
  `(meta_seed, coverage, sequence)` (`crucible.coverage-guided-fuzz.sample.v1`)
  to pin concrete `ScenarioDef`s, assign energy (`1..=1024`), and append one
  campaign `Decision::Selection`.
- **Durable corpus (`fuzz_coverage_guided_corpus`)**: Persists replay-verified
  `ReproductionArtifact`s + `crucible.coverage-guided-corpus.entry.v1`
  descriptors in a `DagStore` (`AdmittedNewCoverage` vs `DuplicateArtifact` /
  `PrunedSubsumedCoverage`), selecting parents by seeded energy-weighted draw in
  artifact-id order. `CoverageGuidedFuzzThroughputReport` tracks deterministic
  work units (default target 25 replay-verified mutants, never skipping replay).

## Preemption and app-random branching

- **Preemption (`TemporalGraph::branch_preemptions`)**: Expands
  `PreemptionBranchConfig` across `[deadline, horizon]` by `step > 0` (max 2,048
  ticks / 4,096 alternatives), pairing each `VcpuSwitch` / `InterruptAt`
  `Decision::Preemption` with a campaign-branch `Decision::Selection` retaining
  bounded producer evidence (`validate_preemption_branch_schedule` rejects
  stripped evidence). Children pass through partial-order reduction and
  replay-oracle materialization.
- **App-random (`TemporalGraph::branch_app_random`)**: Lazily branches one
  caller-chosen site whose parent ends with the paired `Decision::RngDraw`
  (up to `MAX_APP_RANDOM_SAMPLES_PER_DRAW = 64` alternatives), replacing only
  the observed `Decision::Selection` so draw count and scenario draw cap stay
  invariant ([guest-host-channel.md](guest-host-channel.md)).

## Reproduction artifacts, minimization, and unifying check

- **Engine `ReproductionArtifact`**: Compact binary
  `crucible.reproduction-artifact.v9\0` + `ScenarioDefForm`
  (`crucible.scenario-def-form.v9\0`) + `Schedule`; BLAKE3 hash equals its
  `DagStore` key. `capture` replays and validates preemption producer evidence
  before returning; no checkpoints or campaign metadata required.
  `FindingReproductionArtifact` attaches discovery path (`CampaignFork`,
  `StateSpaceSearch`, `CoverageGuidedFuzzing`, `RetainedCorpusEntry`),
  `finding_fingerprint`, and replay evidence. (The CLI's portable text format
  `crucible.reproduction-artifact.v4` adds pinned producer identities; see
  [testing-and-gates.md](testing-and-gates.md).)
- **Minimization (`FindingReproductionArtifact::minimize`)**: Enumerates
  schedule subsequences shortest-first (ties by seeded
  `crucible.minimization.candidate.v1` hash then removed indices), preserving
  authenticated campaign-branch prefixes, bounded by `4_096` candidates and
  128 MiB work bytes. `automatic_interesting_suffix` scopes removal to the final
  <= 64 controllable explorer interventions starting at the latest campaign
  branch. Each candidate is captured, replayed, and checked against the failure
  oracle; see [failure-triage.md](failure-triage.md) for signature-preserving
  triage minimization.
- **Unifying check (`TemporalGraph::validate_unified_operation`)**: Validates
  typed evidence for every operation (`Resume`, `Fork`, `Save`, `Replay`,
  `StateSpaceSearch`, `CoverageGuidedFuzzing`, `ReproductionArtifact`,
  `Minimization`) by reducing to one configuration, realizing via `instantiate`,
  verifying state equality with `reduce(def, schedule)`, and checking
  `replay_checkpoint`.
