# Scenario model

A scenario is the immutable, content-addressed spatial definition of a run.
`Configuration::genesis(def)` starts from a scenario, and every later state is a
pure reduction under a schedule ([execution-model.md](execution-model.md)). No
live handles, host paths, wall-clock values, or mutable state enter a scenario;
kernels and images are addressed only by `blake3:` content hashes.

Authoritative sources under `crates/crucible/crucible-engine/src/model/`:
`scenario/definition.rs` (`ScenarioDef`), `configuration.rs` (`ScenarioDefForm`),
`scenario.rs` + `topology_faults.rs` (`World`, `WorldNode`, `WorldIoNode`,
`LinkDef`, `ReadyPoint`), `plan_properties.rs` (`Plan`, `Properties`),
`fault_signal/plan.rs`, `materialized/seed.rs`, `material.rs`, `canonical.rs`,
`binary_state.rs`, and `family/{,instances.rs}`. See also
[../../users/crucible/scenarios.md](../../users/crucible/scenarios.md).

## Representations and orthogonal layers

- **`ScenarioDef`**: Lightweight identity handle (`id`, `Seed`,
  `app_random_draw_cap`).
- **`ScenarioDefForm`**: Immutable materialized tuple `(World, Plan, Properties,
  MeasurementDefinitions, ScenarioSelectables, Seed, app_random_draw_cap)` for
  storage, exchange, and reproduction (`with_plan` / `with_selectables` return
  rebuilt, revalidated forms).

World (topology), Plan (event choreography + signal-driven faults), Properties
(assertions), and Seed (256-bit root entropy) are strictly orthogonal,
independently content-addressed layers. Topology and assertions are never
expressed as triggerless boot events, preserving reuse, static lookahead
analyzability, and order-independent identity.

## Content addressing

### Identity hashes

`ContentHash::from_canonical_material(domain, material)` hashes canonical
`key=value` text with `MaterialHasher` (a fixed, host-independent 256-bit
non-cryptographic mixer). Raw bytes (`DagStore` objects, `ReproductionArtifact`,
kernels/images) use BLAKE3 (`blake3:<64 lowercase hex>`).

| Identity | Domain |
| --- | --- |
| `World::id` | `crucible.model.world.v6` |
| `Plan::content_hash` | `crucible.model.plan.v6` |
| `Properties::content_hash` | `crucible.model.properties.v2` |
| `ScenarioDef::id` | `crucible.model.world-plan-properties-seed-scenario.v2` |
| Selectables / baked node / seed RNG root | `crucible.model.{scenario-selectables,node-baked-blob,seed-decision-rng-root}.v1` |

`ScenarioDef::id` hashes component refs (`world_ref`, `plan_ref`,
`properties_ref`, optional `measurements_ref`/`selectables_ref`, `seed_bytes`,
`app_random_draw_cap`).

**Canonicalization**: Constructors sort nodes by `NodeId`, links by canonical
endpoint pair `(a <= b)` then transport params, assertions by id/material,
compound predicate sets by material, signal programs/bindings by id; length-prefix
strings; encode durations in exact ticks (`SIM_TICKS_PER_NS = 1_000`), loss in
fixed-point millionths (no floats), and head World material with
`min_link_latency_ticks`.

**Compact binary magics**: `crucible.scenario-def-form.v9\0`,
`crucible.world.v6\0`, `crucible.plan.v6\0`, `crucible.properties.v2\0`,
`crucible.seed.v1\0`, `crucible.schedule.v5\0`,
`crucible.reproduction-artifact.v9\0`. TOML schema tag: `crucible.scenario.v9`
(256 MiB cap, `deny_unknown_fields`, rejects host paths and id mismatches).

## World, static topology, and links

`World::nodes` holds heterogeneous `WorldNodeDef::Vm(WorldNode)` and
`WorldNodeDef::Io(WorldIoNode)` entries with globally unique `NodeId`s:

- **`WorldNode`**: `id`, `arch` (`X86_64` | `Aarch64`), `memory_mib >= 1`,
  `cmdline`, `ready_point` (`FixedIcount` | `NetworkIdle` | `ConsoleMarker` |
  `AgentSignal`, see [execution-model.md](execution-model.md#the-ready-point)),
  `white_box` (`Disabled` default | `Enabled`), `smp_vcpus >= 1` (single-thread
  RR TCG; see [qemu-integration.md](qemu-integration.md#pre-spawn-validation)),
  optional `kernel`/`root_image`/`initrd` `blake3:` refs. No host paths, genesis
  paths, or shmem geometry enter `World`.
- **`WorldIoNode`**: Owned by a declared VM, either `Block` (`base_image` hash,
  `base_length`, `WorldBlockLatency`) or `NineP` (`tree` hash,
  `WorldNinePLatency`); scheduled but not baked ([io-subnodes.md](io-subnodes.md)).
- **Logical topology only**: Physical shmem layout, source numbers, and ring
  capacities (`WorldIoInstantiationLayout`) are derived at instantiation and
  never enter scenario identity. Fault topology (domains, segments, forwarders,
  queues, attachments) folds into `World::id`.
- **Links & latency floor**: `LinkDef` is a symmetric edge (`latency >=
  MIN_LINK_LATENCY = 1 ns = 1,000 ticks`, `latency - jitter >= MIN_LINK_LATENCY`,
  `loss <= 1_000_000` millionths, optional `bandwidth_bps`). Sub-floor declared
  values are rejected at build time; runtime latency-reducing faults clamp up to
  the floor in `NetLink` so lookahead stays strictly positive.
- **Static topology (`World::static_topology()`)**: Derives `participants`,
  `scheduling_nodes`, `rng_streams`, `lookahead_graph`, and `bake_nodes` solely
  from `World` (no `Schedule` input). Membership changes (crash, restart,
  partition, heal) are modeled as signal-driven faults, never dynamic topology
  edits.

## Plan, Properties, Seed, and authoring

- **`Plan`**: `EventGraph` + `FaultSignalPlan` (`fault_model =
  "signal_bindings_v2"`), validated against `World` ([conditions-and-triggers.md](conditions-and-triggers.md)).
- **`Properties`**: Canonical `AssertionDef` bundle over the five quantifiers
  ([assertions.md](assertions.md)).
- **`Seed`**: 256-bit root entropy; derives the 64-bit `DecisionRng` root and
  forks domain-separated per-entity streams
  ([determinism.md](determinism.md#intended-randomness-the-seeded-decision-source)).
- **Authoring (`ScenarioBuilder` / `NodeTemplate`)**: Layer-orthogonal Rust API
  composing through the same validating constructors as TOML/binary codecs.
- **`ScenarioFamily`**: Deterministic generator over bounded axes (`SeedSpace`
  1..=1M, `TopologySizeRange` 1..=256, `TopologyShape`
  `Ring`/`Star`/`Mesh`/`Random`, `fault_densities`). Runs always pin one
  concrete `PinnedScenario` (`ScenarioDefForm`) with no back-reference to the
  family.
- **`ReproductionArtifact`**: Self-contained `crucible.reproduction-artifact.v9\0`
  carrying `ScenarioDefForm` + `Schedule`; `capture` replays before returning,
  `replay` checks preemption producer evidence and calls `reduce` (DAG-store
  form: [execution-graph.md](execution-graph.md#the-dag-store)).

## Validation

All well-formedness checks execute at build/parse time before hashing so
malformed definitions never reach the scheduler:

| Invariant | `EngineError` |
| --- | --- |
| Unique VM + I/O `NodeId`s | `DuplicateWorldNodeId` |
| `AgentSignal` requires `WhiteBoxPolicy::Enabled` | `WhiteBoxReadyPointWithoutOptIn` |
| Valid `NetworkIdle` (nonzero window + incident links) & non-empty `ConsoleMarker` | `ReadyPointNetworkIdle*`, `ReadyPointConsoleMarkerEmpty` |
| `smp_vcpus >= 1`, `memory_mib >= 1`; arbitrary guest `cmdline` tokens allowed, valid `wcfg=` config-tree refs | `WorldNodeSmpVcpuCountZero`, `WorldNodeMemoryMibZero`, `WorldNodeUnsupportedWorkloadConfigTree`, `WorldNodeDuplicateWorkloadConfigTree`, `WorldNodeWorkloadConfigTreeRootfs*` |
| I/O owner declared; link endpoints declared, distinct, unique | `WorldIoNodeUnknownOwner`, `WorldLinkUnknownNode`, `WorldLinkSelfLoop`, `DuplicateWorldLink` |
| `latency` and `latency - jitter >= MIN_LINK_LATENCY`; `loss <= 1_000_000` | `WorldLinkLatencyBelowFloor`, `WorldLinkJitterBelowLatencyFloor`, `LinkLossProbabilityOutOfRange` |
| Valid Plan/fault-signal/Properties refs; `blake3:` image refs; matching serialized ids | Plan/Properties errors, `ScenarioImageReferenceNotContentAddressed`, `ScenarioSerializedIdMismatch` |

Verified by `checks.crucible.phase1.spatial*`, `phase1.executionReadyPoint`,
`phase3.schedulerLinkLatencyFloor`, and `phase7.gates.signalFaultSystem`.
