# Feature coverage

This page is the inventory for Crucible's user-visible functionality. It maps
each shipped surface to its implementation authority, operational status, user
documentation, and production evidence. A feature is not considered documented
merely because its Rust type appears in generated API documentation.

Use the status vocabulary from [Support boundaries](support.md): **packaged**,
**public API**, **certified**, **model only**, and **rejected**. Several rows
carry more than one status because the model, direct Rust integration, and
packaged CLI expose different portions of the same feature.

## Coverage contract

Complete user coverage requires all applicable columns below:

| Requirement | Required content |
|---|---|
| Purpose | What the feature models and when an operator should use it. |
| Status | Exact packaged/API/certification boundary, including architecture and backend restrictions. |
| Configuration | Fields, closed variants, units, bounds, defaults, and reference rules. |
| Admission | Cross-field validation and backend capability requirements. |
| Execution | Sampling point, phase, state transitions, composition, and deterministic ordering. |
| Evidence | Canonical events, adapter evidence, property observations, and terminal verdict behavior. |
| Continuation | Checkpoint, resume, campaign branch, search, and replay semantics. |
| Example | A complete recipe or implementation-backed executable when the feature benefits from one. |

The [canonical reference](reference.md) remains the exhaustive CLI and scenario
exchange vocabulary, split into the [command-line](reference-cli.md),
[scenario and world](reference-world.md), and
[plan and property](reference-plan.md) pages. Campaigns are covered by the
[lazy campaigns](campaigns.md) pages for [inputs](campaigns-inputs.md),
[owner and host setup](campaigns-host.md),
[operation](campaigns-operating.md), and
[store maintenance](campaigns-store.md). Task guides explain how those fields form an experiment.
Cross-domain worked patterns are in the [fault experiment cookbook](cookbook.md),
and programmatic surfaces are mapped in the [Rust integration API](rust-api.md).

## Packaged command inventory

All fourteen shipped subcommands are packaged on the local CLI. A command can
still have narrower daemon or backend behavior, which its guide must state.

| Command | Primary behavior | User documentation | Boundary |
|---|---|---|---|
| `run` | Execute one canonical scenario to a bounded terminal condition. | [Running Crucible](running.md), [Formal verification](formal-verification.md), [Reference](reference-cli.md#run) | Local packaged-QEMU is primary and runs strictly non-root by default (opt-in guarded via `--campaign-deployment`); attaches `--store` for both world and signal artifacts; supports guest asset flags, `--stage`/`--stage-cmd`, and live formal oracles. |
| `verify` | Compare independent reductions or retained artifacts. | [Reproduction](reproduction.md#verify-repeated-execution), [Reference](reference-cli.md#verify) | Live verification uses fresh matched-QEMU execution (non-root by default); attaches `--store` for both world and signal artifacts; supports guest asset flags and `--stage`/`--stage-cmd`. |
| `selftest` | Exercise the small packaged live-QEMU gate subset. | [Running Crucible](running.md#self-test) | Runs strictly non-root by default (and validates an explicit `--campaign-deployment` when set); repository certification contains many additional gates. |
| `save` | Materialize an exact savepoint at an admitted boundary. | [Reproduction](reproduction.md#savepoints), [Reference](reference-cli.md#save) | Requires a durable DAG store and a supported boundary; runs strictly non-root by default; supports `--checkpoint-store` and guest asset flags. |
| `resume` | Continue an exact retained world. | [Reproduction](reproduction.md#resume), [Reference](reference-cli.md#resume) | Fails closed when the closure, scenario, scheduler identity, or backend identity differs; runs strictly non-root by default; supports `--checkpoint-store` and guest asset flags. |
| `replay` | Reproduce an artifact and optionally compare or bisect evidence. | [Reproduction](reproduction.md#replay), [Formal verification](formal-verification.md), [Reference](reference-cli.md#replay) | Authenticates embedded or store-backed signal objects and resolved-effect traces; runs strictly non-root by default; supports fresh session-owned interactive replay, `--bounded-scheduler-preemption`, and live formal oracles. |
| `search` | Explore bounded alternate schedules and fault choices. | [Exploration](exploration.md#state-space-search), [Reference](reference-cli.md#search) | Local search runs strictly non-root by default, attaches `--store` for signal search material, and supports guest asset flags; explicit budgets are required for useful exploration. |
| `fuzz` | Instantiate and explore a bounded scenario family. | [Exploration](exploration.md#coverage-guided-fuzzing), [Reference](reference-cli.md#fuzz) | Packaged local campaigns run strictly non-root by default and support guest asset flags; fleet campaign orchestration remains an API/certification surface. |
| `triage` | Cluster and minimize the findings retained by a campaign snapshot. | [Exploration](exploration.md#findings-and-triage), [Reference](reference-cli.md#triage) | Requires a connected campaign service and an exact snapshot; it does not read findings-ledger files. |
| `debug` | Inspect a retained or running execution. | [Debugging](debugging.md#debug-command), [Formal verification](formal-verification.md), [Reference](reference-cli.md#debug) | Local `debug <ARTIFACT\|SAVEPOINT>` runs strictly non-root without `--daemon` via an ephemeral in-process QEMU + gateway; only `debug --session` requires `--daemon`. Supports guest asset flags and live formal oracles. |
| `serve` | Run the local campaign Unix-socket owner and/or HTTP/2 lifecycle control plane. | [Daemon operation](daemon.md), [Campaign host setup](campaigns-host.md), [Reference](reference-cli.md#serve) | Runs strictly non-root by default; `--listen` is optional when `--campaign-socket` is given (Unix-socket-only mode), and bare `--campaign-packaged-executor` starts an unprivileged local pool with zero TOML; accepts guest asset flags; not a distributed scheduler. |
| `campaign` | Author campaign inputs offline, and inspect or control a lazy campaign through the local daemon. | [Lazy campaigns](campaigns.md), [Reference](reference-cli.md#campaign) | Single-host and non-root by default; most subcommands need a connected campaign socket and authorized principal. `campaign replay` accepts `--bounded-scheduler-preemption`, `--hash-only`, and formal oracles; `campaign debug` accepts formal oracles. |
| `store` | Inspect or maintain a configured content store, or pack deterministic 9p payloads. | [Lazy campaigns](campaigns-store.md#inspect-and-collect-a-composed-store), [Custom workloads](custom-workloads.md), [Reference](reference-cli.md#store) | `store pack-9p <PATH>` packs deterministic 9p staging artifacts offline; composed-store commands require a deployment file, and GC/cleanup/repair require a stopped owner. |
| `completions` | Emit an offline shell completion definition. | [Running Crucible](running.md#shell-completions), [Reference](reference-cli.md#completions) | Reads only command schema and does not discover a backend. |

Global options, environment variables, input resolution, output formats,
terminal conditions, and exit codes are cataloged in
[Running Crucible](running.md) and the [command-line reference](reference-cli.md#command-line-interface).

## Scenario model inventory

| Surface | Authority | Status | Documentation |
|---|---|---|---|
| `ScenarioDef = World + Plan + Properties + Seed` | `crucible_engine::model` | Packaged and public API | [Operating Crucible](README.md#the-model), [Scenarios](scenarios.md) |
| Canonical TOML and derived content IDs | `ScenarioDefForm` and TOML model | Packaged and public API | [Scenarios](scenarios.md#authoring-surfaces), [Reference](reference-world.md#canonical-scenario-document) |
| VM nodes and logical links | `World`, `WorldNode`, `LinkDef` | Packaged and public API | [Scenarios](scenarios.md#world), [Reference](reference-world.md#worldnode-vm-fields) |
| Block and 9p I/O sub-nodes | `WorldIoNode` | Public API and certified live adapter | [Scenarios](scenarios.md), [Storage and hardware faults](storage-node-faults.md) |
| Fault-addressable topology | `WorldFaultTopology` | Public API and certified adapters | [Fault topology reference](topology.md), [Authoring](authoring.md#2-declare-fault-addressable-topology) |
| Signal-driven plan | `FaultSignalPlan`, `SignalProgram`, `FaultBinding` | Public API and certified adapters | [Signal programs](signals.md), [Fault bindings](bindings.md), [Signal-driven faults](signal-driven-faults.md), [Authoring](authoring.md) |
| Event/control graph | `Plan` event graph | Packaged and public API | [Scenarios](scenarios.md#plan), [Reference](reference-plan.md#planevent-fields-and-actions) |
| Temporal properties | `Properties`, `Property`, `Predicate` | Packaged and public API | [Properties and evidence](properties-and-evidence.md), [Scenarios](scenarios.md#properties), [Reference](reference-plan.md#properties-and-predicates) |
| Deterministic seed and keyed choices | `Seed`, RNG stream identities | Packaged and public API | [Scenarios](scenarios.md#seed), [Running Crucible](running.md#seed-resolution) |

Continuation and retained-output object types are mapped in
[Stores, artifacts, checkpoints, and findings](artifacts.md).

## Fault-topology inventory

The world topology contains sixteen canonical collections. Every referenced ID
must resolve within the same admitted world.

| Collection | Declares | Execution status |
|---|---|---|
| `fault_domains` | Named, finite sets of typed targets for shared causes. | Public API; used by production adapters. |
| `network_interfaces` | VM or forwarder endpoints, technology, addresses, and domain membership. | Live network adapter. |
| `network_segments` | Point-to-point or logical transmission segments. | Live network adapter. |
| `network_media` | Shared or point-to-point media and bounded resources. | Live network adapter/model. |
| `network_forwarders` | Switches, routers, gateways, and other forwarding elements. | Live network adapter/model. |
| `network_queues` | Bounded interface/media/forwarder queues. | Live network adapter/model. |
| `network_paths` | Ordered directed routes through segments and forwarders. | Live network adapter/model. |
| `network_attachments` | Endpoint association and candidate state. | Network model and certified fault runtime. |
| `network_contact_plans` | Scheduled disrupted-link contacts. | Network model and certified fault runtime. |
| `network_policy_artifacts` | Closed network lookup and policy tables. | Public API; content-addressed validation. |
| `mobile_endpoints` | Endpoints driven by an admitted truth trajectory. | Model truth; not a guest sensor device. |
| `storage_devices` | Block/9p durability, cache, discard, completion, and media contracts. | Live storage and 9p adapters. |
| `storage_controllers` | Namespaces, access paths, and controller identity. | Live storage model/adapter. |
| `storage_arrays` | Member/path layout, quorum, selection, and rebuild topology. | Storage model and certified fault runtime. |
| `storage_policy_artifacts` | Closed storage and 9p policy tables. | Public API; content-addressed validation. |
| `node_capabilities` | Exact CPU, register, memory, interrupt, clock, error, and accelerator contracts. | Matched patched-QEMU capability adapters. |

Detailed fields, variants, validation, and cross-reference rules are in the
[fault topology reference](topology.md). Public struct definitions remain
supplementary implementation authority rather than a user-facing substitute.

## Signal inventory

The closed signal registry currently contains:

- 21 source kinds;
- 36 pure operator kinds;
- 9 stateful operator kinds;
- 6 coordinate domains;
- typed scalar, vector, enum, event, and byte values;
- explicit units, decimal scale, overflow, rounding, interpolation, missing
  data, and boundary policies; and
- resource limits for authored graphs and runtime state.

| Family | Examples | Status | Current guide |
|---|---|---|---|
| Analytic | constant, step, pulse, periodic pulse, ramp, triangle, sawtooth | Public API and certified evaluator | [Signal-driven faults](signal-driven-faults.md) |
| Recorded | event sequence and normalized trace | Public API; attached via `--store` across `run`, `verify`, `save`, `resume`, `search`, `fuzz`, and `replay` | [Recorded signal inputs](recorded-signals.md) |
| Spatial | point set, grids, zones, path profiles, fields, transmitters | Host model; may drive supported adapters | [Signal-driven faults](signal-driven-faults.md) |
| Stochastic | Bernoulli, uniform integer, exponential wait, Weibull wait | Public API and certified evaluator/search | [Signal-driven faults](signal-driven-faults.md) |
| Telemetry | One-boundary-delayed adapter state | Public API and certified evaluator | [Signal-driven faults](signal-driven-faults.md) |
| Pure transforms | Arithmetic, comparison, Boolean, selection, lookup, geometry, events | Public API and certified evaluator | [Reference](reference-plan.md#plans-signals-bindings-and-faults) |
| Stateful transforms | Hysteresis, debounce, integrators, FSM, Markov, burst, counter, queue | Public API; checkpointed evaluator state | [Signal-driven faults](signal-driven-faults.md) |

## Binding and opportunity inventory

Bindings cover boundary, change, cadence, opportunity, and event sampling;
typed mappings; exact, target-set, fault-domain, and dynamic-path selectors;
phase sets; impulse, persistent, opportunity, and
state-machine lifetimes; search policy; observability policy; and optional
opportunity filters. The closed registries include every fault operation and
target kind listed in the [reference](reference-plan.md#fault-opportunity-operation-values).

Admission resolves selectors, verifies signal shapes, and validates the
effect/target/phase/lifetime/operation tuple before boot. Runtime composition is
adapter-owned; bindings do not overwrite one another by declaration order.

## Executable effect inventory

There are 71 executable effect kinds:

| Adapter family | Effect count | Execution boundary | Guide |
|---|---:|---|---|
| Network | 31 | Host-side deterministic network route and adapter state. | [Network faults](network-faults.md) |
| Storage | 18 | Deterministic block request, service, completion, persistence, media, and controller state. | [Storage and hardware faults](storage-node-faults.md) |
| 9p | 2 | Deterministic 9p result and visibility state. | [Storage and hardware faults](storage-node-faults.md) |
| Node | 2 | Production VM lifecycle and progress state. | [Storage and hardware faults](storage-node-faults.md) |
| CPU | 5 | Matched QEMU CPU/vCPU/register/instruction/exception capability. | [Storage and hardware faults](storage-node-faults.md) |
| Interrupt | 2 | Matched QEMU interrupt route capability. | [Storage and hardware faults](storage-node-faults.md) |
| Memory | 5 | Matched QEMU address-space, access, ECC, region, and service capability. | [Storage and hardware faults](storage-node-faults.md) |
| Clock | 2 | Matched guest-visible QEMU clock-source capability. | [Storage and hardware faults](storage-node-faults.md) |
| Accelerator | 4 | Declared deterministic Crucible accelerator fault device. | [Storage and hardware faults](storage-node-faults.md) |

The [exhaustive effect registry](reference-plan.md#exhaustive-effect-registry)
and domain guides document every effect's top-level parameter shape, nested
closed variants, legal tuple, composition, capability, and family-level
evidence/continuation behavior. The [cookbook](cookbook.md) supplies reusable
authoring patterns. Code-backed tests synchronize effect names and descriptor
metadata; they do not validate explanatory prose or replace implementation
schema tests.

## Assertions and evidence inventory

| Surface | Purpose | Status |
|---|---|---|
| Temporal quantifiers | Express invariants, reachability, eventuality, and quiescent verdicts. | Packaged and public API. |
| Deterministic predicates | Observe lifecycle, network, console, guest marker, timer, I/O, and named truth state. | Packaged and public API; exact set is closed. |
| Guest markers | Report application semantics at an exact guest coordinate. | Packaged static guest emitter and live QEMU doorbell. |
| Adapter evidence | Record contributors, preconditions, application, capability, and result. | Production fault adapters. |
| Event log | Canonical scheduler, decision, observation, property, and evidence history. | Packaged output and artifact input. |
| Fingerprints | Compare deterministic machine and modeled state at admitted boundaries. | Packaged verification and certification gates. |
| Resolved-effect trace | Preserve authoritative effect work for locked replay and diagnosis. | Public API and reproduction/search artifact paths. |

## Continuation and exploration inventory

| Surface | Preserved identity/state | Status |
|---|---|---|
| Thin checkpoint | Scenario and schedule position without a complete live execution closure. | Model/API surface; not sufficient for arbitrary production restore. |
| Exact checkpoint | Whole-world QEMU state, adapter state, scheduler state, signal state, and authenticated dependencies. | Packaged save/resume and public API. |
| Reproduction artifact | Scenario, schedule, evidence, backend identity, critical payloads, and optional effect/signal material. | Packaged replay and triage. |
| Search frontier | Stable alternate choices reachable from an execution prefix. | Packaged bounded search and public API. |
| Hot-fork acceleration | Post-boot (`setup-complete`) template worlds and promoted decision-point (`NextChoice`) anchors in `HotForkAnchorCatalog` with transparent fallback to cold replay. | Packaged non-root local `search` and campaign daemon deployments; bit-identical to cold replay. See [Hot-fork acceleration](campaigns.md#hot-fork-acceleration). |
| Scenario family/corpus | Deterministic campaign inputs, coverage, findings, and lineage. | Packaged local fuzzing; fleet orchestration is API/certification-only. |
| Debug branch | Read-only canonical inspection or explicit non-canonical mutable descendant. | Packaged locally via ephemeral QEMU + gateway (`debug <ARTIFACT\|SAVEPOINT>`) and over daemon (`debug --session`). |
| Semantic deduplication (`--abstract-dedup`) | `soft` (deprioritize revisited abstract keys without pruning concrete states) or `hard` (prune revisited abstract keys). | Packaged via `--abstract-dedup <soft\|hard>` with guidance-capable formal oracles. See [Exploration](exploration.md#semantic-deduplication-and-formal-oracles). |

## Formal verification inventory

| Surface | Authority | Status | Documentation |
|---|---|---|---|
| Built-in Lean 4 live models (`--formal-model`) | `bin/crucible-model` (15 stateful models) | Packaged on local `run`, `search`, `replay`, `debug`, `campaign replay`, `campaign debug` (rejected with `--daemon`). | [Formal verification](formal-verification.md#built-in-lean-4-models), [Reference](reference-cli.md#formal-oracle-options) |
| External workload oracles (`--workload-oracle`) | `crucible.formal-oracle.v1`, `bin/spatial-pacing-oracle`, `share/crucible/formal` (`Crucible.Workload`) | Packaged Lean 4 SDK and language-agnostic stdin/stdout protocol (`ndjson` and `binary-v1`). | [Formal verification](formal-verification.md#writing-a-custom-workload-oracle) |
| Formal trace bus & enforcement | `--trace-profile`, `--trace-enable`, `--trace-disable`, `--oracle-mode`, `--oracle-encoding` | Packaged; pure observer bus (14 channels, fail-closed capability validation). | [Formal verification](formal-verification.md#attaching-live-oracles) |
| Offline differential verifiers | `crucible-model diff-run`, `diff-campaign`, `check-trace`, `replay` | Packaged; runs in userspace with zero host cgroup/quota/root provisioning. | [Formal verification](formal-verification.md#offline-verification-with-crucible-model) |

## Rejected and non-guaranteed surfaces

The following are not inferred as supported from nearby schema concepts:

- guest sensor, battery, power-supply, or cooling-device adapters;
- arbitrary host QEMU, KVM, passthrough devices, or host GPU fault injection;
- host `tc`, `netem`, namespaces, or load generators as deterministic inputs;
- incomplete cross-architecture guest asset triplets (AArch64 is natively
  packaged on `aarch64-linux` and supported cross-architecture on
  `x86_64-linux` when the full `CRUCIBLE_KERNEL_AARCH64`,
  `CRUCIBLE_ROOT_IMAGE_AARCH64`, and `CRUCIBLE_KERNEL_CMDLINE_AARCH64` triplet
  is supplied together; partial triplets fail closed);
- a raw-trace import CLI command;
- every local workflow over the daemon; or
- a general packaged distributed/fleet campaign operator.

Admission must fail closed when a scenario requests a rejected target or an
unavailable backend capability.

## Maintenance rule

When a user-visible registry or command changes, update this inventory, the
appropriate complete reference, at least one task guide where behavior changes,
and the documentation coverage tests in the same change. A new enum variant
that appears only in Rust source is incomplete feature work.
