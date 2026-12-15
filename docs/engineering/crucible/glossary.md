# Glossary

Vocabulary used across Crucible code and engineering docs (paths relative to
`crates/crucible/` unless prefixed `pkgs/` or `tests/`). Note two historical
naming conventions: a **tick** is one logical picosecond even when an ABI field
is named `*_icount`, whereas **raw icount** always means QEMU's retired
instruction count; the device-I/O **hold** is implemented by
`PluginDeviceIoFreeze`.

## Model

- **`ScenarioDef` / `ScenarioDefForm`**: Immutable content-addressed run
  definition (`World` + `Plan` + `Properties` + `Seed` + measurements/selectables/
  `app_random_draw_cap`); `ScenarioDef` is the lightweight handle,
  `ScenarioDefForm` is the materialized storage/exchange form ([scenario-model.md](scenario-model.md)).
- **`World`**: Static topology of VM nodes, I/O sub-nodes, and links; derives
  participants, scheduling nodes, RNG streams, lookahead graph, and bake set.
- **`Plan`**: Declarative `EventGraph` + signal-driven `FaultSignalPlan` layered
  over a `World` (distinct from `Schedule`).
- **`Properties`**: Canonical bundle of named `AssertionDef`s ([assertions.md](assertions.md)).
- **`Seed`**: 256-bit root entropy feeding `DecisionRng`.
- **`Decision` / `Schedule`**: One resolved choice (`DeliveryOrder`, `RngDraw`,
  `Override`, `Preemption`, `Selection`) and the totally ordered sequence of
  decisions taken in a run.
- **`Configuration`**: `(ScenarioDef, Schedule)` — the sole identity-bearing
  state (`Configuration::genesis` has an empty schedule).
- **`reduce` / `try_step` / `instantiate` / `bake`**: Pure meaning
  `reduce(def, schedule) -> State`; non-executing edge append `try_step`;
  realization `instantiate(graph, config) -> RuntimeState`; one-time World boot
  to `ReadyPoint` (`bake`, [execution-model.md](execution-model.md)).
- **`ReadyPoint`**: Per-VM `t = 0` policy (`FixedIcount`, `NetworkIdle`,
  `ConsoleMarker`, `AgentSignal`; [execution-model.md](execution-model.md#the-ready-point)).
- **Reproduction artifact**: Self-contained `(ScenarioDefForm, Schedule)` bundle
  (`ReproductionArtifact`) that replays bit-identically; CLI `.crucible` files
  also pin producer build identity.

## Graphs and checkpoints

- **Spatial vs temporal graph**: The spatial graph is immutable `ScenarioDef`;
  the temporal graph (`TemporalGraph`) is the content-addressed DAG of
  checkpoints linked by schedule deltas ([execution-graph.md](execution-graph.md)).
- **Checkpoint (`Thin` vs `Fat`)**: DAG node storing `(parent, schedule_delta)`.
  Thin checkpoints (`state == None`) reconstruct by replay; fat checkpoints cache
  `MaterializedState` (VM snapshots, device overlays, scheduler state, RNG
  cursors, event-log offset) and must pass the replay oracle.
- **Genesis checkpoint**: Root checkpoint produced by `bake`.
- **Replay oracle**: Structural check verifying a fat checkpoint hashes equal to
  thin re-reduction from an ancestor (`TemporalGraph::replay_checkpoint`).
- **DAG store**: Content-addressed BLAKE3 object store (`crucible_engine::DagStore`
  for temporal graphs; `crucible_store::DagStore` for fleet/campaigns).
- **Frontier**: Either the scheduler frontier (min virtual time over
  non-terminal nodes) or the search frontier (unexpanded DAG checkpoints).
- **Content addressing**: Identifying immutable artifacts by canonical content
  hash (`ContentHash`).

## Determinism and time

- **Hermetic determinism**: Eliminating every entropy source at origin rather
  than compensating via record/replay ([determinism.md](determinism.md)).
- **Contract A / Contract B**: Contract A is intra-VM hermeticity (fixed inputs
  -> bit-identical instruction stream & state); Contract B is injection
  determinism (input visibility depends only on virtual time and total order).
- **Sim mode & launch profile**: Patched `-accel sim,thread=single` with
  validated `DeterministicLaunchProfile` (`crucible.launch.v3`); simulation
  controls are inert outside sim mode.
- **Decision RNG**: Seeded `keyed-blake3-v2` root (`DecisionRng`) forking
  per-entity streams by domain-separated keyed BLAKE3 derivation (legacy
  `splitmix64-v1` is recognized only to refuse it).
- **Ambient vs app-requested entropy**: Ambient `fw_cfg`/`virtio-rng` seeds the
  guest CSPRNG transparently; optional white-box app-requested draws record as
  `Decision`s capped by `app_random_draw_cap`.
- **Execution fingerprint / divergence bisection**: Black-box boundary digest
  (all vCPU registers, RR cursor, RAM, projected devices); bisection localizes
  first differing decision and exact icount under adversarial host profiles.
- **Build identity**: `qemu_build_id` (`pkgs/emulation/qemu.nix`) pinning QEMU
  source, flags, atomic patch, and shmem ABI.
- **Tick / logical tick / raw icount / virtual time**: 1 tick = 1 picosecond
  (`TICKS_PER_NS = 1000`, `TICKS_PER_INSTRUCTION = 50`). Logical tick =
  `raw_retired * 50 + idle_bias`; raw icount is retired instructions only.
  `SimDuration`/`SimOffset` separate spans from points.
- **Idle jump / idle bias / warp**: Authorized advance of a halted VM without
  retiring instructions (upstream QEMU host-time warp is disabled in sim mode).
- **Boot barrier**: Plugin wait before instruction 1 until the scheduler
  publishes a nonzero ceiling ([qemu-plugin.md](qemu-plugin.md#boot-barrier)).
- **Ceiling / exact local event / lookahead / horizon**: Ceiling is
  `max_advance_icount`; exact local events are host-known timers/I/O/triggers;
  lookahead is min inbound link latency (`>= MIN_LINK_LATENCY = 1 ns`); horizon
  is `min(exact_local, vt + lookahead)`.
- **Quantum**: Atomic scheduler step (`PICK -> RUN -> RESOLVE -> EMIT -> STEP`)
  and control boundary; **quiescence** means zero scheduler blockers remain.
- **Conservative PDES (CMB) & total order**: Chandy-Misra-Bryant non-rollback
  execution; cross-node total order is
  `(virtual_time, consumer, producer, sequence)` (`ScheduledEventKey`).
- **RR switch quantum**: Fixed retired instructions between single-threaded
  round-robin vCPU switches (default 4096).

## QEMU and transport

- **TCG & `sim` accelerator**: Tiny Code Generator software emulation under
  `-accel sim,thread=single` (KVM, MTTCG, and stock `tcg` rejected).
- **Atomic patch & plugin**: Single QEMU 11.1.1 integration patch
  (`pkgs/emulation/qemu-patches/crucible-qemu-11.1.1.patch`) and GPL `cdylib`
  `crucible-qemu-plugin` owning time control, device hooks, and white-box traps.
- **Shared-memory region, `NodeSlot`, SPSC ring, `FrameEntry`**: Versioned
  public process ABI (`CRUCSHM1`, `ABI_VERSION = 31`, pointer-free;
  [shmem-abi.md](shmem-abi.md)) carrying slots and 4,608-byte-max `FrameEntry`
  rings.
- **Control protocol**: Versioned Unix socket (`crucible-qemu-protocol`, v3) for
  handshake, 3-fd `SCM_RIGHTS` setup handover, and `Quit`
  ([control-protocol.md](control-protocol.md)).
- **Doorbell / black-box vs white-box**: Default black-box mode observes from
  outside; opt-in white-box mode (`WhiteBoxPolicy::Enabled`) traps `out 0xe7, al`
  (x86_64) or `hint #0x4c` (AArch64) ([guest-host-channel.md](guest-host-channel.md)).

## Nodes, observation, and control

- **Node & I/O sub-node**: Scheduling participant (`Vm`, `Disk`, `NineP`,
  `Network`, `ControlPlane`). I/O sub-nodes compute exact completion ticks with
  CoW overlays (block), path-hashed read-only 9P2000.L (9p), and lookahead links
  (network) ([io-subnodes.md](io-subnodes.md)).
- **Device-I/O hold**: `PluginDeviceIoFreeze` suppresses guest periodic timers
  while I/O is in flight without a host completion deadline
  ([io-subnodes.md](io-subnodes.md#device-io-hold)).
- **Event log**: Single content-addressed stream split by catalog kind into
  `Causal` (determinism-compared) and `Observational` entries ([event-log.md](event-log.md)).
- **Property quantifiers**: `Always`, `Sometimes`, `Eventually`,
  `AfterQuiescence`, `Reachable`.
- **Coverage**: Opt-in observational TCG basic-block coverage (fingerprint-neutral).
- **Session / state-space search / campaign branch**: Actor-owned live run
  ([session.md](session.md)); systematic temporal-graph expansion
  ([exploration.md](exploration.md)); `Decision::Selection` marked as an
  explorable typed choice.
- **Gate / phase / causal cone**: Named Nix check (`checks.crucible.<phase>.gates.<name>`)
  ordered across dependency tiers `phase0`–`phase7`/`phase9`
  ([testing-and-gates.md](testing-and-gates.md)); causal event-log slice sharing
  dependency keys with a failure anchor ([failure-triage.md](failure-triage.md)).
