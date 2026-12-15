# Operating Crucible

Crucible is AOS's deterministic multi-VM simulation harness for testing
arbitrary Linux binaries, libraries, and distributed services whose failures
depend on timing and event order. It boots guest machines under a patched build
of QEMU's software emulator (TCG, the Tiny Code Generator), advances them under
one authoritative scheduler, and records every decision needed to reproduce,
debug, and explore an execution. Every core Crucible workflow runs strictly
non-root out of the box on an ordinary Linux workstation with real defense-in-depth,
and scales cleanly to offline formal checks or opt-in guarded containment on
shared hosts.

## Pick your starting path

Crucible has two execution-isolation lanes. You do not need root privileges,
cgroup setup, or ext4 project quotas for any core workflow.

| Lane | Host setup | Commands and workflows | Isolation and defense-in-depth |
|---|---|---|---|
| **Default non-root (zero setup)** | None (ordinary Linux workstation) | Every core command (`run`, `verify`, `replay`, `save`, `resume`, `debug`, `search`, `fuzz`, `selftest`, `serve`, `campaign`, `finding-bundle`, and hot-fork) runs strictly non-root out of the box against real deterministic `qemu-crucible` — plus offline formal verification (`crucible-model diff-run`, `diff-campaign`, `check-trace`), `verify --compare`, remote `--daemon <addr>`, and hermetic Nix checks (`checks.crucible.*`, `checks.formal.crucible`). Defaults `run_state_root` to `<artifact_dir>/run-state` (or `<campaign_state>/run-state` in `serve`) and auto-resolves a disk-backed attempt root (never `tmpfs`/`ramfs`). | Private `0o700` pinned directories (`O_NOFOLLOW`), Landlock LSM (filesystem allowlist + ABI v4 TCP denial while permitting `AF_UNIX` QMP/console/plugin sockets), QEMU `--enable-seccomp`, `PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`, `RLIMIT_FSIZE`, `SO_PEERCRED`, strict `pidfd` reap-before-delete, and optional automatic attachment to a delegated `systemd --user` / `DelegateSubgroup` cgroup-v2 ancestor. |
| **Opt-in guarded containment (`--campaign-deployment` / `isolation = "guarded"`)** | Dedicated cgroup-v2 root (`cpu.max`, `memory`, `pids`), ext4 `prjquota` `run_root`, distinct non-root child UID/GID, and an explicit owner-only deployment TOML | Explicit opt-in via `--campaign-deployment <PATH>`, `CRUCIBLE_CAMPAIGN_DEPLOYMENT=<PATH>`, `serve --campaign-packaged-executor <PATH>`, or `aos.crucible.campaign.isolation = "guarded"` (with `deploymentFile`). Never auto-read from `/etc/crucible/packaged-executor.toml`. See [campaign host setup](campaigns-host.md#start-the-single-host-owner). | Adds kernel-enforced cross-UID/GID child separation, per-slot ext4 project quotas, and dedicated cgroup-v2 resource ceilings on top of the same deterministic QEMU execution. |

## First 2 minutes

- [Quickstart](quickstart.md) — build `crucible`, run `selftest` and the
  representative three-VM scenario non-root with zero flags, verify determinism,
  and inspect locally with zero host provisioning.
- [Run your own binary or library](custom-workloads.md) — stage any local file
  or directory into the stock guest with `--stage` and `--stage-cmd`, or boot
  custom `--root-image`, `--kernel`, and `--initrd` assets.
- [Formal verification and `diff-run`](formal-verification.md) — check traces
  and compare runs or campaigns against the Lean formal model with
  `crucible-model`.
- [CLI reference](reference-cli.md) — look up every command, global flag, and
  option.

## The model

A scenario has four independent inputs, and a run adds a recorded schedule of
decisions:

```text
ScenarioDef = World + Plan + Properties + Seed
Configuration = ScenarioDef + Schedule
State(t) = reduce(ScenarioDef, Schedule[0..t])
```

- **World** declares VM nodes, links, and their fixed configuration.
  `WorldNode::cmdline` is open: only `wcfg=` is validated, `crucible.workload=`
  is optional, and built-in names like `httpd`, `httpget`, and `bench` are
  example conventions rather than a closed workload list.
- **Plan** declares faults and actions that may affect the world; a
  **Schedule** records what actually happened.
- **Properties** grade the observed execution from the canonical event log.
- **Seed** is the root of every deterministic choice.

Key recurring terms are content-addressed BLAKE3 identities (`blake3:<64 hex>`),
fail-closed admission before any guest starts, scheduler quanta
(`--max-quanta`), independent reductions (`verify`), state fingerprints,
explorable frontiers, domain fault adapters, the optional guest-host white-box
channel, and self-contained `.crucible` reproduction artifacts. See
[Scenarios](scenarios.md) and the
[engineering glossary](../../engineering/crucible/glossary.md) for complete
definitions.

## When to use it

Crucible is a good fit when you need to:

- run arbitrary Linux binaries, libraries, or multi-node services under
  deterministic scheduling (using `--stage` / `--stage-cmd` for fast local
  staging or custom `--root-image` / `--kernel` / `--initrd` / per-node asset
  overrides);
- reproduce a distributed-systems failure from the same scenario and schedule;
- test partitions, loss, reordering, crashes, restarts, or deterministic I/O;
- compare repeated executions for canonical-log or fingerprint divergence; or
- branch from a known execution point, search a bounded schedule space, and
  retain self-contained findings.

It is not a real-time benchmark, a unit-test framework, or a general-purpose VM
manager. Application traffic originates inside the guests; Crucible schedules
and observes it rather than generating load from the host. Crucible is
experimental, and narrower surfaces (remote daemon fidelity, distributed
campaigns, and some debugging paths) are labeled explicitly in
[support boundaries](support.md).

## Prerequisites and packaging

- A Linux host supported by the repository flake (`x86_64-linux` or
  `aarch64-linux`) with Nix flakes enabled.
- Enough CPU, memory, and storage for the guest topology. Crucible runs QEMU
  TCG rather than KVM, so KVM is not required.
- `pkgs.crucible` natively supports both `x86_64-linux` (`qemu-system-x86_64`,
  `console=ttyS0`) and `aarch64-linux` (`qemu-system-aarch64`,
  `console=ttyAMA0`). Cross-architecture AArch64 guests also run on
  `x86_64-linux` when you supply the complete `CRUCIBLE_KERNEL_AARCH64`,
  `CRUCIBLE_ROOT_IMAGE_AARCH64`, and `CRUCIBLE_KERNEL_CMDLINE_AARCH64` triplet.

From the repository root, enter `nix develop` (or load direnv) and build the
suite:

```sh
aos-dev build package crucible
```

To preserve the Apache/GPL process boundary, the Apache-2.0
`crucible-controller` binary is forbidden from embedding QEMU, plugin, kernel,
or fixture store paths. Instead, `./result/bin/crucible` is a runtime wrapper
that exports the matched default `CRUCIBLE_*` environment variables (including
`CRUCIBLE_QEMU`, `CRUCIBLE_PLUGIN`, `CRUCIBLE_MODEL`, `CRUCIBLE_KERNEL`,
`CRUCIBLE_ROOT_IMAGE`, and `CRUCIBLE_KERNEL_CMDLINE`) before executing the
controller. The suite also includes `crucible-model`, `gdb`, `ssh`, and the
example scenario generators. Passing `--no-out-link` omits `./result`, so use
the returned store path in that case.

## First run

### Zero-setup non-root run (default)

Start immediately on any Linux workstation with zero flags and no root setup:

```sh
./result/bin/crucible selftest

./result/bin/crucible \
  --seed 0x2a \
  run builtin:happy-path.scn
```

When standard output is a terminal, Crucible renders a human-readable table;
when redirected or piped, it emits newline-delimited JSON. Pass `--format` to
fix the representation.

Other built-in inputs are:

```text
builtin:partition-recovery.scn
builtin:crash-restart.scn
fault-campaign.fam
```

The `.scn` names identify built-in scenarios; `fault-campaign.fam` identifies
the built-in family used by `fuzz`.

To run your own executable without building a custom root image, pass
`--stage <[NODE=]PATH>` and `--stage-cmd <CMD>` on `run` or `verify` (or
override guest images with `--root-image`, `--kernel`, `--initrd`,
`--node-root-image <NODE=PATH>`, `--node-kernel`, and `--node-initrd`). See
[Run your own binary or library](custom-workloads.md).

### Opt-in guarded containment

When a shared or multi-tenant host needs kernel-enforced cross-UID/GID child
separation, a dedicated cgroup-v2 root, and ext4 `prjquota` storage ceilings,
provision the resources in
[campaign host setup](campaigns-host.md#start-the-single-host-owner) and opt
into an owner-only deployment file explicitly with `--campaign-deployment` or
`CRUCIBLE_CAMPAIGN_DEPLOYMENT`. Crucible does not auto-read
`/etc/crucible/packaged-executor.toml`, and an explicit deployment path fails
closed if missing or invalid:

```sh
export CRUCIBLE_CAMPAIGN_DEPLOYMENT=/path/to/campaign-executor.toml

./result/bin/crucible selftest
./result/bin/crucible --seed 0x2a run builtin:happy-path.scn
```

`run_state_root` defaults to `<artifact_dir>/run-state` unless overridden with
`--run-state-root` or `CRUCIBLE_RUN_STATE_ROOT`.

## Operational workflow

1. Validate the packaged runner with `selftest` and start with `run` using an
   explicit seed and bounded terminal condition.
2. Inspect the event log and branch on the process exit code.
3. Use `verify` to compare independent reductions.
4. Replay any emitted `.crucible` failure artifact before changing the scenario,
   or compare traces against the formal model with `crucible-model diff-run`.
5. Use `save` / `resume` and `debug` to inspect a specific execution prefix, or
   `campaign branch` for authenticated alternate campaign decisions.
6. Run bounded `search` or `fuzz` only after ordinary runs are deterministic.
7. Cluster findings retained by a campaign snapshot with `triage`.

## Guide map

Start with the [quickstart](quickstart.md) or
[Run your own binary or library](custom-workloads.md), then use the remaining
pages by task.

**Start here**

- [Quickstart](quickstart.md) runs `selftest` and the representative three-VM
  scenario non-root with zero flags, verifies determinism, inspects locally,
  and shows how to opt into guarded containment.
- [Run your own binary or library](custom-workloads.md) covers staging local
  files or directories with `--stage` / `--stage-cmd`, custom guest images and
  kernels, and open `WorldNode::cmdline` workloads.
- [Guest Decision SDKs](guest-sdks.md) provides zero-dependency Rust, Python,
  Go, C, and Bash/POSIX `sh` SDKs for typed selectables, observational markers,
  and seeded randomness with automatic outside-Crucible fallback.
- [Formal verification and `diff-run`](formal-verification.md) explains
  `crucible-model` offline checks (`diff-run`, `diff-campaign`, `check-trace`),
  attached formal oracles, and `checks.formal.crucible`.
- [Support boundaries](support.md) distinguishes packaged operator features,
  public APIs, repository certification surfaces, model-only behavior, and
  deliberately rejected device concepts.
- [Scenarios](scenarios.md) explains scenario identity, authoring, and input
  resolution.
- [Running Crucible](running.md) covers default non-root vs. opt-in guarded
  isolation, backend discovery, seeds, terminal conditions, output, and exit
  codes.

**Author**

- [Authoring fault scenarios](authoring.md) walks through the complete
  World/topology/signal/binding/property/artifact pipeline.
- [Signal-driven faults](signal-driven-faults.md) explains how to model static,
  recorded, spatial, sporadic, shared-cause, network, storage, and node faults.
- [Signal programs](signals.md) documents all source, pure, and stateful signal
  families, their typing rules, bounds, checkpoint state, and replay contract.
- [Fault bindings](bindings.md) documents sampling, selectors, mappings,
  opportunity filters, phases, lifetimes, composition, search, and evidence.
- [Fault topology reference](topology.md) documents every fault-domain,
  network, storage, policy, and node-capability declaration.
- [Network faults](network-faults.md) covers route topology, directional
  outages, loss, delay, queues, forwarders, shared media, assertions, and
  replay.
- [Storage, node, and hardware faults](storage-node-faults.md) covers block,
  9p, lifecycle, CPU, interrupt, memory, clock, and accelerator effects.
- [Recorded signal inputs](recorded-signals.md) documents deterministic CSV,
  JSONL, PCAP, and PCAPNG import, provenance, storage, and runtime attachment.
- [Properties, observations, and verdicts](properties-and-evidence.md) explains
  the complete assertion vocabulary and how effect evidence becomes a verdict.
- [Fault experiment cookbook](cookbook.md) provides end-to-end patterns for
  outages, hazards, congestion, corruption, power loss, recordings, hardware,
  arrays, contacts, and bounded exploration.
- [Rust integration API](rust-api.md) maps scenario generation, production
  lifecycle, control clients, streaming, RPC, debug, and import surfaces.

**Run and reproduce**

- [Reproduction and branching](reproduction.md) explains `verify`, artifacts,
  `replay`, `save`, and `resume`.
- [Stores and artifacts](artifacts.md) distinguishes scenarios, DAG objects,
  checkpoints, handles, reproduction artifacts, findings, and reports.
- [Interactive control and debugging](debugging.md) covers local and remote
  interactive control, GDB attachment, and time-travel debugging.
- [CI](ci.md) shows a bounded, reproducible pipeline with retained failure
  artifacts.
- [Troubleshooting](troubleshooting.md) maps common failures to corrective
  action.

**Explore**

- [Exploration](exploration.md) covers bounded search, fuzzing, and triage.
- [Lazy campaigns](campaigns.md) covers the single-host campaign repository,
  verified import, lifecycle control, authenticated inspection, and current
  executor-attachment boundary. Its pages are
  [campaign inputs](campaigns-inputs.md),
  [owner and host setup](campaigns-host.md),
  [operating a campaign](campaigns-operating.md), and
  [store maintenance](campaigns-store.md).

**Operate**

- [Daemon operation](daemon.md) documents the remote control plane and its
  current fidelity limitation.
- [Campaign host setup](campaigns-host.md#start-the-single-host-owner)
  describes running `crucible serve` and `aos.crucible.campaign` non-root by
  default, plus opt-in guarded containment and deployment files.

**Reference**

- [Reference](reference.md) lists every command and option and the canonical
  scenario schema. Its pages are the
  [command-line reference](reference-cli.md), the
  [scenario and world reference](reference-world.md), and the
  [plan and property reference](reference-plan.md).
- [Feature coverage](coverage.md) inventories every packaged command, model
  surface, topology family, signal family, effect adapter, evidence path, and
  continuation workflow.
- [Certification examples](examples.md) maps supported domains to executable
  examples and named repository checks.

## Feature coverage map

| Goal | Start here | Exhaustive details |
|---|---|---|
| Build and run a first workload locally | [Quickstart](quickstart.md) | [Running Crucible](running.md) |
| Run your own binary, library, or custom guest image | [Run your own binary or library](custom-workloads.md) | [CLI reference](reference-cli.md) |
| Verify runs or campaigns against the Lean formal model | [Formal verification and `diff-run`](formal-verification.md) | [Formal model conformance](../../engineering/crucible/formal-model-conformance.md) |
| Audit whether a feature is documented | [Feature coverage](coverage.md) | Implementation registry and coverage tests |
| Decide whether a surface is operationally supported | [Support boundaries](support.md) | [Reference](reference.md) |
| Generate a signal-driven scenario | [Authoring fault scenarios](authoring.md) | [Signals and bindings](reference-plan.md#plans-signals-bindings-and-faults) |
| Declare fault-addressable objects | [Fault topology reference](topology.md) | [Canonical scenario reference](reference-world.md#canonical-scenario-document) |
| Simulate network failures | [Network faults](network-faults.md) | [Effect registry](reference-plan.md#exhaustive-effect-registry) |
| Simulate storage, VM, or hardware failures | [Storage, node, and hardware faults](storage-node-faults.md) | [Effect registry](reference-plan.md#exhaustive-effect-registry) |
| Use recorded physical or packet data | [Recorded signal inputs](recorded-signals.md) | [Trace API](../../../crates/crucible/crucible-engine/src/model/fault_signal/trace_import.rs) |
| Reproduce or explore a failure | [Reproduction and branching](reproduction.md), [Exploration](exploration.md) | [Command reference](reference-cli.md#command-line-interface) |
| Find a production-backed example | [Certification examples](examples.md) | Repository Nix checks and crate rustdoc |

## Stability and source of truth

Crucible is experimental, and its command surfaces may evolve. For current
command syntax, `crucible --help`, `crucible <command> --help`, and the Rust CLI
implementation are authoritative. This guide describes shipped behavior and
labels incomplete surfaces rather than silently promising future functionality.
