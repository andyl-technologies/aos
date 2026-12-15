# Scenarios

A scenario is an immutable, content-addressed test definition. It describes a
closed world and contains no live handles, host clocks, mutable process state,
or implicit host-tool lookup.

## The four layers

### World

The world declares VM nodes, logical links, deterministic link characteristics,
and device sub-nodes. Node configuration includes architecture, memory, vCPU
count, fixed 50-picosecond instruction clock, kernel command line, and ready-point policy.
`WorldNode::cmdline` is open: `World` validation accepts arbitrary
guest-interpreted kernel and application tokens, validates only `wcfg=`
(read-only content-addressed config trees), and treats `crucible.workload=` as
optional. Every byte of `cmdline` enters `World::id()` and `ScenarioDef::id()`.

The topology's objects are declared before the run. Signal bindings may change
route, association, availability, lifecycle, and isolation state during
execution, but they cannot create an undeclared VM, interface, segment, path,
or device.

### Plan

The plan declares the signal program, typed fault bindings, and timed or
condition-triggered control actions. Signals and mappings determine when an
effect contributes; control actions start or stop nodes, arm timers, create
savepoints, fork, log, or terminate the scenario. There is no separate fault
activation or healing command.

The plan is not the schedule. Probabilistic choices, competing events, and
exploration overrides are resolved into the schedule as the run executes.

### Properties

Properties are named temporal assertions over observations. The supported model
includes invariants and reachability-style quantifiers such as `always`,
`sometimes`, `eventually`, `after_quiescence`, and `reachable`.

The host assertion evaluator consumes deterministic observations such as node
lifecycle, modeled network events, guest console output, and structured
guest-assertion markers. Application and test code should normally report its
own semantic results with the static `crucible-guest` emitter (or its thin
library) and a declared `guest_marker` predicate. The QEMU plugin records the
doorbell marker at its exact retired-instruction count and the same assertion
evaluator publishes its `AssertionState` transition.

Use `console_match` when exercising an opaque or entirely prebuilt workload that
already prints a stable result. Use `network_match` for transport and topology
properties, not to infer an application result from plaintext protocol bytes.
This distinction keeps application assertions valid for encrypted protocols
while preserving a zero-guest-component black-box path.

The built-in partition-recovery, crash-restart, and fault-campaign examples use
this structured guest-assertion path for application semantics. Their host-side
graphs still own readiness, lifecycle, signal and binding state, timers, I/O
facts, and quiescence. The happy-path example remains the intentionally opaque
`console_match` reference case.

### Seed

The seed is part of scenario identity and roots every deterministic random
stream. A different seed is a different scenario execution identity, even when
the topology and plan are otherwise unchanged.

## Authoring surfaces

Use the Rust model API when a scenario is generated, composed from templates,
or checked into a Rust test. Construct a `World`, `Plan`, and `Properties`, then
pass them to `ScenarioDefForm::from_components`. Its `to_canonical_toml` method
produces the exchange form accepted by the CLI. The
[representative-scenario quickstart](quickstart.md) provides a complete generator.
For signal-driven experiments, [Authoring fault scenarios](authoring.md) covers
the additional `WorldFaultTopology`, `SignalProgram`, `FaultBinding`, target
resolution, and artifact-store steps.

`ScenarioBuilder` is useful when code only needs an immutable `ScenarioDef`
identity. Its `build` method does not retain the full form needed for TOML
serialization, so file generators should use `ScenarioDefForm` directly.

Canonical TOML is the CLI and storage format. Its top-level sections are:

```toml
[scenario]
# Content identity, seed, and application-random draw cap.

[world]
# VM nodes, I/O sub-nodes, and links.

[plan]
# Signal programs, typed bindings, and an event graph.

[properties]
# Named assertions.
```

This is a structural sketch, not a complete scenario: canonical documents carry
derived IDs and complete content-addressed artifact references. Generate them
through the Rust model rather than inventing IDs by hand. The CLI currently has
no command that exports a built-in scenario as TOML.

## CLI input resolution

Commands that accept `SCENARIO` resolve it in this order:

1. `blake3:<hash>` loads a canonical scenario object from `--store`.
2. An existing regular file is parsed as canonical UTF-8 TOML.
3. A recognized built-in name is materialized in process.
4. Any other value is rejected as a missing scenario.

The older `crucible-hash:<hash>` spelling is rejected for scenario input. Use a
`blake3:<hash>` DAG-store reference.

The built-in scenario names are:

```text
builtin:happy-path.scn
builtin:partition-recovery.scn
builtin:crash-restart.scn
```

`fault-campaign.fam` identifies the built-in scenario family where a command
accepts a family. Other spellings are rejected.

## Packaged guest assets

The Apache-2.0 `crucible-controller` binary cannot embed QEMU, plugin, kernel,
or fixture store paths across the Crucible/QEMU license boundary. Instead, the
packaged `crucible` suite installs `$out/bin/crucible` as a runtime wrapper
that exports default `CRUCIBLE_*` environment variables before invoking
`crucible-controller`.

Asset resolution follows strict precedence:

```text
CLI flag  >  CRUCIBLE_* environment variable  >  packaged wrapper default
```

### Guest asset and staging flags

Execution and inspection commands (`run`, `verify`, `save`, `resume`, `replay`,
`search`, `fuzz`, `debug`, and `serve`) accept first-class guest asset flags:

- `--root-image PATH`, `--kernel PATH`, `--initrd PATH`, `--kernel-cmdline STR`,
  and `--root-image-format raw|qcow2` override guest assets for the run.
- `--node-root-image <NODE=PATH>`, `--node-kernel <NODE=PATH>`, and
  `--node-initrd <NODE=PATH>` are repeatable per-node overrides for
  heterogeneous multi-VM topologies.
- `--stage <FILE_OR_DIR>` or repeatable `--stage <NODE>=<FILE_OR_DIR>` (with
  optional `--stage-cmd <CMD>`) packs host binaries or directories
  deterministically into `--store` and attaches them over read-only 9p on `run`
  and `verify` without building a custom ext4 image.
- `--run-state-root DIR` sets the writable durable run-state directory.

When no host-path flag or environment override supplies a node's asset and
`WorldNode::root_image`, `kernel`, or `initrd` carries a `blake3:<hash>`
reference, `ProductionVmLifecycleConfig` resolves the immutable blob from
`--store` and materializes it atomically as a `0o444` file under
`<run_state_root>/blob-assets/<blake3>.bin`.

### Environment variables

The packaged wrapper exports defaults for, and the CLI honors, these
environment variables:

```text
CRUCIBLE_KERNEL                  default guest kernel
CRUCIBLE_ROOT_IMAGE              default guest root image
CRUCIBLE_INITRD                  optional initrd
CRUCIBLE_KERNEL_CMDLINE          default kernel command line
CRUCIBLE_RUN_STATE_ROOT          writable durable run-state directory

CRUCIBLE_KERNEL_X86_64           architecture-specific kernel override
CRUCIBLE_ROOT_IMAGE_X86_64       architecture-specific root image override
CRUCIBLE_KERNEL_CMDLINE_X86_64   architecture-specific cmdline override
CRUCIBLE_KERNEL_AARCH64          architecture-specific kernel override
CRUCIBLE_ROOT_IMAGE_AARCH64      architecture-specific root image override
CRUCIBLE_KERNEL_CMDLINE_AARCH64  architecture-specific cmdline override

CRUCIBLE_NATIVE_GUEST_ARCHITECTURE  host-native guest arch (x86_64 or aarch64)
CRUCIBLE_DEBUG_GATEWAY              optional crucible-debug-gateway binary
CRUCIBLE_MODEL                      optional crucible-model formal oracle binary
```

The wrapper also exports `CRUCIBLE_QEMU` and `CRUCIBLE_PLUGIN` for the matched
QEMU/plugin pair. `CRUCIBLE_RUN_STATE_ROOT` (or `--run-state-root`) defaults to
`<artifact-dir>/run-state` (or `<campaign-state>/run-state` in `serve`) and
retains the per-run process manifest and lifecycle journal used to detect a
concurrent owner, contain an interrupted QEMU generation, and fail closed on a
corrupt recovery record. Every core command runs strictly non-root by default
without requiring host cgroup-v2 or ext4 project-quota setup.

## Workloads belong in the guest

Put workload selection, request counts, rates, and workload-specific seeds in
content-addressed guest configuration (`wcfg=`), staged 9p trees (`--stage`),
or `WorldNode::cmdline`. `World` validation accepts arbitrary guest-interpreted
cmdline tokens—only `wcfg=` is validated by `World`, and `crucible.workload=`
is completely optional (`httpd`, `httpget`, and `bench` are only helper
conventions for built-in example fixtures). Every byte of `cmdline` enters
`World::id()` and `ScenarioDef::id()`, keeping parameters deterministic and
content-addressed.

Crucible observes guest-originated network and I/O activity and applies modeled
faults to it. Host-side traffic generation would sit outside the deterministic
execution boundary. See [Run your own binary or library](custom-workloads.md)
for step-by-step instructions on 9p staging, custom ext4 root images,
multi-node role dispatch, and the non-root edit-run-verify-debug loop.

## Validation

Scenario parsing validates the complete definition before execution. Typical
failures include:

- duplicate node IDs or invalid link endpoints;
- link latency below the deterministic minimum, or jitter that crosses it;
- invalid loss or bandwidth values;
- references to missing nodes, links, assertions, signals, or bindings;
- invalid ready-point, vCPU, or instruction-count configuration;
- malformed content-addressed artifact references; and
- mismatched derived IDs in canonical TOML.

Malformed derived-ID diagnostics name the offending field, such as `world.id`.
When a derived ID is well formed but stale, the diagnostic prints both the
serialized value and the recomputed content hash so an authoring tool can
identify exactly which generated section changed. Do not copy the recomputed
hash into a hand-authored sketch: regenerate the complete canonical document
from `ScenarioDefForm` so all dependent identities remain consistent.

An invalid scenario exits with status `5`. Fix the definition; do not treat the
error as a backend failure.
