# Formal model

The Lean 4 project in [`formal/crucible/`](../../../formal/crucible/lakefile.toml)
is the executable specification of Crucible's deterministic simulation core,
universal simulation node contract (`WorldActivationBarrier`), trace coverage
policy, and nine-program privilege and license boundaries.

[`Crucible.lean`](../../../formal/crucible/Crucible.lean) is the root of the
library. Every theorem is machine-checked on build (`autoImplicit = false`,
`warningAsError = true`, zero `sorry`), and the executable
`crucible-model` computes every vector and live oracle verdict directly from
the same Lean definitions the theorems reason about.

The project uses only Lean's core library and declares zero external Lake
dependencies. It is built hermetically from source by the AOS
[`lean4`](../../../pkgs/toolchain/lean4.nix) package and packaged as
[`crucible-model`](../../../pkgs/tools/crucible/crucible-model.nix) (Apache-2.0).

## Axiom audit

[`CrucibleAudit.lean`](../../../formal/crucible/CrucibleAudit.lean) runs
`#audit_crucible_axioms` (defined in
[`CrucibleAudit/Command.lean`](../../../formal/crucible/CrucibleAudit/Command.lean))
as part of the default Lake build. Elaboration fails if any declaration in the
`Crucible` namespace or any `Crucible.*` module depends on an axiom outside
Lean's standard three (`propext`, `Classical.choice`, `Quot.sound`). Platform
and cryptographic assumptions are stated explicitly as definitions and theorem
hypotheses rather than axioms.

In M0, the audit covers 1,594 `Crucible` declarations across 9 modules.

## Program table and boundary theorems

[`Crucible.Programs`](../../../formal/crucible/Crucible/Programs.lean) partitions
Crucible into nine cooperating programs across strict license, determinism,
observer, and run-authority boundaries:

| Program | Role | Must never | Modules | Commands |
| --- | --- | --- | --- | --- |
| `qemu-crucible` | Patched QEMU TCG emulator executing unmodified guest kernels under instruction-count virtual time. | Read host clock in core, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Core.Time`, `Crucible.Core.Trace` | `time-grid`, `trace-profile` |
| `crucible-qemu-plugin` | In-QEMU TCG plugin enforcing virtual-time ceilings, idle parking, shared-memory ring I/O, and white-box markers. | Read host clock in core, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Core.Order`, `Crucible.Core.Time`, `Crucible.Core.Trace` | `order-key`, `time-grid`, `trace-profile` |
| `crucible-guest` | Optional guest-side helper emitting white-box doorbell markers. | Link GPL QEMU, read host clock in core, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Core.Time`, `Crucible.Core.Trace` | `time-grid`, `trace-profile` |
| `crucible-qemu-host` | Apache-licensed host process supervising `qemu-crucible` over the versioned control socket and shared-memory ABI. | Link GPL QEMU, read host clock in core, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Core.Order`, `Crucible.Core.Time`, `Crucible.Core.Trace`, `Crucible.NodeContract` | `node-contract`, `order-key`, `time-grid`, `trace-profile` |
| `crucible-engine` | Single authoritative scheduler, scenario reducer, decision-RNG coordinator, fault engine, and activation barrier. | Link GPL QEMU, read host clock in core, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Core.Digest`, `Crucible.Core.Order`, `Crucible.Core.Rng`, `Crucible.Core.Time`, `Crucible.Core.Trace`, `Crucible.NodeContract` | `node-contract`, `order-key`, `rng-domain`, `time-grid`, `trace-profile` |
| `crucible-store` | Content-addressed store persisting domain-separated scenarios, checkpoints, extents, observations, findings, and campaign facts. | Link GPL QEMU, read host clock in core, mutate canonical state, hold run authority, or exceed published ceilings. | `Crucible.Core.Digest`, `Crucible.Core.Rng`, `Crucible.Core.Trace` | `rng-domain`, `trace-profile` |
| `crucible-daemon` | Control-plane daemon serving the RPC API and owning the single run-authority journal. | Link GPL QEMU, mutate canonical state, write committed objects, or exceed published ceilings. | `Crucible.Core.Trace`, `Crucible.NodeContract` | `node-contract`, `trace-profile` |
| `crucible-cli` | Operator CLI issuing control-plane RPCs and rendering read-only observations and traces. | Link GPL QEMU, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Core.Trace` | `trace-profile` |
| `cnp-provider` | Pluggable CNP/1 simulation node provider (QEMU-SIM, `gem5 + DMTCP`, or opt-in quantized KVM). | Link GPL QEMU, read host clock in core, mutate canonical state, hold run authority, write committed objects, or exceed published ceilings. | `Crucible.Core.Time`, `Crucible.NodeContract` | `node-contract`, `time-grid` |

Three shared foundation modules (`Crucible.Core.Machine`,
`Crucible.Core.Relation`, `Crucible.Programs`) stay disjoint from per-program
module lists (`shared_apart`). The table proves:

- `programs_distinct`, `modelCommands_distinct`, `allCommands_distinct`: no
  duplicate program or command names.
- `every_command_covered`, `every_program_specified`: every model command is
  assigned to at least one program, and every program names at least one module
  and vector command.
- `license_boundary_isolated`: only `qemu-crucible` and `crucible-qemu-plugin`
  may hold `linkGplQemu`.
- `determinism_core_pure`: only `crucible-daemon` and `crucible-cli` may hold
  `readHostClockInCore`.
- `observers_read_only`: `crucible-cli` and `crucible-guest` can neither mutate
  canonical state nor write committed store objects.
- `one_run_authority`: only `crucible-daemon` holds `holdRunAuthority`.
- `no_ceiling_bypass`: no program holds `exceedPublishedCeiling`.

Outside Lean, [`tests/formal/default.nix`](../../../tests/formal/default.nix)
runs `crucible-model replay vectors` and compares the `modules` and `commands`
arrays in `vectors/programs.json` against the actual `.lean` files under
`Crucible/` and `.json` files under `vectors/`, failing the check on any
omission or drift.

## M0 modules

### Core substrate (`Crucible.Core.*`)

- **[`Crucible.Core.Relation`](../../../formal/crucible/Crucible/Core/Relation.lean)**:
  reflexive-transitive closure (`Star`, `Star.invariant`, `Star.single`,
  `Star.trans`, `Star.head`) and reachability (`CanReach`, `CanReach.now`,
  `CanReach.after`, `CanReach.extend`).
- **[`Crucible.Core.Machine`](../../../formal/crucible/Crucible/Core/Machine.lean)**:
  reusable guarded `StepMachine` (`Allowed`, `apply`, `check`, `check_sound`,
  `attempt`, `replay`, `replayStrict`) together with `Refines` and `Simulates`
  for transporting safety invariants across refinements.
- **[`Crucible.Core.Time`](../../../formal/crucible/Crucible/Core/Time.lean)**:
  exact picosecond virtual time (`TICKS_PER_INSTRUCTION := 50`,
  `TICKS_PER_NS := 1000`), four-phase superdense `Position`
  (`boundaryControl < publication < delivery < reaction`) with strict total
  order and strictly advancing `reactionPublication`/`advancePs`, regular
  `QuantumGrid` (`contains_boundary`, `predecessor_le`, `le_successor`,
  `contains_iff_pred_eq_succ`), and fail-closed `TimingModel.verifyCeiling`
  that refuses off-grid ceilings on quantized nodes without silent rounding.
- **[`Crucible.Core.Rng`](../../../formal/crucible/Crucible/Core/Rng.lean)**:
  length-prefixed domain-separated `DecisionKey`
  `(rootSeed, domain, name, event?, pos)` matching
  `crates/crucible/crucible-determinism/src/lib.rs`, with proved preimage
  injectivity (`key_injective`), entity-insertion non-interference
  (`entity_insertion_noninterference`), fail-closed rejection of legacy
  `splitmix64-v1` (`legacy_splitmix64_rejected`), and a weakened `Rules`
  counterexample (`noLengthPrefix_collides`) proving that omitting length
  prefixes makes `("a", "bc")` and `("ab", "c")` collide.
- **[`Crucible.Core.Order`](../../../formal/crucible/Crucible/Core/Order.lean)**:
  canonical cross-node `DeliveryKey` `(virtualTime, consumer, producer, seq)`
  with proved strict total order (`lt_irrefl`, `lt_trans`, `lt_trichotomy`,
  `lt_asymm`, `le_antisymm`) and `canonicalSort`.
- **[`Crucible.Core.Digest`](../../../formal/crucible/Crucible/Core/Digest.lean)**:
  all 14 `ObjectKind` tags from `crucible-store` and length-prefixed
  `ContentTag` envelopes with proved injectivity and disjointness
  (`ObjectKind.disjoint`, `ContentTag.envelope_disjoint`).
- **[`Crucible.Core.Trace`](../../../formal/crucible/Crucible/Core/Trace.lean)**:
  14 typed `TraceChannel` values (`barrier`, `lifecycle`, `hot_fork_ckpt`,
  `ram_paging`, `storage_gc`, `campaign`, `shmem_rr`, `scheduler`,
  `net_frames`, `disk_io`, `fault_signal`, `triggers`, `guest_markers`,
  `search_graph`), 8 `TraceProfile` presets (`auto`, `off`, `lifecycle`,
  `workload_net`, `workload_storage`, `workload_full`, `engine_verify`,
  `full_debug`), and fail-closed `validateCoverage` with proved rejection
  theorems (`validateCoverage_rejects_missing_required`,
  `validateCoverage_rejects_insufficient_payload_cap`,
  `validateCoverage_ok_iff`).

### Node contract (`Crucible.NodeContract`)

[`Crucible.NodeContract`](../../../formal/crucible/Crucible/NodeContract.lean)
is a 6-part model of `WorldActivationBarrier` matching
`crates/crucible/crucible-engine/src/node_contract/barrier.rs`:

1. Explicit `BarrierState` (`pending | active | rolledBack | shutDown`) and
   strictly ascending `NodeEntry` table.
2. Events (`registerNode`, `activateAll`, `stepNode`, `pauseNode`,
   `captureCheckpoint`, `restoreCheckpoint`, `shutdownAll`) and structured
   `Refusal` reasons.
3. Sound executable guard (`check`, `check_sound`), transition function
   (`applyWith`), and `StepMachine` instance (`machine`).
4. Inductive invariant `Inv` enforcing strict ascending node IDs, zero active
   nodes outside `active`, and strict descending rollback/shutdown orders.
5. Proved safety and reachability theorems (`Inv.reach`,
   `no_active_after_rollback`, `no_step_outside_active`, `can_reach_active`,
   `can_reach_rolledBack`, `can_reach_shutDown`, `can_reach_shutDown_from_any`).
6. Weakened-rules counterexample (`skipReverseRollback_leaks_active_node`)
   demonstrating that omitting reverse rollback on partial activation failure
   leaves an active node leaked inside a `rolledBack` barrier.

## Trace profiles and `crucible.formal-oracle.v1`

`crucible-model` exposes both offline conformance vectors and a live oracle
protocol implemented in
[`Reference/Protocol.lean`](../../../formal/crucible/Reference/Protocol.lean):

```text
crucible-model COMMAND INPUT
crucible-model replay DIRECTORY
crucible-model record DIRECTORY
crucible-model check-trace [--framing ndjson|length-prefixed] MODEL
crucible-model serve [--framing ndjson|length-prefixed] MODEL
```

### Wire framing

Both `serve` and `check-trace` support two wire framings:

- **`ndjson`** (default): one UTF-8 JSON object per newline (`\n`).
- **`length_prefixed`**: a 4-byte big-endian unsigned byte length (`u32be`)
  followed by that exact number of UTF-8 JSON bytes (bounded at 64 MiB).

Clients can either launch with `--framing length-prefixed` or start in NDJSON
and upgrade in-band via `hello`: the `hello` reply uses the pre-switch framing
and every subsequent frame uses the negotiated framing.

### `serve` operations

- `hello`: verifies `"protocol": "crucible.formal-oracle.v1"`, negotiates
  `"framing"` (`"ndjson"` or `"length_prefixed"`), and reports supported ops.
- `reset`: reinitializes the model state from `"config"` and resets
  `step_count` to `0`.
- `step`: validates and applies `"event"`, returning `{"ok": true, ...}` on
  acceptance or `{"ok": false, "reason": ..., ...}` without mutating state on
  refusal.
- `step_batch`: applies `"events"` in order, stopping at the first refusal
  unless `"continue_on_error": true`.
- `query`: returns the full state snapshot or a single `"field"` projection.

### `check-trace` verification

`check-trace` streams trace records on `stdin` (either bare event objects
expected to succeed, `{"op": "reset", ...}`, or explicit expectation wrappers
`{"event": ..., "expected_ok": ..., "expected_reason": ...}`), checks every
step against the model's `StepMachine`, prints a JSON summary on `stdout`, and
exits `0` if and only if zero mismatches occurred.

## Building, checking, and packaging

- **Nix formal check**: `nix-build -A checks.formal.crucible` compiles
  `formal/crucible/`, verifies `#audit_crucible_axioms`, replays every vector in
  `formal/crucible/vectors/`, and checks `Crucible.Programs` against the source
  and vector trees.
- **Standalone package**: `nix-build -A pkgs.crucible-model` builds the
  Apache-2.0 `crucible-model` binary and installs the Lean sources and vectors
  under `$out/share/crucible/formal/`.
- **Suite integration**: [`pkgs/tools/crucible/crucible.nix`](../../../pkgs/tools/crucible/crucible.nix)
  symlinks `bin/crucible-model` and `share/crucible/formal`, exports a default
  `CRUCIBLE_MODEL` environment variable from the `crucible` wrapper, and records
  the model package in `$out/nix-support/crucible-build-info`.
