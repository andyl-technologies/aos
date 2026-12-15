# Formal verification

Crucible ships an executable Lean 4 formal verification stack alongside the
QEMU runtime. You can attach proven models directly to live simulations, audit
recorded traces and campaign stores offline, or write domain-specific workload
oracles whose invariants are checked at every quantum boundary without
perturbing deterministic execution.

The packaged `crucible` suite includes:

- `bin/crucible-model` — executable Lean 4 reference engine, offline
  differential verifiers (`diff-run`, `diff-campaign`, `check-trace`,
  `replay`), and 15 built-in live oracle models;
- `bin/spatial-pacing-oracle` — standalone pilot workload oracle compiled from
  `Crucible.Workload.SpatialPacing`; and
- `share/crucible/formal/` — the zero-dependency `Crucible.Workload` Lean 4 SDK
  and conformance vector suites.

The `$out/bin/crucible` runtime wrapper exports `CRUCIBLE_MODEL` pointing at
the packaged `crucible-model` binary unless you override it.

## When to use formal verification

Use Crucible's formal tooling in three situations:

1. **Live invariant checking** — attach built-in engine models
   (`--formal-model`) or application oracles (`--workload-oracle`) to local
   `run`, `search`, `replay`, `debug`, `campaign replay`, and `campaign debug`
   invocations to catch protocol, scheduler, storage, or workload violations at
   the exact violating quantum.
2. **Zero-provisioning offline auditing** — run `crucible-model diff-run`,
   `diff-campaign`, `check-trace`, and `replay` on recorded tapes, traces, and
   campaign stores with no root privileges, cgroup/quota provisioning, or
   campaign-executor deployment.
3. **Guided exploration and semantic deduplication** — attach a Lean 4 model of
   your workload's **intended behavior** (`Crucible.Workload.Guidance`) to
   `crucible search` with `--abstract-dedup` (`soft` or `hard`) to steer
   exploration straight toward invariant cliffs, identify high-value hot-fork
   anchors, and deduplicate equivalent abstract states.

## Built-in Lean 4 models

Pass `--formal-model <MODEL>` (repeatable) to spawn `crucible-model serve
<MODEL>` as a local sidecar. Every model evaluates the exact Lean 4 state
machine whose safety theorems are checked by the formal build.

| Model name | Required channel | Verified subsystem |
| --- | --- | --- |
| `node-contract` | `barrier` | Whole-world multi-node activation barrier and reverse rollback. |
| `shmem-rr` | `shmem_rr` | `NodeSlot` rendezvous, SPSC ring, control lifecycle, and RR boundary. |
| `rr-boundary` | `shmem_rr` | QEMU 8-state record/replay control boundary and fault active mask. |
| `ram-paging` | `ram_paging` | Paused-only host RAM paging and memory-budget permits. |
| `hot-fork` | `hot_fork_ckpt` | Hot-fork phase transitions and checkpoint epoch lifecycle. |
| `cnp-session` | `barrier` | CNP/1 envelope dispatch and peer-credential allowlist policy. |
| `scheduler` | `scheduler` | Horizon calculation, concurrent confluence, admission, held stop, and 8 MiB run journal. |
| `fault-signal` | `fault_signal` | Signal-binding two-phase commit and mirrored fault action sink. |
| `triggers` | `triggers` | Temporal quantifier verdict absorption and eventually-obligation deadlines. |
| `temporal-graph` | `search_graph` | Acyclic search-graph frontier and expansion invariants. |
| `storage-gc` | `storage_gc` | Content-store compaction and 7-tier campaign GC safety. |
| `authority` | `lifecycle` | Attempt compare-and-swap and run-arena authority transitions. |
| `campaign` | `campaign` | Campaign fact commits, budget caps, and fleet-equivalence views. |
| `control-session` | `lifecycle` | Session lifecycle, debug leases, and `DebugGateway` backend swaps. |
| `spatial-pacing` | `net_frames` | Two-node spatial network pacing (`TokenBucket`, `PriorityQueue`, `InFlightWindow`, `HandoverState`). |

`spatial-pacing` also optionally consumes `fault_signal`, `guest_markers`, and
`lifecycle` when enabled, and is shipped standalone as
`bin/spatial-pacing-oracle`.

## Attaching live oracles

Formal oracle flags are accepted on `run`, `search`, `replay`, `debug`,
`campaign replay`, and `campaign debug`. Because `--formal-model` and
`--workload-oracle` spawn local sidecar processes, combining them with a remote
`--daemon` target fails closed before execution begins.

```sh
./result/bin/crucible \
  --seed 0x2a \
  run scenario.toml \
  --formal-model scheduler \
  --workload-oracle ./result/bin/spatial-pacing-oracle \
  --trace-profile auto \
  --oracle-mode fail-closed \
  --oracle-encoding ndjson
```

### Trace profiles and channel overrides

Formal trace emission is a pure observer bus: enabling channels never mutates
simulation state or consumes RNG entropy.

- `--trace-profile <PROFILE>` (default `auto`) selects the baseline channel
  mask and payload prefix budget:
  - `auto` — compute the exact minimal channel mask and minimum payload caps
    advertised by every attached oracle during its `hello` handshake.
  - `off` — disable all formal trace channels.
  - `lifecycle` — `barrier`, `lifecycle`, `hot_fork_ckpt`, `ram_paging`,
    `storage_gc`, `campaign`.
  - `workload-net` — `lifecycle`, `net_frames`, `fault_signal`, `guest_markers`.
  - `workload-storage` — `lifecycle`, `disk_io`, `fault_signal`, `guest_markers`.
  - `workload-full` — `workload-net` plus `disk_io` and `triggers`.
  - `engine-verify` — `lifecycle` plus `shmem_rr`, `scheduler`, metadata-only
    `net_frames`/`disk_io`, `fault_signal`, `triggers`, and `guest_markers`.
  - `full-debug` — all 14 channels with 4,096-byte payload prefixes.
- `--trace-enable <CHAN[:CAP]>` and `--trace-disable <CHAN>` (both repeatable)
  adjust individual channels after profile selection. Channel names accept
  either `snake_case` or `kebab-case`: `barrier`, `lifecycle`, `hot_fork_ckpt`,
  `ram_paging`, `storage_gc`, `campaign`, `shmem_rr`, `scheduler`,
  `net_frames`, `disk_io`, `fault_signal`, `triggers`, `guest_markers`, and
  `search_graph`.
- Only payload-bearing channels (`net_frames` and `disk_io`) accept a non-zero
  `:CAP` byte prefix (for example `--trace-enable net_frames:512`). Specifying
  a non-zero cap on a non-payload channel, disabling a channel required by an
  attached oracle, or lowering a cap below an oracle's minimum fails closed
  before any VM starts.

### Enforcement modes, encoding, and deduplication

- `--oracle-mode <observe|break|fail-closed>` (default `observe`):
  - `observe` — record every violation without halting execution.
  - `break` — pause immediately at the violating quantum boundary so you can
    inspect machine state and the oracle's `causal_event_seqs` in `debug` (see
    [Debugging](debugging.md)).
  - `fail-closed` — abort immediately with a failing outcome and finding
    signature.
- `--oracle-encoding <ndjson|binary-v1>` (default `ndjson`) selects newline-
  delimited JSON or 4-byte big-endian length-prefixed UTF-8 JSON frames
  (`u32be len | json-utf8`).
- `--abstract-dedup <soft|hard>` (default `soft`) controls how guided
  exploration reacts to revisited `abstract_state_key` values from a
  guidance-capable oracle; see
  [Semantic deduplication and formal oracles](exploration.md#semantic-deduplication-and-formal-oracles).

### Guiding `search` with a Lean 4 workload model

Instead of exploring schedule branches blindly, a user-provided Lean 4 model of
**intended behavior** implementing `Crucible.Workload.Guidance` turns
`crucible search --strategy guided` into directed invariant hunting:

- `abstract_state_key` collapses concretely different traces that represent the
  same intended workload state so `--abstract-dedup soft` can deprioritize
  (or `hard` can prune) redundant revisits;
- signed `margins` measure headroom to each proven invariant boundary so the
  frontier prioritizes shrinking headroom straight toward invariant cliffs;
- `fork_interest.recommended_anchor` flags high-value decision points where
  promoting a [hot-fork anchor](exploration.md#hot-forking-during-search) lets
  sibling branches fan out directly at the cliff; and
- `adversarial_seeds` expose deterministic observation prefixes that drive the
  workload directly onto those high-interest boundaries.

```sh
./result/bin/crucible \
  --seed 0x2a \
  search scenario.toml \
  --strategy guided \
  --max-depth 64 \
  --max-states 256 \
  --on-violation collect \
  --workload-oracle ./result/bin/spatial-pacing-oracle \
  --oracle-mode fail-closed \
  --abstract-dedup soft
```

Use `--abstract-dedup hard` instead of `soft` when a tight `--max-states`
budget makes maximizing distinct abstract states more valuable than exploring
multiple concrete paths per abstract key.

## Offline verification with `crucible-model`

Every offline `crucible-model` subcommand runs purely in userspace with **zero
host cgroup, quota, root, or campaign-deployment provisioning**, making it
suitable for laptops and lightweight CI jobs.

- **`diff-run`** — replay a closed-world `crucible.guest-tape.v1` JSON tape
  (file path or `-` on stdin) through the Lean 4 `WorldReducer`, verifying
  exact 10-part BLAKE3 `StateRootV0` and event-log digests. Exit `0` confirms
  zero-byte divergence; exit `1` reports the divergent quantum, subsystem,
  field, expected/actual digests, and (with `--bisect`) the first divergent
  boundary:

  ```sh
  ./result/bin/crucible-model diff-run --verify-checkpoints run-tape.json
  ./result/bin/crucible-model diff-run --verify-every-quantum --bisect run-tape.json
  ```

- **`diff-campaign`** — audit a JSON campaign bundle (or `-` on stdin) or a
  live `objects/` + `refs/` store directory for `CampaignLineage` and oracle-pin
  integrity, branch-edge and finding digests, hot-fork continuations,
  `Fat == Thin` tape equivalence, `CRUCOBJE` closures, `ExactManifest` extents,
  and GC reachability:

  ```sh
  ./result/bin/crucible-model diff-campaign ./campaign-state/store
  ./result/bin/crucible-model diff-campaign campaign-bundle.json
  ```

- **`check-trace` and `replay`** — verify a JSON trace stream on stdin against
  any of the 15 built-in models (optional `--framing length-prefixed`, exit `0`
  iff zero mismatches), or replay the packaged conformance vectors:

  ```sh
  ./result/bin/crucible-model check-trace scheduler < scheduler-trace.jsonl
  ./result/bin/crucible-model replay ./result/share/crucible/formal/vectors
  ```

## Writing a custom workload oracle

You can write workload oracles either in Lean 4 using the packaged SDK or in
any language that speaks `crucible.formal-oracle.v1` over stdin/stdout.

### Lean 4 with `Crucible.Workload`

Point your Lake project at `$out/share/crucible/formal` and `import
Crucible.Workload`. The SDK provides canonical `WorldObs` wire decoders
(`Crucible.Workload.Env`), generic safety-transport theorems
(`Crucible.Workload.Spec`), reusable proven networking primitives
(`TokenBucket`, `PriorityQueue`, `InFlightWindow`, `HandoverState` in
`Crucible.Workload.NetQueue`), a proven crash-consistent `DurableLog`
(`Crucible.Workload.Storage`), guidance contracts
(`Crucible.Workload.Guidance`), and a drop-in CLI/protocol server
(`Crucible.Workload.serveMain`).

Once your `WorkloadSpec` proves `inv_init` and `inv_step`, its executable entry
point takes roughly ten lines (following the packaged `spatial-pacing-oracle`):

```lean
import Crucible.Workload

def main (args : List String) : IO UInt32 :=
  Crucible.Workload.serveMain
    MyWorkload.spec
    MyWorkload.stateJson
    args
    (resetState := MyWorkload.initFromJson)
    (guidance? := some MyWorkload.guidance)
```

Attach the compiled executable to any local `run`, `search`, `replay`, or
`debug` session:

```sh
./result/bin/crucible run scenario.toml \
  --workload-oracle ./build/my-workload-oracle \
  --oracle-mode break

./result/bin/crucible search scenario.toml \
  --strategy guided \
  --max-depth 64 \
  --max-states 256 \
  --workload-oracle ./build/my-workload-oracle \
  --oracle-mode fail-closed \
  --abstract-dedup soft
```

### Other languages (`crucible.formal-oracle.v1`)

Crucible launches `--workload-oracle <PATH>` as `<PATH> serve` and exchanges
JSON messages on stdin/stdout (`ndjson` by default, or `binary-v1` /
`length_prefixed` framing with 4-byte big-endian length headers):

1. `hello` — verify `"protocol": "crucible.formal-oracle.v1"`, negotiate
   framing, and advertise `oracle_id`, `oracle_digest`, `required_channels`,
   `optional_channels`, and `supports_guidance`.
2. `reset` — initialize oracle state from optional `"config"` and zero the step
   counter.
3. `step` / `step_batch` — evaluate incoming `FormalTraceEvent` objects. Return
   `{"ok": true, ...}` (optionally with `abstract_state_key`, `margins`,
   `fork_interest`, and `causally_relevant_seqs`) on acceptance, or a refusal
   naming `machine`, `invariant`, `failed_guard`, `reason`, and
   `causal_event_seqs` without mutating oracle state.
4. `query` — return current state or a named field projection (including
   `"guidance"` and `"adversarial_seeds"` when `supports_guidance` is `true`).

## Further reading

- [Formal model architecture and `Crucible.Workload` SDK](../../engineering/crucible/formal-model.md)
  ([Workload SDK](../../engineering/crucible/formal-model.md#m2-modules-crucibleworkload-user-sdk-and-spatial-pacing-oracle),
  [Lean-guided exploration](../../engineering/crucible/formal-model.md#m3-modules-lean-guided-exploration-crucibleworkloadguidance))
- [Formal model conformance matrix](../../engineering/crucible/formal-model-conformance.md)
- [Command-line reference: formal oracle options](reference-cli.md#formal-oracle-options)
- [Exploration](exploration.md), [Debugging](debugging.md),
  [Custom workloads](custom-workloads.md), and [Quickstart](quickstart.md)
