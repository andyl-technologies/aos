# Running Crucible

This page covers the local packaged-QEMU path. See [Daemon operation](daemon.md)
before using `--daemon`.

## Global options

Global options may appear before or after the subcommand, but placing them
before it makes examples easier to scan.

| Option | Purpose |
|---|---|
| `--seed <u64|hex>` | Set root entropy and override `CRUCIBLE_SEED`. |
| `--backend <auto|qemu>` | Select the local production backend. Default: `auto`. |
| `--daemon <addr>` | Route supported operations to an HTTP/2 daemon. |
| `--qemu <path>` | Select a patched QEMU binary explicitly. |
| `--plugin <path>` | Select the matching Crucible QEMU plugin explicitly. |
| `--store <path>` | Select the local content-addressed DAG store. |
| `--campaign-deployment <path>` | Explicitly opt into a local campaign-executor deployment TOML (`isolation = "unprivileged"` or `"guarded"`). |
| `--format <jsonl|json|table|markdown>` | Override terminal-aware trace or report rendering. |
| `--trace <path>` | Also write the canonical event log to a file. |
| `--artifact-dir <path>` | Select the failure/savepoint artifact directory. Default: `./.crucible`. |
| `-v`, `-vv` | Reserved for diagnostic verbosity. |
| `-q`, `--quiet` | Suppress non-essential standard output. |

`markdown` is valid for triage reports, not canonical event-log traces. The
daemon TLS options and each option's default are in the
[reference](reference-cli.md#global-options).

## Backend discovery

The packaged `$out/bin/crucible` executable is a runtime wrapper script around
the Apache-2.0 `crucible-controller` binary. To maintain the Apache/GPL process
boundary, `crucible-controller` contains **no** compile-time paths to QEMU, the
plugin, guest kernels, or fixtures; instead, the suite wrapper exports default
`CRUCIBLE_*` environment variables (`CRUCIBLE_QEMU`, `CRUCIBLE_PLUGIN`,
`CRUCIBLE_DEBUG_GATEWAY`, `CRUCIBLE_MODEL`,
`CRUCIBLE_NATIVE_GUEST_ARCHITECTURE`, `CRUCIBLE_KERNEL`, `CRUCIBLE_ROOT_IMAGE`,
`CRUCIBLE_KERNEL_CMDLINE`, and the host-native `*_X86_64` or `*_AARCH64`
triplet) whenever the caller has not already set them.

For QEMU, the plugin, and guest boot assets, resolution precedence is:

1. explicit CLI flags (`--qemu`, `--plugin`, `--kernel`, `--root-image`, etc.);
2. caller-supplied `CRUCIBLE_*` environment variables;
3. packaged defaults exported at runtime by the `$out/bin/crucible` wrapper.

Crucible does not search the host `PATH` for QEMU. It checks that QEMU is the
patched build, reads the installed build marker, reads the plugin's ELF marker,
and verifies build identity and shared-memory ABI compatibility before running.

`--backend auto` does not mean "use anything available." In a production build
it resolves to the validated QEMU backend or fails with status `4`.

## Execution isolation (non-root default vs. opt-in guarded)

Every core Crucible command — `run`, `verify`, `replay`, `save`, `resume`,
`debug`, `search`, `fuzz`, `selftest`, `serve`, `campaign`, `finding-bundle`,
and hot-fork — runs **strictly non-root by default** with zero flags, zero root
privileges, zero cgroup setup, and zero ext4 `prjquota` provisioning:

```sh
./result/bin/crucible \
  --seed 0x9f86d081884c7d65 \
  run scenario.toml
```

Execution isolation follows strict, explicit precedence:

1. `--campaign-deployment <PATH>` — explicit CLI opt-in (fails closed if
   missing, mutable, or invalid; conflicts with `--daemon`).
2. `CRUCIBLE_CAMPAIGN_DEPLOYMENT=<PATH>` — explicit environment opt-in (fails
   closed if empty, missing, mutable, or invalid).
3. Neither set — **unprivileged non-root default**. Crucible does not auto-read
   `/etc/crucible/packaged-executor.toml`.

### Storage paths in default non-root mode

- **`run_state_root`** defaults to `<artifact-dir>/run-state` (or
  `<campaign-state>/run-state` in `serve`), overridable via `--run-state-root`
  or `CRUCIBLE_RUN_STATE_ROOT`.
- **Attempt storage** auto-resolves to a private `0o700` disk-backed directory
  (never `tmpfs` or `ramfs`, preserving `O_DIRECT` compatibility and host RAM
  safety) in this order:
  1. `CRUCIBLE_LOCAL_ATTEMPT_ROOT` (fails closed if empty or RAM-backed);
  2. `<artifact-dir>/attempts` (or `<campaign-state>/executor-attempts` in
     `serve`) when disk-backed;
  3. `$XDG_CACHE_HOME/crucible/attempts` (or `$HOME/.cache/crucible/attempts`)
     when disk-backed;
  4. `/var/tmp/crucible-attempts-<euid>` when disk-backed.

### Unprivileged defense-in-depth (on by default)

Default non-root execution enforces layered host confinement on every QEMU
child without requiring root:

- private `0o700` pinned directories (`O_NOFOLLOW`), `PR_SET_PDEATHSIG(SIGKILL)`,
  `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`, `RLIMIT_FSIZE`, `SO_PEERCRED`, and
  strict `pidfd` reap-before-delete;
- pure-Rust **Landlock LSM** confinement (filesystem allowlist plus ABI v4 TCP
  denial while permitting `AF_UNIX` QMP, console, and plugin sockets, gracefully
  skipped on kernels without Landlock);
- **QEMU `--enable-seccomp`**
  (`-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=allow,resourcecontrol=deny`
  for VMs and `spawn=deny` for probes, gracefully probed);
- optional automatic attachment to a delegated `systemd --user` or
  `DelegateSubgroup` cgroup-v2 ancestor when present; and
- **unprivileged hot-fork** (QMP schema v4 optional cgroup placement,
  authenticating forked children via `pidfd` + `/proc/<pid>/stat` +
  `/proc/<pid>/exe`, while still enforcing `cancellation_fd` and `RLIMIT_FSIZE`).

### Opt-in guarded containment

When a shared or multi-tenant host requires distinct non-root child UID/GID
separation, a dedicated cgroup-v2 root (`cpu.max`, `memory`, `pids`), and ext4
`prjquota` per-slot storage quotas, opt into an owner-only version-2 deployment
file (`isolation = "guarded"`) via `--campaign-deployment` or
`CRUCIBLE_CAMPAIGN_DEPLOYMENT`. See [Quickstart](quickstart.md) and
[campaign host setup](campaigns-host.md#start-the-single-host-owner).

## Guest assets and 9p staging

`run`, `verify`, `save`, `resume`, `replay`, `search`, `fuzz`, `debug`, and
`serve` accept first-class guest asset and run-state flags, overriding
`CRUCIBLE_*` environment variables and packaged wrapper defaults:

- `--kernel <PATH>`, `--root-image <PATH>`, `--initrd <PATH>`,
  `--kernel-cmdline <STR>`, and `--root-image-format <raw|qcow2>` set default
  guest boot assets;
- repeatable `--node-root-image <NODE=PATH>`, `--node-kernel <NODE=PATH>`, and
  `--node-initrd <NODE=PATH>` supply heterogeneous per-node guest assets; and
- `--run-state-root <DIR>` selects the durable QEMU process-supervision root.

For lightweight workload iteration without rebuilding a root filesystem image,
`run` and `verify` also accept repeatable deterministic 9p staging flags:

```sh
./result/bin/crucible store pack-9p ./my-workload-dir
./result/bin/crucible run scenario.toml \
  --stage node-a=./my-workload-dir \
  --stage-cmd "/mnt/stage/run-workload"
```

Use `--stage <[NODE=]PATH>` to stage a host file, directory, or pre-packed
`crucible store pack-9p` artifact into all nodes or a single node, and
`--stage-cmd <CMD>` to execute a command inside the guest against the staged
mount. See [Custom workloads](custom-workloads.md) and the
[command-line reference](reference-cli.md#guest-asset-and-run-state-options).

To attach live Lean 4 or custom `crucible.formal-oracle.v1` invariant checkers
to local `run`, `search`, `replay`, or `debug` invocations (`--formal-model`,
`--workload-oracle`), see [Formal verification](formal-verification.md).

## Seed resolution

Run-capable commands resolve their seed in this order:

1. `--seed`;
2. `CRUCIBLE_SEED`;
3. one seed generated from host entropy before execution begins.

The resolved seed is then fixed as run identity. Host entropy is not consulted
again to make canonical execution decisions.

Pin seeds in CI and in any command transcript intended for reproduction:

```sh
./result/bin/crucible \
  --seed 0x9f86d081884c7d65 \
  run scenario.toml
```

## Terminal conditions and budgets

`run` and `resume` accept these terminal conditions:

- `quiescence` — stop when the scheduler becomes quiescent; this is the default.
- `virtual-time` — stop at the required `--max-virtual-time` budget.
- `property` — stop on a property verdict.
- `stopped` — stop only on an explicit stopped state.

Virtual-time budgets accept a positive integer followed by one of:

```text
ticks  tick  ns  us  ms  s
```

No suffix means ticks. One tick is one picosecond; 1,000 ticks are one
nanosecond. Fractional durations are not accepted.

`run` also accepts `--max-quanta <n>` as an independent scheduler-work bound;
`resume` does not currently expose that flag:

```sh
./result/bin/crucible \
  run scenario.toml \
  --until virtual-time \
  --max-virtual-time 1s \
  --max-quanta 10000
```

In the current unattended local QEMU `--until property` route, the discovery
stop is an assertion violation transition. Run-supplied virtual-time and quantum
limits are not translated into that discovery stop; lifecycle and deployment
limits still apply. Use `--until virtual-time` for a prefix bounded by the
explicit run budgets above.

Budget exhaustion is a timeout, not a property failure. A bounded run stops at
exactly the requested scheduler-quantum boundary unless it reaches another
terminal condition first; observer polling does not add extra quanta.

The CLI initializes its production QEMU lifecycle with a five-second
shared-timeline ceiling, a 10,000-quantum budget, and a 300-second wall-clock
deadline for each node step. These are distinct bounds: `--max-quanta` controls
scheduler work, and neither it nor `--max-virtual-time` raises the lifecycle's
virtual-time ceiling. Campaign-backed runs also require the deployment's
execution-quantum allowance to cover at least 10,000 quanta, or the requested
`--max-quanta` when larger. Live search and fuzzing use separate exploration
bounds.

A wall-clock deadline measures host completion, not guest time. Expiry is an
operational failure and cannot establish a property verdict. Campaign policies
separately support modeled attempt timeouts and an optional host watchdog; see
[campaign timeout semantics](campaigns-inputs.md#build-and-validate-inputs). A larger
virtual-time budget does not guarantee a longer wall-clock wait.

`run --save-on <fail|always|never>` controls terminal checkpoint
materialization on session routes that implement it. The default is `never`;
`fail` requests a non-passing outcome and `always` requests every outcome.
The current unattended local QEMU route accepts only `never` and rejects the
other policies before execution. Failure-artifact capture is separate from
savepoint creation. Use the dedicated `save` command when you need an exported
`.crucible-savepoint` handle at a chosen boundary.

## Output formats

Without `--format`, Crucible selects `table` when standard output is a terminal
and `jsonl` when output is redirected or piped. JSONL emits one canonical event
entry per line and ends with a `final_outcome` entry. `json` emits the same
entries as one document. `table` emits human-oriented summaries.

An explicit `--format` always wins. Use one in scripts whose output contract
must not depend on their execution environment.

`--trace` does not select a separate diagnostic trace. For backend runs, it
writes the canonical event-log rendering selected by `--format` without the
invocation-local `final_outcome` porcelain record that is appended to
machine-readable standard output. This makes a JSONL trace directly consumable
by `replay --check`:

```sh
./result/bin/crucible \
  --format jsonl \
  --trace run.jsonl \
  --quiet \
  run scenario.toml
```

With `--quiet`, the trace file is still written. For automation, prefer JSONL
plus exit codes instead of scraping table output.

`--format` and `--trace` apply to commands that produce canonical event or
report records. `serve` produces no canonical event stream of its own, so it
does not create a trace file; its startup endpoint is a human diagnostic that
`--quiet` suppresses. `completions` always writes the requested shell definition
to standard output and likewise has no trace stream. Completion generation only
reads the command schema; it does not resolve or validate unrelated runtime
globals such as `--seed`, `--daemon`, or backend discovery inputs.

State-transition notifications are a monotone live view: if an observer falls
behind during a long run, Crucible coalesces superseded states and continues from
the retained tail. Canonical event-log frames are never coalesced; losing one is
a hard streaming error so a trace cannot silently omit replay evidence.

## Artifacts and store layout

If `--store` is absent, the local DAG store defaults to:

```text
<artifact-dir>/store
```

The default artifact directory is `./.crucible`. Non-passing executions write
reproduction artifacts named approximately:

```text
repro-<failure-kind>-<digest>.crucible
```

Savepoints use:

```text
savepoint-<label>-<digest>.crucible-savepoint
```

Keep a savepoint handle with the DAG store that produced it. A self-contained
failure artifact embeds its critical reproduction material. Bare checkpoint
hashes are not accepted as portable resume or fork inputs.

## Exit codes

This table is the single definition of Crucible's process exit statuses; other
pages link here.

| Code | Meaning |
|---:|---|
| `0` | Passed, deterministic, gates green, or clean shutdown. |
| `1` | Property failure, divergence, replay mismatch, counterexample, or triage failure. |
| `2` | Virtual-time or scheduler-quantum timeout. |
| `3` | Crash, daemon/server failure, replay-oracle violation, or build-identity mismatch. |
| `4` | Backend discovery or configuration failure. |
| `5` | Invalid/unresolvable scenario, artifact, store object, or local I/O input. |
| `64` | Command-line usage error. |

The final machine-readable outcome includes both status and exit code. Scripts
should branch on the process status and retain the JSONL output for diagnosis.

## Self-test

The production self-test runner currently supports these live-QEMU gates:

```text
gate:single-vm-fingerprint
gate:any-guest
gate:qemu-inert
```

Run the default live subset with:

```sh
./result/bin/crucible selftest
```

`selftest` runs strictly non-root by default using the same isolation
resolution as `run` — no deployment file or host provisioning is required. When
`--campaign-deployment` or `CRUCIBLE_CAMPAIGN_DEPLOYMENT` is explicitly set,
each live probe validates and runs against that deployment (see
[campaign setup](campaigns-host.md#start-the-single-host-owner)).

To select gates explicitly, pass a comma-separated list:

```sh
./result/bin/crucible \
  selftest \
  --gates gate:single-vm-fingerprint,gate:qemu-inert
```

Other gates are exercised by repository checks; they are not all runnable from
the packaged production CLI.

Self-test results use the global output contract. `--format jsonl` emits
`selftest_gate` and `selftest_scenario` records followed by `final_outcome`;
`--trace <path>` writes the same rendering, and `--quiet` suppresses standard
output without suppressing that trace file.

## Shell completions

Generate completions for Bash, Elvish, Fish, PowerShell, or Zsh:

```sh
./result/bin/crucible completions zsh > _crucible
```

Install the generated file through the shell's normal completion mechanism.
Generation is offline and does not require backend discovery.
