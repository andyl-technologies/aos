# Quickstart

This walkthrough gets you running real deterministic QEMU simulations on an
ordinary Linux workstation in minutes — with **no root privileges, cgroup
setup, ext4 project-quota provisioning, or extra flags**. You will build the
Crucible suite, run `selftest`, generate a representative three-VM scenario,
populate its object store, run a bounded prefix, verify determinism, and inspect
the execution locally.

If you want to run your own executable or test suite right away instead of the
example scenario, jump straight to
[Run your own binary or library](custom-workloads.md) after building the
package.

## Zero-setup non-root path

### 1. Build and self-test Crucible

From the repository root, enter `nix develop` or load the direnv environment,
then build the suite and verify the packaged runner:

```sh
aos-dev build package crucible
./result/bin/crucible selftest
```

`crucible selftest` runs strictly non-root out of the box against real
deterministic `qemu-crucible` — no root privileges, cgroup root, or deployment
file is required.

The package builds cleanly on both `x86_64-linux` (`qemu-system-x86_64`,
`console=ttyS0`) and `aarch64-linux` (`qemu-system-aarch64`, `console=ttyAMA0`).
`./result/bin/crucible` is a runtime wrapper that exports the default
`CRUCIBLE_*` environment variables (including matched QEMU, plugin, kernel,
root image, and `CRUCIBLE_MODEL`) for the Apache-2.0 `crucible-controller`
binary. The package also includes `crucible-e2e-determinism-scenario` and
`crucible-model`.

### 2. Generate the canonical scenario

```sh
./result/bin/crucible-e2e-determinism-scenario \
  --emit-scenario > representative.scenario.toml
```

The generator uses the typed Rust model and computes every content identity.
Inspect the emitted TOML before running it; unknown fields and invalid closed
vocabularies fail closed before any guest boots.

### 3. Populate the object store

The scenario references immutable block and 9p objects. Install them into a
local content-addressed store:

```sh
mkdir -p .crucible/store
./result/bin/crucible-e2e-determinism-scenario \
  --populate-store .crucible/store
```

### 4. Run a bounded prefix locally

Run the scenario directly on your workstation:

```sh
./result/bin/crucible \
  --store .crucible/store \
  --artifact-dir .crucible/artifacts \
  run representative.scenario.toml \
  --until virtual-time \
  --max-virtual-time 1s \
  --max-quanta 10000
```

Crucible executes the real deterministic `qemu-crucible` backend strictly
non-root by default with layered defense-in-depth:

- It defaults `run_state_root` to `.crucible/artifacts/run-state` (override with
  `--run-state-root` or `CRUCIBLE_RUN_STATE_ROOT`) and auto-resolves a private
  `0o700` disk-backed attempt root (never `tmpfs`/`ramfs`, checking
  `CRUCIBLE_LOCAL_ATTEMPT_ROOT`, then `.crucible/artifacts/attempts`, then
  `$XDG_CACHE_HOME/crucible/attempts`, then `/var/tmp/crucible-attempts-<euid>`).
- It enforces pinned `O_NOFOLLOW` directories, pure-Rust Landlock LSM
  confinement (filesystem allowlist plus ABI v4 TCP denial while permitting
  `AF_UNIX` QMP/console/plugin sockets), QEMU `--enable-seccomp`,
  `PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`,
  `RLIMIT_FSIZE`, `SO_PEERCRED`, strict `pidfd` reap-before-delete, and
  optional automatic attachment to a delegated `systemd --user` cgroup-v2
  ancestor.

A failed run retains evidence under `.crucible/artifacts`. Reaching either
modeled bound (`--max-virtual-time` or `--max-quanta`) reports timeout with
exit status `2`; that is expected for a bounded prefix, not proof of a property
violation. The fixture contains faults starting at eight seconds and properties
with later deadlines, so this short prefix does not exercise them. The
unattended local path accepts the default `--save-on never`; use `save` when
you want a durable savepoint.

### 5. Verify determinism

Run the same scenario twice locally and compare canonical fingerprints and
causal logs:

```sh
./result/bin/crucible \
  --store .crucible/store \
  --artifact-dir .crucible/artifacts \
  verify representative.scenario.toml \
  --runs 2
```

`verify` uses its own lifecycle bounds. Matching bounded outcomes confirm
reproducibility of those reductions without needing any host provisioning. You
can also diff two existing reproduction artifacts offline with
`verify --compare <a.crucible> <b.crucible>`.

### 6. Save and inspect locally (`debug`)

You can capture a resumable savepoint and attach the local debugger without
starting a daemon or provisioning a host:

```sh
./result/bin/crucible \
  --store .crucible/store \
  --artifact-dir .crucible/artifacts \
  save representative.scenario.toml \
  --at virtual-time \
  --max-virtual-time 100ms \
  --out .crucible/artifacts/prefix.savepoint

./result/bin/crucible \
  --store .crucible/store \
  --artifact-dir .crucible/artifacts \
  debug .crucible/artifacts/prefix.savepoint \
  --read-only
```

`debug` also accepts any retained `.crucible` reproduction artifact (defaulting
to `--at-failure`), supports time-travel verbs such as `reverse-step` and
`goto`, and can relay GDB via `attach-gdb` with the packaged `./result/bin/gdb`.
See [interactive control and debugging](debugging.md) for the full command
surface.

## Opt-in guarded containment

Every core command — `run`, `verify`, `replay`, `save`, `resume`, `debug`,
`search`, `fuzz`, `selftest`, `serve`, `campaign`, `finding-bundle`, and
hot-fork — runs strictly non-root by default.

When a shared or multi-tenant host requires kernel-enforced cross-UID/GID child
separation, a dedicated cgroup-v2 root (`cpu.max`, `memory`, `pids`), and ext4
`prjquota` per-slot storage quotas, provision those host resources as described
in [campaign host setup](campaigns-host.md#start-the-single-host-owner) and opt
into an owner-only deployment file explicitly via `--campaign-deployment` or
`CRUCIBLE_CAMPAIGN_DEPLOYMENT` (Crucible never auto-reads
`/etc/crucible/packaged-executor.toml`):

```sh
export CRUCIBLE_CAMPAIGN_DEPLOYMENT=/path/to/campaign-executor.toml

./result/bin/crucible selftest

./result/bin/crucible \
  --campaign-deployment /path/to/campaign-executor.toml \
  --store .crucible/store \
  --artifact-dir .crucible/artifacts \
  run representative.scenario.toml \
  --until virtual-time \
  --max-virtual-time 1s \
  --max-quanta 10000
```

Pass `--run-state-root` or set `CRUCIBLE_RUN_STATE_ROOT` only when you want
live QEMU supervision state outside the default `<artifact-dir>/run-state`.

## Next steps

- [Run your own binary or library](custom-workloads.md) — stage local
  executables or directories with `--stage` and `--stage-cmd`, or boot custom
  guest images and kernels.
- [Formal verification and `diff-run`](formal-verification.md) — check traces
  and diff runs or campaigns against the Lean formal model with
  `crucible-model`.
- [Scenarios](scenarios.md) — author canonical scenarios, identities, and open
  guest command lines.
- [Signal-driven faults](signal-driven-faults.md) — model network, storage,
  hardware, and recorded-trace faults.
- [CLI reference](reference-cli.md) — complete command, flag, and option
  reference.
