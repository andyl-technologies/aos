# Quickstart

This walkthrough gets you running real deterministic QEMU simulations on an
ordinary Linux workstation in minutes — with **no root privileges, cgroup
setup, or ext4 project-quota provisioning**. You will build the Crucible suite,
generate a representative three-VM scenario, populate its object store, run a
bounded prefix with `--local`, verify determinism, and inspect the execution
locally.

If you want to run your own executable or test suite right away instead of the
example scenario, jump straight to
[Run your own binary or library](custom-workloads.md) after building the
package.

## Zero-setup local developer path (`--local`)

### 1. Build Crucible

From the repository root, enter `nix develop` or load the direnv environment,
then build the suite:

```sh
aos-dev build package crucible
```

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

Run the scenario with `--local` on your workstation:

```sh
./result/bin/crucible \
  --store .crucible/store \
  --artifact-dir .crucible/artifacts \
  run --local representative.scenario.toml \
  --until virtual-time \
  --max-virtual-time 1s \
  --max-quanta 10000
```

`--local` executes the real deterministic `qemu-crucible` backend without a
provisioned host deployment:

- It stores transient attempt state in a private `0o700` disk-backed
  `.crucible/artifacts/local-attempts` directory and defaults `run_state_root`
  to `.crucible/artifacts/local-run-state` (override with `--run-state-root`).
- It enforces `PR_SET_PDEATHSIG`, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_FSIZE`, and
  optional delegated `systemd --user` cgroup v2, and emits a notice on stderr.
- It tags retained evidence as `custody_tier=local-developer-unprivileged`
  while keeping `canonical_log` byte-identical with production replay.

A failed run retains evidence under `.crucible/artifacts`. Reaching either
modeled bound (`--max-virtual-time` or `--max-quanta`) reports timeout with
exit status `2`; that is expected for a bounded prefix, not proof of a property
violation. The fixture contains faults starting at eight seconds and properties
with later deadlines, so this short prefix does not exercise them. The
unattended local path accepts the default `--save-on never`; use `save --local`
when you want a durable savepoint.

### 5. Verify determinism

Run the same scenario twice locally and compare canonical fingerprints and
causal logs:

```sh
./result/bin/crucible \
  --store .crucible/store \
  --artifact-dir .crucible/artifacts \
  verify --local representative.scenario.toml \
  --runs 2
```

`verify` uses its own lifecycle bounds. Matching bounded outcomes confirm
reproducibility of those reductions without needing a provisioned host. You can
also diff two existing reproduction artifacts offline with
`verify --compare <a.crucible> <b.crucible>`.

### 6. Save and inspect locally (`debug --local`)

You can capture a resumable savepoint and attach the local debugger without
starting a daemon or provisioning a host:

```sh
./result/bin/crucible \
  --store .crucible/store \
  --artifact-dir .crucible/artifacts \
  save --local representative.scenario.toml \
  --at virtual-time \
  --max-virtual-time 100ms \
  --out .crucible/artifacts/prefix.savepoint

./result/bin/crucible \
  --store .crucible/store \
  --artifact-dir .crucible/artifacts \
  debug --local .crucible/artifacts/prefix.savepoint \
  --read-only
```

`debug --local` also accepts any retained `.crucible` reproduction artifact
(defaulting to `--at-failure`), supports time-travel verbs such as
`reverse-step` and `goto`, and can relay GDB via `attach-gdb` with the packaged
`./result/bin/gdb`. See [interactive control and debugging](debugging.md) for
the full command surface.

## Production and campaign host provisioning

`--local` is supported on `run`, `verify`, `replay`, `save`, `resume`, `debug`,
`search`, and `fuzz`. It conflicts with `--campaign-deployment` and `--daemon`,
and is deliberately unavailable on `serve`, `selftest`, and `campaign`.

When you need guarded production evidence (`custody_tier=production-guarded`),
a long-lived daemon (`crucible serve`), host qualification (`crucible selftest`),
or multi-tenant campaigns (`crucible campaign`), have an administrator
provision the dedicated cgroup-v2 root, ext4 `prjquota` `run_root`, distinct
non-root child UID/GID, and owner-only deployment file described in
[campaign host setup](campaigns-host.md#start-the-single-host-owner).

Switch from `--local` to the provisioned host by dropping `--local` and
selecting the deployment file and durable run-state root:

```sh
mkdir -p .crucible/run-state
export CRUCIBLE_RUN_STATE_ROOT="$PWD/.crucible/run-state"
export CRUCIBLE_CAMPAIGN_DEPLOYMENT=/path/to/campaign-executor.toml

./result/bin/crucible selftest

./result/bin/crucible \
  --campaign-deployment /path/to/campaign-executor.toml \
  --run-state-root "$PWD/.crucible/run-state" \
  --store .crucible/store \
  --artifact-dir .crucible/artifacts \
  run representative.scenario.toml \
  --until virtual-time \
  --max-virtual-time 1s \
  --max-quanta 10000
```

You can also place the deployment file at the default
`/etc/crucible/packaged-executor.toml` instead of passing
`--campaign-deployment` on each command.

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
