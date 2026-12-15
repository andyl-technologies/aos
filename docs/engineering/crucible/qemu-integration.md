# QEMU integration (host side)

`crates/crucible/crucible-qemu-host` is the Apache-licensed host driver that
builds deterministic QEMU command lines, spawns and supervises each QEMU child
process, completes plugin setup, speaks QMP, and exposes each VM to the
scheduler as a synchronous `Backend` / `SimulationBackend`. It never links QEMU
or includes QEMU headers; all Crucible exchanges cross the public process
protocols ([control-protocol.md](control-protocol.md),
[shmem-abi.md](shmem-abi.md); see [../../legal/licensing.md](../../legal/licensing.md)).
See [qemu-plugin.md](qemu-plugin.md) and [qemu-patch.md](qemu-patch.md) for the
in-QEMU side.

Crucible uses patched QEMU TCG (`-accel sim,thread=single`, 50 picosecond ticks
per retired instruction) rather than KVM so TSC, interrupts, soft-float, CPU
model, and entropy are pure functions of inputs
([virtual-time.md](virtual-time.md), [determinism.md](determinism.md)).

Authoritative modules in `crucible-qemu-host/src/`: `launch/`, `spawn.rs`,
`host_setup.rs`, `qmp/`, `node.rs`, `quantum/`, `mapped_quantum.rs`,
`async_driver.rs`, `crash_detection.rs`, `shutdown.rs`, `inertness.rs`, and
`realization.rs`.

## Three channel planes

Each `QemuNode` owns one `QemuNodeChild` (sole wait/reap authority) and three
channel roles (`QemuNodeChannels::roles`):

| Plane | Transport | Carries | Never carries |
| --- | --- | --- | --- |
| `PluginIpcControl` | `AF_UNIX` stream (child fd 3) | `Hello`/`HelloAck`, `Setup` (`SCM_RIGHTS`), `SetupAck`, `Quit` | Per-quantum timing or frames |
| `ShmemHotPath` | memfd (fd 4) + non-private futex + eventfd (fd 5) | Clocks, ceilings, idle wakes, SPSC frame/device/fault rings | Socket round trips |
| `QmpMachineControl` | QMP Unix socket (`-S`) | Capabilities, run-state, exact checkpoints, hot-fork staging, `quit` | Per-quantum progress |

Every ceiling publication issues a non-private futex wake and writes the wake
eventfd; the control socket is silent between `SetupAck` and `Quit`.

## Launch profile and command builder

`LaunchProfileCandidate::try_into_deterministic` produces a
`DeterministicLaunchProfile` with architecture-specific baselines for both
x86_64 (`qemu-system-x86_64`, `pc-q35-9.2`, `qemu64,-rdrand,-rdseed`, default
cmdline `console=ttyS0 reboot=k panic=1 quiet`) and AArch64
(`qemu-system-aarch64`, `virt-9.2`, `cortex-a57,pmu=off`, default cmdline
`console=ttyAMA0 reboot=k panic=1 quiet`). Common defaults are
`sim,thread=single`, 512 MiB, 1 vCPU, `rr_switch_quantum = 4096`,
`rtc_clock = vm`, `base = 2026-01-01T00:00:00`, `Deterministic` reset,
`CopyOnWriteOverlay` / `ByteIdenticalGenesis` or `NoBlockDevice`,
`HostSideOnly`, `NoInteractiveInput`, and paired `scenario_seed == run_seed`
with KASLR/ASLR enabled from seeded boot entropy.

Canonical prefix (`canonical_qemu_args`): `-nodefaults -no-user-config -display
none -monitor none -serial none -parallel none -machine <type> -m <mib>M -accel
sim,thread=single -cpu <canon> -smp <n> -icount
shift=0,sleep=off,align=off,rr_switch_quantum=<q> -rtc
base=2026-01-01T00:00:00,clock=vm -seed <seed> -fw_cfg
name=opt/crucible/seed,file=... -object rng-builtin,id=crucible-rng0 -device
virtio-rng-pci,... -append <cmdline>`.

`QemuLaunchCommandBuilder::build` enforces:

1. AOS store paths + content hashes for QEMU, plugin, kernel/firmware, root
   image, and initrd.
2. White-box options (`app_random_*`, `campaign_marker_parking`) require
   `whitebox=on`.
3. Exact fault-capability binding (`node_hash == fault_node_hash`, matching
   architecture binary and CPU model, plus exact register manifest in
   production).
4. CoW root overlay (`virtio-blk-pci` over read-only backing) + `vmstate` qcow2 +
   optional shmem block/9p/net/accelerator devices, output-only console socket,
   activation-only `org.aos.crucible.debug` virtio-serial port, and allowlisted
   diagnostic trace blocks (refused above 64 vCPUs).
5. Fixed plugin descriptors (`simfd=3,shmemfd=4,wakefd=5`, comma-free plugin
   path, nonzero `process_generation`, bounded storage history limits; see
   [qemu-plugin.md](qemu-plugin.md#arguments)).
6. Final argv validation and BLAKE3 digest over the `CRUCSUP2` plugin setup
   plan.

`scenario_hash_material_for_launch_command` folds `crucible.launch.v3`,
`crucible.qemu-vm-launch.v1`, and `crucible.qemu-launch-command.v3` (full argv
and manifests) into scenario identity.

## Pre-spawn validation

`validate_pre_spawn_qemu_launch_args` fails closed before spawn on:

- KVM/HVF/WHPX, any non-`sim` accelerator (including stock `tcg`), `thread=multi`
  or missing `thread=single`;
- missing `-icount`, nonzero/`auto` shift, `sleep`/`align != off`, unpinned/zero
  `rr_switch_quantum`, or zero `-smp`;
- `-cpu host`, enabled `rdrand`/`rdseed` (x86_64) or `rndr` / missing `pmu=off`
  (AArch64), `/dev/*random`, `rng-random`, `rng-egd`, `-realtime`, `-usbdevice`;
- host-facing network/chardev backends (only `none`, hostless `hubport`, and
  internal output-only chardevs allowed);
- RTC without `clock=vm` and an explicit fixed `base`.

### Multi-vCPU launch

All `smp_vcpus >= 1` vCPUs share one host thread under `-accel sim,thread=single`
and rotate ascending at `rr_switch_quantum` retired instructions (never QEMU's
adaptive realtime quantum). Default `4096` comes from the sweep in
`checks.crucible.phase0.s13RrSwitchQuantum`. The node keeps one aggregate icount
in `NodeSlot`; per-vCPU register files and RR cursor are captured in the
execution fingerprint.

## Spawn, descriptor passing, and setup handoff

`spawn_prepared_qemu_child_with_fds_in_directory_guarded` (`spawn.rs`) checks
sealed vCPU/RAM/writable-byte ceilings, creates `SOCK_CLOEXEC` control pair
(child fd 3), `F_SEAL_SHRINK` memfd (fd 4), and `EFD_CLOEXEC` eventfd (fd 5),
plus vmstate and root-overlay fds immediately after fd 5. In async-signal-safe
`pre_exec` (with `env_clear`, `/dev/null` stdin/stdout): join attempt cgroup ->
check cancellation eventfd -> `chdir` run dir -> drop to non-root +
`no_new_privs` -> `PR_SET_PDEATHSIG=SIGKILL` + `getppid()` race check -> `dup2`
fds 3/4/5 + image fds.

`QemuNodeChild::Drop` sends `SIGKILL` and polls up to `DROP_REAP_DEADLINE`
(5 s); `quarantine_orphaned_qemu_process` matches complete `/proc` identity
before signaling so reused PIDs are never killed.

`complete_qemu_host_plugin_setup` initializes the region image, executes
`Hello`/`HelloAck`, sends `Setup` with `[shmem_fd, wake_fd,
plugin_setup_plan_fd]`, accepts `SetupAck(0)` (`SchedulableNodeSetup`), and
admits fault-capability and target manifests over the shmem fault ring. The
plugin's boot barrier holds the guest until the scheduler publishes the first
ceiling.

## QMP client

`QmpClient<S: QmpTimeoutStream>` negotiates `qmp_capabilities` with `oob`,
supports `SCM_RIGHTS` for `getfd`, skips async events (max 1024/cmd), and
enforces `QMP_GREETING_TIMEOUT = 5 s`, `QMP_COMMAND_TIMEOUT = 5 s`, and
`QMP_MAX_LINE_BYTES = 1 MiB` (zero timeouts rejected; ambiguous boundaries poison
the stream with `QmpError::ConnectionPoisoned`). The command set is a closed
enum (`query-status`, `stop`, `cont`, `getfd`, `closefd`, `quit`,
`QMP_HOT_FORK_*`, `crucible-checkpoint-{capture,commit,abort,restore}`,
`query-crucible-checkpoint-epoch`, `x-crucible-adopt-launch-fdsets`); no
arbitrary JSON execution exists.

## Quantum hot path and bounded async driver

`QemuNode::advance_to_ceiling` runs exclusively through
`run_bounded_qemu_node_step` on the shmem plane (`ReadNodeReport ->
ComputeSchedulerCeiling -> StoreSchedulerCeiling -> FutexWake + eventfd ->
ObservePluginReport -> ReadCompletionReport -> frame rings`). Per-quantum QMP or
control-socket traffic is forbidden (`assert_qemu_quantum_hot_path_is_shmem_only`).

`QemuQuantumShmemHotPath` caps ceilings at the next inbound `delivery_icount`,
rejects past-floor frames without consuming them, orders due frames by
`(delivery_icount, src_node, seq)`, stamps emitted frames with `emit_icount`,
and records `QemuDeviceIoFreezeObservation` from `device_io_active`
([io-subnodes.md](io-subnodes.md#device-io-hold)).

`QemuAsyncDriverPolicy` requires non-zero budgets for `Handshake`, `QmpCommand`,
`ProcessEvent`, and `AdvanceCompletion` (`UnboundedAwait` if zero; optional
slice-renewing mode for long runs). Timeouts produce `BoundedAwaitTimeout` +
shutdown escalation — never retries — and host timing never enters ordering
decisions.

## Crash detection

`QemuNodeRunStatus` separates `IntendedCrashFault` (scenario fault) from
infrastructure `Crashed` (`QemuCrashCause`: `UnexpectedChildExit`,
`PluginIpcClosed`, `QmpDisconnected`, `BoundedAwaitTimeout`). Every crash uses
`QemuCrashHandling::ReportAndLocalize` (`retry_on_determinism_gate == false`).

Shutdown walks `ControlQuit -> QmpQuit -> Sigterm -> Sigkill -> Reap` with
bounded per-rung waits ([control-protocol.md](control-protocol.md#shutdown-escalation)).
Sim-off inertness (`assert_qemu_control_plane_inert`) forbids `-plugin`, control
sockets, and control frames when sim is off; see
[qemu-plugin.md](qemu-plugin.md#inertness) and [qemu-patch.md](qemu-patch.md#inertness).

Covered by `checks.crucible.phase2.{qemuLaunchBuilder,qemuLaunchValidation,qemuSpawnFdPassing,qemuQmpClient,qemuNodeWrapper,qemuAsyncDriver,qemuCrashDetection,qemuShutdownEscalation,qemuRrQuantumIcount}`.
