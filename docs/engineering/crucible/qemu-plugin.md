# The in-QEMU plugin

`crates/crucible/crucible-qemu-plugin` builds the GPL-2.0-only `cdylib` loaded
into QEMU via `-plugin` — the only Crucible code inside the emulator process.
It depends only on dual-licensed `crucible-qemu-protocol` and
`crucible-qemu-shmem` (never Apache-only host crates; see
[../../legal/licensing.md](../../legal/licensing.md)), communicates with the
host via [shmem-abi.md](shmem-abi.md) on the hot path and
[control-protocol.md](control-protocol.md) for setup/shutdown, and consumes the
patched QEMU APIs in [qemu-patch.md](qemu-patch.md#plugin-api-surface).

## Execution model and registration

Every simulation VM runs `-accel sim,thread=single` (`QEMU_PLUGIN_API_VERSION = 7`,
`MIN_SUPPORTED_VCPU_COUNT = 1`; `qemu_plugin_crucible_single_threaded_rr` must
confirm single-threaded RR, rejecting MTTCG with `MultiThreadedTcg`). Because
all vCPU callbacks serialize on one host thread — yet can re-enter (e.g., idle
advance firing a timer that triggers TX) — the plugin splits lifecycle/clock
state from immutable registration-time device callback state. Dedicated worker
threads handle run-phase control reads, teardown, and fingerprint capture via
typed messages without deciding virtual time.

### Arguments

`PluginArgs::parse` is total and fail-closed on missing, duplicate, unknown, or
malformed comma-separated `key=value` tokens:

| Key | Required | Meaning |
| --- | --- | --- |
| `simfd=N`, `slot=N` | yes | Control socket fd (3) and zero-based node slot (`< node_count`) |
| `fault_node_hash`, `process_generation` | yes | 32-byte lowercase hex target id and nonzero generation |
| `network_tx_next_seq`, `storage_completed_history_{epochs,gaps}` | yes | Authenticated TX sequence and bounded block-history limits |
| `shmemfd=N`, `wakefd=N` | no | Pre-inherited fds (both or neither; canonical fds come from `Setup`) |
| `whitebox=on\|off`, `whitebox_setup` | opt | Doorbell opt-in + required collision attestation when `on` |
| `campaign_marker_parking=on`, `app_random_*` | opt | Require `whitebox=on` |
| `coverage=on\|off`, `fingerprint=on\|off` | opt | Default `off` |

### Registration order and setup

Install preflights all required QEMU exports before socket I/O and steps
strictly through `CANONICAL_TIME_CONTROL_REGISTRATION_ORDER`:

```text
ParseArguments -> ControlHandshake (Hello/HelloAck, LaunchSlotMismatch check)
-> RequestTimeControl (single owner per VM) -> ReceiveSetup (3 SCM_RIGHTS fds)
-> MapSharedMemory (authenticate CRUCSUP2 plan, mmap region_len, validate header)
-> ArmWakeFd (register wake eventfd with QEMU) -> RegisterCallbacks
-> SendSetupAck(0) -> WaitBootBarrier -> FirstVisibleInstruction
```

Any pre-callback failure returns `QEMU_PLUGIN_INSTALL_ERROR`; failures after
callback registration begin send nonzero `SetupAck` and abort the process so
partially registered callbacks never run.

## Boot barrier

After `SetupAck(0)` and before the first visible guest instruction,
`PluginBootBarrier` publishes an idle wait for `BOOT_BARRIER_FIRST_GUEST_ICOUNT = 1`
and parks on the slot's `wake_signal` futex (no wall-clock timeout or sleep
fallback) until the scheduler publishes a nonzero `max_advance_icount` (which
initializes to 0). This ensures determinism from instruction zero.

## Time control and the idle hot loop

Once time control is acquired, virtual time (50 picosecond ticks per retired
instruction; [virtual-time.md](virtual-time.md)) advances only via retired
instructions up to `max_advance_icount` or explicit authorized idle jumps.
`ExactDeadlineReader` requires `qemu_plugin_clock_deadline_ps` (picosecond
`QEMU_CLOCK_VIRTUAL` deadline; `-2` -> `UnrepresentableDeadline`; no overshoot-
and-correct fallback).

### The idle hot loop

`VcpuHaltTracker` tracks exact per-vCPU halt state from QEMU idle/resume
callbacks; the node is idle only when **all** vCPUs are halted. On the
all-halted edge, `PluginIdleHotLoop` runs:

1. **Publish**: Write `current_icount`, `current_ns`, and bump `publish_gen`.
2. **Plan (`compute_idle_wake_plan`)**: Select earliest of (tie order: device,
   timer, inbound): `device_completion_deadline_tick` (while device I/O holds),
   minimum per-vCPU timer deadline (suppressed while device I/O holds without a
   published completion deadline), and peeked head inbound `delivery_icount`
   (fallback: scheduler ceiling). Records `IdleWakeCause`.
3. **Park**: Publish `idle_wake_icount` + `STATUS_IDLE`, wait via
   `qemu_plugin_crucible_wait_idle_wake` (releases BQL around one non-private
   futex wait on `wake_signal`, rechecks flags/ceiling, rescans RR state).
4. **Advance**: Enqueue authorized target via `qemu_plugin_advance_time_ticks`
   and return without mutating plugin clock; QEMU advances time, runs timers/BHs,
   and invokes `qemu_plugin_register_time_advance_cb` (`-EBUSY` rolls back and
   re-arms the all-halted edge).
5. **Commit (`complete_after_time_advance`)**: Verify completion matches pending
   target before advancing plugin clock or consuming rings. Resuming a vCPU
   while an idle advance is pending outside a control boundary is fatal
   (`ResumeWhileIdleAdvancePending`).
6. **Inject & Resume**: Inject all inbound frames with
   `delivery_icount <= current_icount`, republish `current_icount` /
   `current_ns`, and set `STATUS_RUNNING`.

## Round robin, preemption, network, and device I/O

- **RR & preemption**: Single-threaded RR rotates vCPUs ascending every
  `rr_switch_quantum` retired instructions (`aggregate_multi_vcpu_deadline` takes
  min over vCPUs). Scheduler preemptions arrive via the slot mailbox
  (`VCPU_SWITCH = 1`, `INTERRUPT_AT = 2`), validated strictly inside
  `[deadline, ceiling]`, injected via `qemu_plugin_inject_preemption`, and
  acknowledged only after QEMU accepts (never clamped or deferred).
- **Inbound RX (`InboundFrameRing`, `PluginNetworkRx`)**: Multi-ring deliverable
  frames sort by `(delivery_icount, src_node, seq)`. Past delivery ticks fail
  with `DeliveryAlreadyPassed` except an ABI-marked `FRAME_DELIVERY_RETAINED`
  ring head after QEMU RX backpressure (`qemu_plugin_net_inject` returns `0`
  dequeue, `1` retain in ring and retry every `NETWORK_RX_RETRY_INTERVAL_ICOUNT`
  up to 1024 attempts, `< 0` fail loud). Retained frames stay in the checkpointed
  shmem ring, never a QEMU-private queue.
- **Outbound TX**: `qemu_plugin_register_net_tx_cb` writes `FrameEntry` into
  `(slot -> SLOT_NET_ROUTER)` starting at `network_tx_next_seq`; payloads > 4608
  B, full rings, or sequence overflow fail loudly without truncation or drop.
- **Device I/O (`PluginDeviceIoFreeze`, `PluginBlockIo`, `ninep_io`)**: Non-`Copy`
  `DeviceIoRequestToken`s hold `device_io_active` across block requests (wire v4,
  `SLOT_BLK_IO`) and 9p bursts (up to 256 in flight, `SLOT_9P_IO`), suppressing
  periodic guest timers until the host publishes `device_completion_deadline_tick`
  ([io-subnodes.md](io-subnodes.md)).

## White-box, coverage, fingerprints, and teardown

- **White-box doorbell**: Off installs nothing; on traps `out 0xe7, al` (x86_64)
  or `hint #0x4c` (AArch64), reads/writes guest memory via plugin API at exact
  TB-derived icount ([guest-host-channel.md](guest-host-channel.md)).
- **Coverage**: Off registers no TB callback (zero hot-path branch); on hashes
  guest PC into a 65,536-slot per-vCPU scoreboard, firing the exact-count
  callback only on first-hit novelty and publishing to the dedicated coverage
  ring (observational; fingerprint-neutral).
- **Fingerprints (`fingerprint=on`)**: Side-effect-free boundary capture of all
  vCPU register files (`qemu_plugin_read_vcpu_regs`), RR cursor
  (`qemu_plugin_rr_cursor`), and RAM/device projections
  (`qemu_plugin_crucible_capture_fingerprint_material`).
- **Teardown**: Accepts only `ShutdownRequested`, `HostQuit`, or
  `RunControlFault`; marks `STATUS_DONE`, seals shmem access, and calls
  `qemu_plugin_request_shutdown`.
- **Ordering, unsafe, & fail-loud**: All shmem ops route through
  `PluginShmemOrdering` (Acquire/Release per ABI). `unsafe` is confined to C ABI
  adapters with `// SAFETY:` invariants; guest addresses are never dereferenced
  as host pointers; every determinism-critical failure logs and aborts rather
  than degrading to wall-clock fallback ([qemu-integration.md](qemu-integration.md#crash-detection)).

## Inertness

With sim mode off, the plugin is never loaded (`PluginInertnessObservation::sim_off`:
zero registrations, sockets, mappings, or patched QEMU calls). See
[qemu-patch.md](qemu-patch.md#inertness). Verified by crate unit tests,
`pkgs/emulation/crucible-qemu-plugin.nix`, and
`checks.crucible.phase2.qemu{LivePluginInstall,PluginRegistrationOrder,PluginTimeControl,PluginSynchronousIdleAdvance,PluginUnsafeBoundary,PluginFailLoud,LiveWhiteboxDoorbell,PreemptionInject}`
plus `phase6.basicBlockCoverage`.
