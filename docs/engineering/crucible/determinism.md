# Determinism contract

Crucible guarantees hermetic instruction-level determinism: for fixed
`(image, cmdline, seed, I)` — where `I` is an ordered list of inputs stamped
with exact logical delivery ticks — `run(image, cmdline, seed, I) = (S, T)`
produces a bit-identical retired instruction stream `S` and architectural-state
trajectory `T` (registers, guest RAM, emulated devices) across runs and
conforming hosts, independent of host CPU, load, scheduling, core count, or wall
clock.

Across nodes, state is the pure reduction `State(t) = reduce(ScenarioDef,
Schedule[0..t])` ([execution-model.md](execution-model.md#reduce-the-pure-meaning)).
Every entropy source is eliminated, pinned, or routed through one seeded
decision source — never compensated by record/replay or KVM (only single-threaded
TCG makes TSC, interrupts, entropy, and soft-float pure functions of inputs).
See [virtual-time.md](virtual-time.md) for time units and
[../../users/crucible/reproduction.md](../../users/crucible/reproduction.md) for
operator workflows.

## Contract A: intra-VM hermeticity

For one VM with `N >= 1` vCPUs, fixed `(image, cmdline, seed, N,
rr_switch_quantum)`, and fixed tick-stamped inputs `I`, the VM produces a
bit-identical aggregate-icount stream and trajectory `T` (including all vCPU
register files and the round-robin cursor; vCPU interleaving depends solely on
these inputs and schedule preemption decisions).

`crucible-determinism/src/contract_a.rs` models Contract A in isolation
(`ContractAConfig`, `CONTRACT_A_TICKS_PER_NS = 1_000`,
`CONTRACT_A_TICKS_PER_INSTRUCTION = 50`, `ContractADriver::run`,
`ContractATimeFingerprint`) without host time, transport, or scheduler.

## Contract B: injection determinism

The tick at which an external input becomes visible to a VM is a pure function
of virtual time and the scheduler's total order, never of host producer timing:

1. **Stamped delivery**: Every `FrameEntry` carries `delivery_icount` in band
   ([virtual-time.md](virtual-time.md#the-ceiling-handoff)); ring arrival time
   never determines visibility.
2. **Lookahead gating**: `authorize_advance_ceiling` fails loudly
   (`AdvanceReachesPossibleDelivery`) if a ceiling could pass an incoming
   delivery; late deliveries are hard errors, never smoothed over.
3. **Deterministic tie-break**: Simultaneous inputs sort by `ScheduledEventKey`
   / `FrameDeliveryKey` ([scheduling.md](scheduling.md#event-ordering)).
4. **One authoritative scheduler**: All time advancement and cross-node ordering
   flow through `SingleScheduler` ([scheduling.md](scheduling.md)).

## Entropy sources and elimination

| Category | Source | Elimination | Owner |
| --- | --- | --- | --- |
| CPU & RNG | `RDRAND`/`RDSEED`/`RNDR`, host CPU features, FPU | Fixed `-cpu` (x86_64 default `qemu64,-rdrand,-rdseed`; AArch64 default `cortex-a57,pmu=off`, rejecting `rndr` and requiring `pmu=off`), never `host`; TCG soft-float | Launch |
| CPU & RNG | Guest CSPRNG, QEMU PRNG, KASLR/ASLR, reset | 32-byte `fw_cfg` seed `opt/crucible/seed`, `virtio-rng-pci` + `rng-builtin`, `-seed <run_seed>` (seeds `qemu_guest_getrandom` + GLib PRNG; errors if absent under `sim`), deterministic zeroed RAM & reset; KASLR/ASLR stay enabled from seeded entropy | Launch, patch |
| Time | Idle warp, realtime TB deadlines | Disabled under `sim`; idle advances only via authorized jumps; TB budgets use `QEMU_CLOCK_VIRTUAL` only ([virtual-time.md](virtual-time.md#no-warp-and-no-realtime-budget)) | Patch, plugin |
| Time | TSC, RTC, timers (LAPIC/PIT/HPET/RTC), IRQs | `TSC = floor(logical_tick / 250)` ([virtual-time.md](virtual-time.md#guest-visible-clocks)); `-rtc base=2026-01-01T00:00:00,clock=vm`; picosecond `QEMU_CLOCK_VIRTUAL`; TB-boundary IRQ delivery | Launch, patch |
| vCPUs | MTTCG, switch timing, IPIs, hotplug, threads | `-accel sim,thread=single`, fixed `rr_switch_quantum` ascending rotation, deterministic `plan_deterministic_ipi_delivery` (sender icount + fixed latency rounded to RR boundary), fixed topology (no hotplug), synchronous handshake | Launch, patch, plugin |
| Devices | Async virtio BHs, interactive I/O, net/blk/9p, restore | `sim` dispatches virtio kicks on requesting vCPU (`rng-builtin` sync, `ioeventfd=off`), no interactive host input, Contract B + [io-subnodes.md](io-subnodes.md), paired raw+logical restore verified by replay oracle | Launch, patch, host |

### Validated launch profile

`LaunchProfileCandidate::try_into_deterministic` and
`validate_pre_spawn_qemu_launch_args` (`crucible-qemu-host/src/launch.rs`; see
[qemu-integration.md](qemu-integration.md#pre-spawn-validation)) fail closed on
`-cpu host`, `rdrand`/`rdseed`, KVM/HVF/WHPX/MTTCG/stock `tcg`, nonzero or
`auto` icount shift, `sleep`/`align != off`, unpinned RR quantum, host RTC or
`-realtime`, `/dev/*random` / `rng-random` / `rng-egd`, writable backing images,
guest-injected core content, or host interactive inputs.

`scenario_hash_material` encodes the validated profile as `crucible.launch.v3`
plus the full argv into scenario identity. Default baselines cover both
x86_64 (`qemu-system-x86_64`, `pc-q35-9.2`, `qemu64,-rdrand,-rdseed`, cmdline
`console=ttyS0 reboot=k panic=1 quiet`) and AArch64 (`qemu-system-aarch64`,
`virt-9.2`, `cortex-a57,pmu=off`, cmdline `console=ttyAMA0 reboot=k panic=1
quiet`); Crucible never requires `nokaslr` or guest-side entropy workarounds.

## Intended randomness: the seeded decision source

All intended randomness (faults, link jitter/loss, randomized workloads) draws
from one seeded source rooted at the 256-bit scenario `Seed`
(`crucible-determinism/src/lib.rs`):

- Algorithm: `keyed-blake3-v2` (`DecisionRng::new(0).fork("known-vector")` ->
  `0x1e76_8e32_8b90_978a`, `0x7227_aa57_219e_8e38`); 64-bit root derived under
  `crucible.model.seed-decision-rng-root.v1`, expanded into a world key via
  `BLAKE3.derive_key("crucible decision-rng keyed-blake3-v2 world-key", root)`.
  The legacy `splitmix64-v1` algorithm is recognized only to refuse it.
- Per-entity streams derive independent keyed BLAKE3 stream keys in distinct
  domains (`crucible.decision-rng.{name-hash,node-stream,link-stream,device-stream}.v1`),
  addressing draws by position (`counter`) or order-independent event identity
  (`event_in_domain`), so adding, removing, or reordering entities never
  perturbs peer streams. `DecisionStream::advance_by` skips in O(1).
- Every draw records as `Decision::RngDraw` in the `Schedule`.

**Ambient vs app-requested guest entropy**: Ambient `fw_cfg` / `virtio-rng`
entropy eliminates host nondeterminism and is opaque/non-branching. Optional
white-box app-requested draws ([guest-host-channel.md](guest-host-channel.md))
draw from per-node streams `app-random/node:<len>:<node>/stream:<len>:<tag>`,
record as decisions, and fail with `AppRandomDrawCapExceeded` past
`ScenarioDef::app_random_draw_cap`.

## Harness determinism and fingerprints

Host reduction-path code bans clocks, host RNGs, `HashMap`/`HashSet`, and
randomized hashers via `crates/clippy.toml` and `gate:harness-lint`
([engineering-standards.md](engineering-standards.md)).

- **Execution fingerprint sample**: Captured black-box on host request via
  `FingerprintSampleSlot` seqlock (`sample_gen` + odd/even `capture_request`;
  `sample_icount`, vCPU/RR state, 32-byte `ram_digest`, `device_state_digest`,
  `device_state_schema_digest` projected by the fixed manifest in
  `crucible-qemu-host/src/launch/fingerprint_projection.rs`, plus per-vCPU
  register digests for up to 8 vCPUs). Per-vCPU state crosses only here, never
  through `NodeSlot`.
- **Divergence localization**: Any mismatch is a defect, never a tolerance;
  `crucible-test-support/src/divergence.rs` localizes first differing decision,
  sample, and exact icount.
- **Replay oracle**: Structural proof that fat checkpoints hash equal to thin
  re-reduction ([execution-model.md](execution-model.md#the-replay-oracle)).

## Build identity, sim-off inertness, and guest non-modification

- **Build identity**: `pkgs/emulation/qemu.nix` emits
  `share/aos/crucible/qemu-build-identity.env` (`qemu_build_id` hashing source,
  `qemu.nix`, flags, patch, capability, shmem ABI version and header).
  `QemuLaunchArtifactIdentity::authenticate` requires QEMU and plugin agreement
  before launch; replay against a different build fails closed
  ([packaging.md](packaging.md)).
- **Sim-off inertness**: Patch controls gate on `current_accel_is_sim()` /
  `icount_crucible_sim_mode()`. With sim off, host forbids `-plugin`/control
  args and QEMU matches upstream across the checked corpus except deliberate
  picosecond virtual-clock VMState subsections (`apic`, `mc146818rtc`,
  `ich9_pm`, `hpet`, `i8254`, `serial`, `pckbd` + PIT nanosecond shadows; see
  [qemu-patch.md](qemu-patch.md)).
- **Guest non-modification**: Writes land only in `CopyOnWriteOverlay`s over
  `ByteIdenticalGenesis` backings (`guest_on_disk_mutation_policy=forbidden-by-launch-profile`);
  no in-guest agent or content is required.

## Scope and verification

**Non-goals**: MTTCG (no deterministic memory ordering), in-process host-code
nodes, an in-runtime exhaustive or symbolic model checker (Crucible instead
supports out-of-process `crucible.formal-oracle.v1` live trace oracles via
`--formal-model` / `--workload-oracle` and offline verification via
`crucible-model diff-run` and `crucible-model diff-campaign`; see
[formal-model.md](formal-model.md)), wall-clock benchmarking, and
record/replay as a determinism mechanism.

**Not guaranteed**: Cross-QEMU-build or cross-ABI-version replay; byte identity
outside the pinned sim-off corpus; launches bypassing the validated profile
(`-accel tcg`, KVM, host-backed devices); determinism of observational event-log
entries.

Verified by `checks.crucible.phase1.{gates.layer0Determinism,singleVmFingerprint,timeContractADeterminism,layer1Injection,decisionRng,adversarialHostFixture,gates.replayOracle,gates.divergenceBisect}`,
`phase2.{gates.anyGuest,gates.qemuInert,gates.patchMicrotests,qemuMultiVcpuLaunch,qemuPluginPreemption,qemuPluginAppRandomDoorbell,qemuPatchRegeneration}`,
and `phase4.gates.e2eDeterminism` ([testing-and-gates.md](testing-and-gates.md)).
