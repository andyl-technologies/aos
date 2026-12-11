# Host/plugin control protocol

Each QEMU node has one `AF_UNIX`/`SOCK_STREAM` socket pair (`SOCK_CLOEXEC`,
duplicated to child fd `QEMU_PLUGIN_CONTROL_FD = 3`) between
`crucible-qemu-host` and `crucible-qemu-plugin`. Like shared memory, it is a
public process protocol separating Apache host code from GPL QEMU code
([licensing.md](../../legal/licensing.md#crucibleqemu-process-boundary)). For
the operator-facing daemon RPC API, see [control-api.md](control-api.md).

Authoritative sources: `crucible-qemu-protocol/src/{lib,control_protocol_version.in,golden_vectors,codec_fuzz,plugin_setup_plan}.rs`,
`crucible-qemu-host/src/{host_setup,shutdown}.rs`, and
`crucible-qemu-plugin/src/{handshake,setup,teardown}.rs`.

## Control vs data plane

`RUNTIME_DATA_PLANE_CONTRACT` enforces strict separation: the control socket
carries **only** version handshake, one-time descriptor handover, setup
acknowledgement, and terminal `Quit`. Virtual time, ceilings, frame payloads,
and all per-quantum synchronization flow exclusively through shared memory
([shmem-abi.md](shmem-abi.md)) plus the wake eventfd. The control socket is
silent between `SetupAck` and `Quit`.

## Frame format and tag registry

Every frame is big-endian, length-prefixed, and hard-capped at
`MAX_FRAME_SIZE = 64` bytes (`length` = `1 + payload_len`, checked before
allocating):

```text
0..4  length   u32 BE (= 1 + N, <= 64)
4     tag      u8 (closed ControlTag)
5..   payload  N bytes (exact fixed length per tag; trailing bytes rejected)
```

| Tag | Name | Direction | Payload |
| --- | --- | --- | --- |
| `0xF0` | `Hello` | plugin -> host | `proto_version: u32`, `abi_version: u32` (8 B) |
| `0xF1` | `HelloAck` | host -> plugin | `proto_version: u32`, `abi_version: u32`, `slot_index: u32`, `node_count: u32` (16 B) |
| `0x01` | `Setup` | host -> plugin | `region_len: u64` (8 B) + 3 `SCM_RIGHTS` fds |
| `0x02` | `SetupAck` | plugin -> host | `status: u8` (`0` = ready, `1` = failed) (1 B) |
| `0x12` | `Quit` | host -> plugin | empty (`00 00 00 01 12`) (0 B) |

## Handshake, versioning, and descriptor handover

Two independent versions must match **exactly** (no range negotiation):
`CONTROL_PROTOCOL_VERSION = 3` (framing/tags) and `ABI_VERSION = 30` (shmem
layout).

```text
Plugin                                       Host
  |-- Hello(proto, abi_plugin) -------------->|  require exact proto & abi, slot < node_count
  |<-- HelloAck(proto, abi_host, slot, n) ----|  plugin checks exact versions & slot == launch arg
  |<-- Setup(region_len) + [shmem, wake, plan]|  map, validate header, register wake fd
  |-- SetupAck(0) --------------------------->|  host mints SchedulableNodeSetup
  |        ... run entirely via shmem (control socket silent) ...
  |<-- Quit ----------------------------------|  plugin marks STATUS_DONE, shuts QEMU down
```

### Three-descriptor `SCM_RIGHTS` handover

`Setup` is the only frame carrying ancillary data, always three fds in fixed
order (`SETUP_DESCRIPTOR_COUNT = 3`):

1. **Position 0 (`shmem_fd`)**: `memfd` sized to `region_len`, sealed
   `F_SEAL_SHRINK`.
2. **Position 1 (`wake_fd`)**: `eventfd(0, EFD_CLOEXEC)`.
3. **Position 2 (`plugin_setup_plan_fd`)**: `memfd` sealed
   `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL` holding the
   `CRUCSUP2` plan (28-byte BE header: magic `"CRUCSUP2"`, schema v2, header len
   28, total len `<= 36 MiB + 28`, app-random len `A`, selectable-catalog len
   `S`, followed by `AppRandomBranchPlanV1` and `SelectableCatalogPlanV4`).

`recv_setup_with_descriptors` allocates space for 4 fds to detect oversupply,
closes all received fds on any error (`MSG_CTRUNC`, `WrongDescriptorCount`,
wrong frame), and marks accepted fds `CLOEXEC`.

### Setup completion

On receiving `Setup`, `prepare_setup_completion` authenticates the sealed plan,
`MAP_SHARED`-maps `region_len` bytes, validates the region header
([shmem-abi.md](shmem-abi.md#setup-validation)), cross-checks `node_count` and
`slot_index`, and arms/registers the wake eventfd with QEMU. Any failure sends
`SetupAck(1)` and aborts. `send_ready_setup_ack` refuses to send `SetupAck(0)`
before wake-fd registration; the host never schedules a node without
`SchedulableNodeSetup` (`SetupAck(0)`), and admits fault-capability/target
manifests over the shmem fault ring immediately after.

## Lifecycle and run-phase silence

`ControlLifecycle` / `ControlLifecycleStream<S>` enforce the state machine
(`Disconnected -> Connected -> HelloSent -> HelloAcknowledged -> SetupSent ->
SetupAcknowledged -> RunningViaSharedMemory -> QuitSent`):

- Any inbound frame on the host during `RunningViaSharedMemory`, or any non-`Quit`
  frame on the plugin, fails closed (`ControlFrameDuringRun`).
- `QemuHostPluginSetup::assert_run_control_silent` uses nonblocking `MSG_PEEK`
  to verify zero pending bytes and an open peer during the run.
- Hot-fork children skip setup via
  `ControlLifecycleStream::restored_run_via_shared_memory` (accepting only
  `Quit`).
- Plugin teardown (`teardown.rs`) triggers only on `ShutdownRequested`,
  `HostQuit`, or `RunControlFault`, marking `STATUS_DONE`, sealing shmem access,
  and invoking QEMU shutdown.

## Shutdown escalation

`shutdown_qemu_child` (`crucible-qemu-host/src/shutdown.rs`) runs five rungs
with bounded per-rung waits (`QemuShutdownPolicy`), stopping early if the child
exits and continuing past rung failures:

```text
1. ControlQuit (send Quit) -> 2. QmpQuit -> 3. Sigterm -> 4. Sigkill -> 5. Reap (waitpid)
```

`Reap` always executes; a child still alive past `reap_wait` returns
`QemuShutdownError::LeakedChild`. Independently, `PR_SET_PDEATHSIG = SIGKILL`
prevents orphaned emulators if the host dies.

## Inertness, codec, golden vectors, and fuzzing

- **Inertness**: With sim off, no plugin loads, no socket is created, and zero
  frames are sent (`gate:qemu-inert`, [qemu-patch.md](qemu-patch.md)).
- **Pure codec**: `control_{encode,decode}_{plugin,host}_msg` reject empty/short/
  oversize frames, unknown or wrong-direction tags, wrong payload lengths, and
  trailing bytes, with round-trip `decode(encode(m)) == m`.
- **Golden vectors (`GOLDEN_CONTROL_VECTORS`, v3)**: Frozen literal byte arrays
  for all 5 control frames (plus `CRUCSUP2`, selectable catalog, and white-box
  doorbell vectors) verified byte for byte under `gate:abi-conformance`. Any
  protocol change bumps `CONTROL_PROTOCOL_VERSION` and regenerates vectors in
  the same commit.
- **Codec fuzzing (`codec_fuzz.rs`, `tests/codec_fuzz.rs`)**: 15 seeded
  adversarial regressions plus structure-aware generation asserting zero panics,
  typed rejections, and strict directional decoding.

Verified by `checks.crucible.phase2.protocol*` (`FrameFormat`, `Codec`,
`Handshake`, `DescriptorHandover`, `SetupCompletion`, `Lifecycle`,
`ShutdownEscalation`, `GoldenVectors`, `CodecFuzz`, `Inertness`) plus live
checks `phase2.qemuLivePluginInstall` and `phase2.qemuProductionSetupFailure`.
