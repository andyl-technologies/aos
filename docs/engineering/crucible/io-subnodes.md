# I/O sub-nodes

Crucible models block storage, a 9p filesystem, and directed network links as
deterministic simulation sub-nodes (`crates/crucible/crucible-device`) rather
than freezing guest clocks during host I/O. Every device computes an exact
completion tick (`delivery_icount = request_tick + latency_ns * TICKS_PER_NS`,
`TICKS_PER_NS = 1_000`, checked arithmetic -> `CompletionOverflow`) and
schedules its response as an exact local event in the unified
`(delivery_icount, src_node, seq)` total order (`FrameDeliveryKey`).

Authoritative sources: `crucible-device/src/{subnode,clock,block,ninep,netlink,fault,harness}.rs`,
`crucible-engine/src/device_subnode.rs`, `crucible-qemu-host/src/supervision/`,
and `crucible-qemu-plugin/src/{block_io,ninep_io,device_io,runtime/live_callbacks}.rs`.
See [shmem-abi.md](shmem-abi.md) for ring geometry and
[scheduling.md](scheduling.md) for horizon composition. (All `*_icount` fields
hold logical ticks.)

## Uniform lifecycle (`IoSubNode` and `IoCore`)

`IoSubNode` supplies `compute(&Request)`, `LatencyModel`, and transactional
checkpoint/restore; `IoCore` owns `VirtualClock`, bounded queues, the
`FrameDeliveryKey`-ordered `InflightQueue`, and the shmem ring bridge:

```text
ARRIVE   enqueue_request(t)           -> inbox
COMPUTE  process_inbox(device)        -> (status, payload) + delivery_icount -> InflightQueue
         next_exact_local_event()     = inflight head delivery_icount
DELIVER  advance_to(limit)            -> clock = limit (ClockRegression if < clock), drain <= limit
```

COMPUTE may run at any wall-clock instant; architectural visibility depends
solely on `delivery_icount`. Backpressure on full outboxes/rings (`QueueFull`)
requeues undelivered responses at their original ticks — never dropping,
reordering, or retiming. `IoCore::process_shmem_inbox` wakes the producer when
slots free; `advance_to_shmem_with_commit_status` publishes due `FrameEntry`s
and wakes the consumer via `wake_for_frame_delivery`. On the plugin side,
`PluginBlockIo::poll_response` returns `NotReady` whenever
`head.delivery_icount > current_icount`.

## Block device sub-node

- **Base + CoW overlay (`block/overlay.rs`)**: `BaseImage` is read-only bytes +
  BLAKE3 hash. `CowOverlay` stores 4 KiB pages in `BTreeMap<u64, [u8; 4096]>`
  and `dirty: BTreeSet<u64>` (zero unordered iteration). Out-of-range accesses
  fail with `OutOfRange`; `flush` is a no-op; `checkpoint_boundary` clears
  `dirty` so successive snapshots carry disjoint `OverlayDelta`s (with per-page
  BLAKE3 hashes). `materialize()` merges overlay onto a copy of `BaseImage`
  without mutating the base.
- **Wire ABI v4 (`BLOCK_ABI_VERSION = 4`)**: Little-endian, strict zero
  reserved bytes, no version downgrade.
  - `BlockRequest` (28 B header: `op` 0=read/1=write/2=flush/3=get_length/4=discard,
    `version=4`, `_reserved`, `epoch: u64`, `request_id: u32`, `offset: u64`,
    `count: u32`, optional write payload).
  - `BlockResponse` (20 B header: `status` 0=`Ok`, 1=`Error` [1-byte
    `BlockErrorCode` 1..=11], 2=`TransportReset`, 3=`DuplicateIgnored`,
    4=`DuplicateProtocolError`, 5=`RetryPreserveId`, 6=`RetryNewId`,
    7=`DropCompletion`; `version=4`, `_reserved`, `epoch`, `request_id`,
    `count`, payload).
  - Largest read: `MAX_FRAME_DATA (4608) - 20`. Uses `SLOT_BLK_IO` rings only.
- **Latency & snapshots**: Saturating integer math (`read/write/discard`:
  `base_ns + per_byte_ns * count`; `flush`/`get_length`: fixed ns; decode errors
  use read floor). `BlockSnapshot` (cap 1 GiB) stores `IoCoreSnapshot`,
  `base_hash` (never base bytes), `device_length`, `overlay_delta`,
  `full_pages`, `dirty`, `storage_faults`, and `BlockLatency`; restore rejects
  base hash/length mismatches (`BaseMismatch`).

## 9p filesystem sub-node

Read-only `9P2000.L` server (`crucible-device/src/ninep/`) over an immutable
`FsTree` (`crucible.device.ninep.fs-tree.v1\0`; tags 0=dir sorted children,
1=file, 2=symlink; max nesting 1024; rejects `.`, `..`, `/`, NUL, duplicates, or
unsorted names):

- **Deterministic identity**: `qid_path` = low 8 LE bytes of BLAKE3 over
  length-prefixed path components (`Qid::FIXED_VERSION = 1`). Sorted `BTreeMap`
  `readdir`; fixed attributes (`uid=gid=0`, zero timestamps, mode `0o555`,
  `BLOCK_SIZE = 4096`, `STATFS_MAGIC = 0x53465039`, `STATFS_NAMELEN = 255`).
- **Message set (`size[4] type[1] tag[2] body`)**: Serves `Tversion`,
  `Tattach`, `Twalk`, `Tlopen`, `Tread`, `Treaddir`, `Tgetattr`, `Treadlink`,
  `Tclunk`, `Tstatfs`, `Tflush`, `Txattrwalk`, `Tfsync`. Mutating ops return
  `EROFS`, unknown `ENOSYS`, malformed `EINVAL`, oversize `EMSGSIZE` via
  `Rlerror`. `Tversion` accepts only `"9P2000.L"`, clamping `msize` to
  `[MIN_MSIZE, MAX_FRAME_DATA]` and resetting the `BTreeMap` fid table.
- **Snapshots & latency**: `NinepSnapshot` (cap 512 MiB) captures `IoCore`,
  `msize`, `negotiated`, sorted `fids`, `NinepLatency` (`control_ns`/`data_ns`
  + `per_byte_ns * frame_len`), and signal-driven 9p fault state.

## Network link sub-node and device randomness

`NetLink` (`crucible-device/src/netlink/`) models directed edge `A -> B` over
`SLOT_NET_ROUTER`:

- Applies `LinkFaults` in fixed order with exact integer `Probability` (zero
  floats): `max(base_latency + added_latency, MIN_LINK_LATENCY)` -> bandwidth
  serialization -> jitter draw -> reorder draw -> past-delivery guard
  (`FailLoud` -> `DeliveryReorderedIntoPast`, or `ClampToFuture` ->
  `consumer_frontier + 1`) -> loss -> duplicate (`delivery + gap`) -> corrupt.
- Sub-floor declared base latency is rejected at construction; sub-floor faults
  clamp up to `MIN_LINK_LATENCY` (1,000 ticks) and raise one-shot
  `take_lookahead_recompute` for boundary-time scheduler recompute.
- **Device randomness**: `DeviceRng` (a thin newtype over
  `crucible_determinism::DecisionStream` using `keyed-blake3-v2`) forks
  ordinal-addressed streams (`fork`) or event-addressed streams (`for_event`)
  in `crucible.decision-rng.device-stream.v1`, records link draws as
  `Decision::RngDraw`, and checkpoints its draw cursor.

**Scheduler integration**: `DeviceSchedulingSubNode` (`device_subnode.rs`)
projects `next_exact_local_event` into the owning VM's
`ExactLocalEvent::IoCompletion` and drains due deliveries in
`(delivery_icount, src_node, seq)` order. Physical source numbers and ring
capacities (`DEFAULT_WORLD_IO_{INBOX,OUTBOX}_CAPACITY = 256`) are derived at
instantiation (`WorldIoInstantiationLayout`), outside World identity.

## Live QEMU path: dispatch, hold, and advance

### Synchronous kick dispatch

Active only under `-accel sim` with icount (`crucible-qemu-11.1.1.patch`):
`virtio_pci_ioeventfd_enabled` returns false for virtio-rng/blk/net/console, and
`virtio_queue_notify` skips host notifiers for virtio-9p/blk/net to invoke queue
handlers inline on the requesting vCPU at the exact kick tick.

### Device-I/O hold

While block or 9p requests are in flight, `PluginDeviceIoFreeze`
(`crucible-qemu-plugin/src/device_io.rs`) sets `NodeSlot::device_io_active` and
tracks non-`Copy` tokens (`begin_burst`/`burst_done` for 9p;
`begin_independent_submit` for block, marked active before ring publish). Until
the host publishes `device_completion_deadline_tick`, periodic guest timers are
suppressed during idle so host timing gaps cannot advance virtual time; once
published, timers compete normally ([qemu-plugin.md](qemu-plugin.md#the-idle-hot-loop)).

### Device-completion advance

Host servicers (`QemuLive{Block,9p}IoServicer`) publish the earliest pending
deadline to `NodeSlot::device_completion_deadline_tick` (0 = none) and signal
the wake eventfd. When QEMU's `crucible-shmem` block driver parks on a pending
response, `on_block_wait` (`qemu_plugin_register_blk_wait_cb`) clamps that
deadline to the scheduler ceiling and queues an idle advance in the same
virtual-time mapping. If the deadline or ring write has not yet landed, the
callback returns and retries on the next host wake at the same logical tick.

**Idle vs busy-poll**: Halting (HLT) enables fast-forward jumps; busy-polling
retires instructions through the wait but delivers at the exact same tick
(`idle_busy_poll_equivalence`).

Verified by `checks.crucible.phase3.{ioSubnodeTrait,blockSubnodeOverlay,blockCowOverlayPattern,blockWireAbi,blockCompletionModel,blockSnapshotRestore,ninePSubnodeServer,ninePSessionLifecycle,ninePWireAbi,networkLinkSubnode}`,
`phase2.{qemu9pSyncKick,qemuPluginNinePIo,qemuDeviceCompletionAdvance,qemuLiveBlockRealization}`,
`gate:abi-conformance`, and `io_wire_fuzz`.
