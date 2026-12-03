# Universal Simulation Node Contract (CNP/1)

Crucible's node contract decouples multi-node world orchestration from any single
VM emulator so deterministic exact-time nodes (QEMU TCG icount, `gem5 + DMTCP`)
and opt-in hardware-accelerated quantized compute nodes (Linux KVM with
controller-clock patches) participate in one uniform lifecycle.

## Crate layout

- `crates/crucible/crucible-node-format/` (`Apache-2.0`, `#![forbid(unsafe_code)]`):
  portable scalar values (`Id`, `IdSet`, `NodeId`, `ExecutionOwnerId`,
  `CaptureOwnerId`, canonical decimal-string `U64`/`I64`), strict bounded JSON
  parsing, RFC 8785 (JCS) canonical JSON serialization, domain-separated
  BLAKE3-256 `HashRef`/`ContentRef` identities, exact vs quantized timing
  schemas, and closed CNP/1 control envelopes.
- `crates/crucible/crucible-node-transport/` (`Apache-2.0`): `SOCK_STREAM` Unix
  domain socket framing, `SO_PEERCRED` verification, bounded streaming blob
  transfers, multi-node `CnpRouter`, synchronous (`CnpClient`/`CnpServer`) and
  Tokio asynchronous (`AsyncCnpClient`/`AsyncCnpServer`) endpoints, plus the
  `gem5 + DMTCP` and opt-in `KVM quantized` providers.
- `crates/crucible/crucible-engine/src/node_contract/`: backend-neutral
  `SimulationNode` trait and `WorldActivationBarrier`.
- `crates/crucible/crucible-qemu-host/src/node_provider.rs`: thin Apache-side
  `QEMU-SIM` provider adapting `QemuNode` and `QemuNodeSet` to `SimulationNode`
  and `CnpServiceHandler` without crossing the Apache/GPL process boundary.

## CNP/1 wire framing and identities

Every control message travels over a `SOCK_STREAM` Unix domain socket prefixed
by a 4-byte big-endian payload length:

```text
Control frame:  u32be(len) || rfc8785_canonical_jcs_json[len]
Blob stream:    (u32be(chunk_len) || chunk_bytes[chunk_len])* || u32be(0)
```

Endpoints enforce strict fail-closed framing:

1. **Peer credentials**: `SO_PEERCRED` is checked on every accepted or outgoing
   socket against `PeerCredPolicy` (defaulting to same effective UID) before
   reading any frame bytes.
2. **Handshake phase**: the connection starts in `AwaitingHandshake`. Any
   non-handshake frame fails closed with `CnpErrorCode::HandshakeRequired`. The
   opening `HandshakeRequest` / `HandshakeResponse` negotiates the intersection
   of `max_frame_bytes` and `max_blob_bytes` capped by hard ceilings.
3. **Pre-allocation bounds & JCS canonicality**: zero-length and oversized
   frames are rejected from the 4-byte header before allocation. Incoming JSON
   must parse without duplicate keys, floating-point tokens, or nesting above 64
   containers, and must match its RFC 8785 UTF-16 key-sorted canonical encoding
   byte-for-byte.
4. **Domain-separated BLAKE3-256 hashing**: content hashes use the framing
   `"CNP/1\0" || u32be(domain_len) || domain || u64be(payload_len) || payload`.
   Streaming blob transfers (`BlobPutHeader` / `BlobGetHeader`) incrementally
   verify exact byte length and BLAKE3 digest under `cnp.blob.v1` and fail closed
   on cap breach or mismatch.

## Exact versus quantized timing

`TimingModel` distinguishes two explicit timing contracts:

- **`ExactTiming`**: nodes operating on the `superdense-v1` coordinate timeline
  `(time_ps, microstep, phase)` with positive `instruction_granularity_ps`,
  exact ceiling stops, and deterministic replay (used by QEMU-SIM and
  `gem5 + DMTCP`).
- **`QuantizedTiming`**: hardware-accelerated compute nodes advancing in
  bounded windows aligned to a regular `QuantumGrid`
  (`phase_ps + index * quantum_ps`), parameterized by `stop_budget_ns` and a
  positive rational virtual-to-host clock ratio. Off-grid step ceilings are
  rejected fail-closed with `TimingMismatch` rather than silently rounded.

## `SimulationNode` and `WorldActivationBarrier`

`SimulationNode` provides one backend-neutral lifecycle (`activate`, `step_to`,
`pause`, `capture_checkpoint`, `restore_checkpoint`, `shutdown`) across exact
and quantized providers.

`WorldActivationBarrier` coordinates whole-world activation across all
registered nodes in deterministic ascending `NodeId` order before any node is
allowed to step:

- Stepping while the barrier is `Pending`, `RolledBack`, or `ShutDown` fails
  closed with `BarrierNotActive`.
- If any node fails activation (or rejects the initial coordinate), every
  previously activated node is shut down in reverse deterministic order and the
  barrier transitions to `RolledBack`, returning a `WorldActivationFailure`
  detailing both the triggering fault and rollback trace.

## Providers

### QEMU-SIM (`crucible-qemu-host::node_provider`)

`QemuSimulationNode` and `QemuNodeSetProvider` bind Crucible's host-side
`QemuNode` / `QemuNodeSet` to `SimulationNode` and `CnpServiceHandler` with an
`ExactTiming` capability. All operations delegate through `SimulationBackend`
and host child supervision, preserving the Apache/GPL process boundary enforced
by `gate:license-boundary`.

### gem5 + DMTCP (`crucible-node-transport::providers::gem5_dmtcp`)

`Gem5DmtcpProvider` drives `gem5` under `dmtcp` for freestanding x86_64/AArch64
syscall-emulation (`SE`) workloads and ARM PL011 boot-prefix runs. Binary paths
(`gem5`, `dmtcp_coordinator`, `dmtcp_launch`, `dmtcp_command`, `dmtcp_restart`)
and `checkpoint_dir` are explicitly configured; missing binaries fail closed on
launch. Checkpoint capture triggers `dmtcp_command --bcheckpoint` and indexes
content-addressed checkpoint artifacts retrievable via CNP/1 blob streaming, and
restore invokes `dmtcp_restart`.

### Opt-in KVM quantized compute (`crucible-node-transport::providers::kvm_quantized`)

`KvmQuantizedProvider` targets host kernels patched with the opt-in stages 1–2
reference patches in `pkgs/kernel/patches/crucible-kvm/` (targeting Linux 7.2.3
x86 VMX/SVM `RDTSC`/`RDTSCP`, pvclock, and software LAPIC timer capping via
`KVM_CAP_CRUCIBLE_CLOCK_V1 = 0xa025` and `KVM_CAP_CRUCIBLE_CLOCK_V2 = 0xa026`).
These patches are not enabled on the default AOS kernel build. On activation,
`LinuxKvmClockProbe` queries `/dev/kvm` via `KVM_CHECK_EXTENSION` and fails
closed with an explicit diagnostic whenever the host kernel lacks full
controller-clock coverage.
