# Crate structure

Crucible is 23 Cargo packages under `crates/crucible/` in the AOS workspace
(`crates/Cargo.toml`), organized into five layers (L0–L4) plus test-only
`crucible-test-support`. Layering enforces the determinism and license
boundaries structurally: the engine cannot touch raw guest memory or wall clocks
because crates with those capabilities sit below it behind traits or outside its
dependency graph. See [architecture.md](architecture.md) for system flow and
[testing-and-gates.md](testing-and-gates.md) for gates.

## Crate map

Every package sets `publish = false`, `edition = "2024"`, and
`[lints] workspace = true`. Unlisted licenses inherit `Apache-2.0` from the
workspace; the license split follows
[../../legal/licensing.md](../../legal/licensing.md) (GPL-2.0-only for code
loaded into QEMU or speaking QEMU internals; `MIT OR Apache-2.0` for permissive
process-boundary crates; `Apache-2.0` for host crates).

| Layer | Crate | Artifact | License | Fence | Responsibility |
| --- | --- | --- | --- | --- | --- |
| L0 | `crucible-determinism` | lib | Apache-2.0 | safe | Seeded decision RNG, ordered collections, virtual-time math, content-addressing primitives. |
| L1 | `crucible-qemu-shmem` | lib | MIT OR Apache-2.0 | unsafe | Versioned shared-memory ABI (`interface/crucible-shmem-abi.toml`), SPSC rings, generated C header ([shmem-abi.md](shmem-abi.md)). |
| L1 | `crucible-qemu-protocol` | lib | MIT OR Apache-2.0 | unsafe | Versioned host/plugin codecs, golden vectors, `SCM_RIGHTS` setup handover ([control-protocol.md](control-protocol.md)). |
| L1 | `crucible-ram` | lib | MIT OR Apache-2.0 | safe | Portable logical RAM identities: 4096-byte pages, BLAKE3-256 Merkle region trees, scoped topology commitments, independent write epochs ([host-paged-ram.md](host-paged-ram.md)). Zero QEMU deps; usable on both sides of the boundary. |
| L1 | `crucible-device` | lib | Apache-2.0 | safe | Disk, 9p, and network-link I/O sub-nodes ([io-subnodes.md](io-subnodes.md)). |
| L1 | `crucible-node-format` | lib | Apache-2.0 | safe | Portable CNP/1 scalar types, RFC 8785 JCS canonical JSON, BLAKE3 identities, timing schemas, control envelopes ([node-contract.md](node-contract.md)). |
| L1 | `crucible-node-transport` | lib | Apache-2.0 | unsafe | CNP/1 `SOCK_STREAM` Unix transport, `SO_PEERCRED`, bounded streaming blobs, `gem5 + DMTCP` / opt-in KVM providers ([node-contract.md](node-contract.md)). |
| L2 | `crucible-qemu-host` | lib | Apache-2.0 | unsafe | QEMU argv validation, supervision, shmem mapping, QMP, engine backend adapter ([qemu-integration.md](qemu-integration.md)). |
| L2 | `crucible-qemu-plugin` | `cdylib` | GPL-2.0-only | unsafe | In-QEMU plugin: entry points, virtual-time control, device/channel callbacks ([qemu-plugin.md](qemu-plugin.md)). |
| L2 | `crucible-guest` | lib + bin | Apache-2.0 | unsafe | Optional in-guest white-box doorbell emitter (`crucible-guest`, [guest-host-channel.md](guest-host-channel.md)). |
| L2 | `crucible-qemu-debug-gateway` | lib + bin | GPL-2.0-only | safe | Separate debugger gateway (`crucible-debug-gateway`) over owned-byte debug protocol and QEMU RSP ([time-travel-debugging.md](time-travel-debugging.md)). |
| L3 | `crucible-engine` | lib | Apache-2.0 | safe | Execution model, single scheduler, temporal graph, faults, assertions, event log, backend traits ([execution-model.md](execution-model.md)). |
| L3 | `crucible-sqlite-heap` | lib | Apache-2.0 | unsafe | Integer-only soft/hard heap ceilings, usage counters, and cache-release controls for native SQLite ([host-paged-ram.md](host-paged-ram.md)). |
| L3 | `crucible-store` | lib | Apache-2.0 | safe | Content-addressed `DagStore`, streaming `content_store`, `content_envelope`, packed B-tree index, fleet primitives. |
| L3 | `crucible-campaign` | lib | Apache-2.0 | safe | Immutable campaign identities, facts, planning state, and service contracts ([campaigns/README.md](campaigns/README.md)). |
| L4 | `crucible-session` | lib | Apache-2.0 | safe | `SessionDriver`, `Engine`, `SessionActor` driven at quantum boundaries ([session.md](session.md)). |
| L4 | `crucible-control-api` | lib | Apache-2.0 | safe | Transport-independent RPC contracts, encodings, and compatibility rules ([control-api.md](control-api.md)). |
| L4 | `crucible-control-client` | lib | Apache-2.0 | safe | Typed HTTP/2 and in-process control clients. |
| L4 | `crucible-control-server` | lib | Apache-2.0 | safe | Session registries, lifecycle dispatch, streams, HTTP/2 + TLS server. |
| L4 | `crucible-daemon` | lib | Apache-2.0 | safe | Long-lived host process: hosts sessions, campaigns, and production QEMU lifecycles. |
| L4 | `crucible-cli` | bin `crucible` | Apache-2.0 | safe | Thin CLI entry point over control, session, and campaign APIs ([cli.md](cli.md)). |
| L4 | `crucible-store-s3` | lib | Apache-2.0 | safe | Dedicated Tokio command queue implementing the S3-compatible immutable blob leaf. |
| test | `crucible-test-support` | lib | Apache-2.0 | safe | Gate catalog, harness components, workspace lints. |

## Dependency graph and boundary rules

Production `[dependencies]` edges between Crucible crates:

```text
crucible-qemu-shmem         -> crucible-qemu-protocol
crucible-device             -> crucible-determinism, crucible-qemu-shmem
crucible-node-transport     -> crucible-node-format
crucible-qemu-host          -> crucible-engine, crucible-device, crucible-node-format,
                               crucible-node-transport, crucible-qemu-protocol,
                               crucible-qemu-shmem
crucible-qemu-plugin        -> crucible-qemu-protocol, crucible-qemu-shmem
crucible-guest              -> crucible-qemu-protocol
crucible-qemu-debug-gateway -> crucible-qemu-protocol
crucible-store              -> crucible-ram, crucible-sqlite-heap
crucible-campaign           -> crucible-store, crucible-sqlite-heap
crucible-engine             -> crucible-determinism, crucible-campaign, crucible-store,
                               crucible-device, crucible-node-format,
                               crucible-qemu-protocol,
                               crucible-qemu-shmem (optional, test-double)
crucible-session            -> crucible-engine, crucible-qemu-protocol
crucible-control-api        -> crucible-engine, crucible-qemu-protocol, crucible-session
crucible-control-client     -> crucible-control-api, crucible-engine,
                               crucible-qemu-protocol, crucible-session
crucible-control-server     -> crucible-control-api, crucible-control-client,
                               crucible-engine, crucible-qemu-protocol, crucible-session
crucible-daemon             -> crucible-campaign, crucible-control-api,
                               crucible-control-client, crucible-control-server,
                               crucible-device, crucible-engine, crucible-qemu-host,
                               crucible-qemu-protocol, crucible-qemu-shmem, crucible-ram,
                               crucible-session, crucible-store, crucible-store-s3
crucible-cli                -> crucible-campaign, crucible-control-api,
                               crucible-control-client, crucible-control-server,
                               crucible-daemon, crucible-session
crucible-store-s3           -> crucible-store
```

`crucible-determinism`, `crucible-qemu-protocol`, `crucible-ram`,
`crucible-node-format`, `crucible-sqlite-heap`, and `crucible-test-support` have
no Crucible production dependencies.

Key architectural rules:

- **Acyclic downward layering**: No crate may depend on a higher layer, form a
  cycle, or depend on `crucible-test-support` at runtime. In-VM crates
  (`crucible-qemu-plugin`, `crucible-guest`) may depend only on dual-licensed L1
  protocol crates, keeping engine code out of the GPL-side QEMU process.
- **Sanctioned upward edge**: `crucible-qemu-host -> crucible-engine` is the
  single allowed upward edge because the engine defines abstract backend traits
  (`Backend`, `SimulationBackend`) with zero QEMU types and `crucible-qemu-host`
  implements them.
- **Thin CLI**: `crucible-cli` may never take a production dependency on
  `crucible-engine` (it routes through session, control, campaign, and daemon
  surfaces).
- **Single scheduler authority**: Only `crucible-engine` defines `QuantumLoop`
  and `drive_quantum`, driven via `crucible-session::SessionDriver`, the API
  lifecycle, and `crucible-daemon`.
- **Standalone substrate**: No Crucible crate may depend on `ratchet*` or
  `aos-nix*`; Crucible ships its own content-addressed seam in `crucible-store`.

## Unsafe fence

Safe vs unsafe boundaries are enforced at crate granularity:

- **Safe crates (`#![forbid(unsafe_code)]`)**: `crucible-determinism`,
  `crucible-ram`, `crucible-device`, `crucible-node-format`,
  `crucible-qemu-debug-gateway`, `crucible-engine`, `crucible-store`,
  `crucible-campaign`, `crucible-store-s3`, `crucible-session`,
  `crucible-control-api`, `crucible-control-client`, `crucible-control-server`,
  `crucible-daemon`, `crucible-cli`, `crucible-test-support`.
- **Unsafe-boundary crates (`#![deny(unsafe_op_in_unsafe_fn)]`)**: Every
  `unsafe` block/impl requires an adjacent `// SAFETY:` invariant; every
  `unsafe fn`/trait/extern item requires `# Safety`; `unsafe extern` blocks
  expose no `pub` item.

| Crate | Why `unsafe` is needed | Safe surface contract |
| --- | --- | --- |
| `crucible-qemu-shmem` | `mmap`, `#[repr(C)]` boundary access, lock-free SPSC atomics | Safe typed region accessors and alignment-preserving SPSC wrappers |
| `crucible-qemu-protocol` | Unix `sendmsg`/`recvmsg` with `SCM_RIGHTS` descriptor handover | Safe handover validating fixed 3-fd order and count (codec is pure) |
| `crucible-node-transport` | Unix `SO_PEERCRED` / descriptor syscalls (`#![deny(unsafe_code)]` with targeted allows) | Safe CNP/1 stream and credential wrappers |
| `crucible-qemu-host` | Process/descriptor boundaries for QEMU supervision and shmem mapping | Safe host-driver API validating process and mapping invariants |
| `crucible-qemu-plugin` | QEMU C plugin ABI (`extern "C"` entry points, raw pointers) | Validate raw QEMU inputs and delegate to safe Rust shims |
| `crucible-guest` | Trapped doorbell instruction and direct guest shared-region access | Safe doorbell/marker accessors upholding register/region invariants |
| `crucible-sqlite-heap` | Native SQLite C allocator hooks (`sqlite3_soft_heap_limit64`, etc.) | Safe integer-only ceiling, usage, and cache-release API |

## Features and artifact types

Cargo features are strictly additive (`default` always works; all combinations
compile). `SimBackend` is always available; only `SimDouble` and optional
`crucible-qemu-shmem` sit behind `test-double` (never enabled by shipped crates).
`crucible-guest` is never a default/non-optional dependency of any core crate.

| Crate | Features |
| --- | --- |
| `crucible-engine` | `test-support`, `test-double` (`dep:crucible-qemu-shmem` + `SimDouble`) |
| `crucible-qemu-host` | `test-support` (enables `crucible-engine/test-double`) |
| `crucible-session`, `crucible-cli` | `test-double` (forwards down); `crucible-cli` also has `packaged-midpoint-flight` |
| `crucible-control-server`, `crucible-daemon` | `test-support` |
| `crucible-store`, `crucible-campaign`, `crucible-daemon`, `crucible-cli` | `destructive-recovery-faults` (recovery-test fault injection) |

Artifact types are fixed: `crucible-qemu-plugin` is the sole `cdylib` (built
against AOS QEMU headers; see [packaging.md](packaging.md)); `crucible-cli`
(`crucible`), `crucible-qemu-debug-gateway` (`crucible-debug-gateway`), and
`crucible-guest` (`crucible-guest`) are the only binaries; all other packages
are libraries.

## Determinism and QEMU boundaries

- **Reduction-path crates** (`crucible-determinism`, `crucible-test-support`,
  `crucible-engine`, `crucible-qemu-protocol`, `crucible-device`,
  `crucible-session`) forbid wall/monotonic clocks, host RNGs,
  `HashMap`/`HashSet`, random hashers, and unordered `select!`.
- **Host-nondeterminism boundary crates** (`crucible-daemon`, `crucible-cli`,
  `crucible-qemu-debug-gateway`, `crucible-qemu-host`, `crucible-store-s3`) may
  read host clocks or schedule background supervision only in observational code
  that never flows into `State`, `Configuration`, `Schedule`, `Decision`,
  `QuantumRequest`, or backend traits.
- **QEMU token boundary**: Only `crucible-qemu-debug-gateway`,
  `crucible-daemon`, `crucible-qemu-host`, and `crucible-qemu-plugin` (plus the
  two exempt permissive protocol crates) may contain QEMU-specific tokens
  (`qemu`, `QMP`, `savevm`, `loadvm`, `crucible_qemu`).
- **Workspace clippy lints**: Every member inherits `all`, `disallowed_methods`,
  `disallowed_types`, `expect_used`, `float_arithmetic`, and `unwrap_used` set
  to `deny` (see [engineering-standards.md](engineering-standards.md)).
