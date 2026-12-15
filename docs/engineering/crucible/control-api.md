# Control API

The control API is the programmatic RPC surface over the session control plane
([session.md](session.md)). (For the node-internal host/plugin Unix socket, see
[control-protocol.md](control-protocol.md).) Two transports implement the single
`ControlClient` trait: an in-process client (direct mailbox + lock-free mirror,
zero serialization) and an HTTP/2 client (`RpcControlClient`). Every method is a
thin wrapper over one session command, mirror read, reproduction-log read, or
registry query; the API adds no simulation semantics.

Crates:
- `crucible-control-api`: wire contracts, RPC ABI v8 encoder & golden vectors,
  open-set payloads, method mappings, responsiveness validator (no servers/QEMU).
- `crucible-control-client`: `ControlClient`, `RpcControlClient` (HTTP/2 prior
  knowledge + optional mTLS), stream decoders.
- `crucible-control-server`: `LifecycleControlPlane` registry, streaming
  adapters, `axum` HTTP/2 + mTLS server, debug auth/relay/gateway.
- `crucible-daemon`: production QEMU lifecycle & campaign composition.

## Service surface and HTTP/2 routes

`ApiMethod::ALL` (9 closed methods, validated by `validate_thin_api_mapping` and
`validate_control_watch_send_equivalence` — proving `Control` and `Watch`+`Send`
cover all 21 `SessionCommandKind`s identically):

| Method | Route (`POST /crucible.rpc/...`) | Dispatch |
| --- | --- | --- |
| `Hello`, `ListScenarios` | `/hello`, `/list-scenarios` | Server version/capability & scenario registry |
| `CreateSession`, `ResumeSession` | `/create-session`, `/resume-session` | Spawn actor, `Start` (and `Continue` unless `start_paused`) |
| `ListSessions` | `/list-sessions` | Lock-free `LiveSnapshot` mirror reads |
| `DestroySession` | `/destroy-session` | Idempotent `Stop` (twice for keepalive) + actor join |
| `GetReproduction` | `/get-reproduction` | Read actor-owned `SessionReproductionLog` |
| `Control` | `/control/attach` + `/control/send` | Attach stream + unary command envelopes |
| `Watch`, `Send` | `/watch`, `/send` | Read-only attach stream + unary command envelope |
| Debugger routes | `/debug/...` | Leases, attach, goto, reverse, relay, guest introspection ([time-travel-debugging.md](time-travel-debugging.md)) |

## RPC ABI v8 and open-set payloads

- **Exact version negotiation**: `RPC_PROTOCOL_VERSION = 8.0.0+crucible-rpc-abi-v8`
  (v8 adds exact event ticks and optional raw retirement witnesses).
  `negotiate_rpc_protocol` fails closed (`ExactVersionMismatch`) on any field
  difference including build id.
- **Canonical text framing (`application/vnd.crucible.rpc`)**: Message header
  line (`crucible.rpc/<kind>`) followed by fixed-order `key=value` lines (free
  strings hex-encoded to prevent line injection; `none` for absent optionals;
  blank-line separator for streaming frames).
- **Golden vectors (`GOLDEN_RPC_VECTORS`)**: 15 frozen envelopes checked byte
  for byte under `gate:abi-conformance`; compile-time assertions tie corpus
  version to `RPC_PROTOCOL_VERSION`.
- **Open-set payloads (`open_set.rs`)**: Closed envelope + open dotted kinds
  (`crucible.cmd.*`, `crucible.bp.*`, `crucible.event.*`, matching event-log
  catalog kinds directly) with typed attributes (`Bool`, `Int`, `Uint`,
  `Uint128`, `Float64Bits`, `String`, `Bytes`). Asymmetric compatibility:
  receivers treat unknown event kinds as `Opaque` without failing; senders
  validate command/breakpoint kinds and attributes up front (`UnsupportedKind` /
  `InvalidArgument`).

## Streaming, command dispatch, and epoch guards

- **Attach & snapshot-on-attach**: Validates session/epoch -> subscribes to
  state bus & `SessionEventLog::subscribe_with_replay_tail(from)` -> builds
  derivable `AttachSnapshot` through the attach tail (including reproduction
  records) -> sets state-stream sequence floor from `LiveSnapshot`. Replays
  retained entries in batches then streams live frames (`StreamingEventFrame` +
  separate `StreamingStateUpdateFrame` coalescing lag). Lagged event subscribers
  resume from retained log without back-pressuring the actor.
- **Command dispatch (`dispatch_command`)**: Pre-screens via
  `lifecycle_transition` -> wraps in recoverable `SessionCommand::acknowledged`
  -> awaits reply -> waits up to `STREAMING_COMMAND_MAX_ACTOR_YIELDS` (128) for
  mirror state change (`Continue` accepts a newer `Paused`/`Stopped` transition
  sequence).
- **Status taxonomy (`CommandRejectionKind` <-> `RpcStatusCode`)**:
  `InvalidState` (`invalid-state`, HTTP 412 epoch / 429 session limit),
  `NotFound` (`not-found`, 404), `InvalidArgument` (`invalid-argument`),
  `Unsupported` (`unsupported`, 403 read-only), `Internal` (`internal`, 500).
- **Session identity & epoch guards**: `SessionRef { id, epoch, seed }` allocates
  monotonic epochs starting at 1 on every create/resume. Every attach, `Send`,
  `DestroySession`, and `GetReproduction` validates `epoch` and optional
  `expected_epoch`, failing fast (`EpochMismatch`) with zero side effects.
  Epochs are host bookkeeping only and never enter `State` or causal logs.

## Reproduction context

The actor mirrors its boundary-control log
([session.md](session.md#boundary-deferred-application)) into
`SessionReproductionLog`, exposed read-only in `AttachSnapshot::reproduction`
and `GetReproduction`. Each `ReproductionCommandRecord` binds `(sequence,
payload, virtual_time, quanta, at_sequence, result, observational_order ==
sequence)` by virtual-time boundary (never wall clock), round-tripping into
`SessionControlLogEntry` to reproduce interactive runs identically.

**Nondeterminism & responsiveness contracts**: Transport choice, extra read-only
RPCs, concurrent observers, wall-clock gaps, and arrival permutations never
perturb causal subsequences (`apiNondeterminism`). `validate_control_responsiveness`
requires `Pause` and `Query` against a running session to acknowledge within
`CONTROL_RESPONSIVE_QUANTUM_BOUND = 1` quantum (shared by API, server, and
daemon; zero wall-clock fields).

## Serving

`LifecycleControlPlane<L, F>` (`crucible-control-server/src/lifecycle.rs`) owns
the scenario catalog, `BTreeMap` of live `SessionRuntime`s (mailbox cap 16,
startup poll budget 128 yields, no silent fallback on loop-factory error), and
id/epoch counters behind `Arc<Mutex<...>>` (locked only for unary dispatch or
stream attach; live streams run lock-free).

`serve_lifecycle_http2*` binds `axum` (`crucible serve`; see
[cli.md](cli.md#serve)) with:

- **Session cap (`with_max_sessions`)**: HTTP 429 `session-limit` when full.
- **Read-only mode (`LifecycleServerMode::read_only`)**: Rejects mutating routes
  and non-read-only `Send` commands with HTTP 403 `read-only` (exclusive
  read-only debug sessions allow only `Query`/`Stop`).
- **Graceful shutdown**: `watch` channel terminates active `Watch`/`Control`
  streams at the next frame boundary (10 s mTLS grace period).
- **Transport security & fixed limits**: Optional `rustls` mutual TLS maps leaf
  certificate SHA-256 fingerprints (`DebugTransportIdentity`) into
  `DebugAuthorizationPolicy` (default-deny); cleartext requires explicit opt-in.

| Limit | Value |
| --- | --- |
| Concurrent TLS connections / handshake / body read | 256 / 10 s / 15 s |
| Small RPC / `create-session` / `send` body | 64 KiB / 16 MiB / 16 MiB |
| `resume-session` inline body (`RESUME_SESSION_RPC_INLINE_MAX_BYTES`) | 24 MiB (8 MiB model envelope + 2x hex expansion for 4 MiB replay closure and 4 MiB observation source; larger payloads use 256 KiB chunked transfer or durable artifact references up to 128 MiB, see [host-paged-ram.md](host-paged-ram.md)) |
| Aggregate in-flight request bodies (`RPC_BODY_IN_FLIGHT_MAX_BYTES`) | 64 MiB semaphore |

Verified by `checks.crucible.phase5.api*`, `crucible-control-api/tests/gate_abi_conformance.rs`,
and `crucible-control-server`/`crucible-daemon` `gate_control_responsive`.
