# Time-travel debugging

Crucible exposes GDB attach, inspection, and bidirectional time travel as
projections of existing primitives: attach is `instantiate`, time travel is
checkpoint restore + deterministic replay, mutating exploration is an explicit
non-canonical fork, and coordinates come from the event log. There is no reverse
engine or per-instruction undo log. See
[../../users/crucible/debugging.md](../../users/crucible/debugging.md) for
operator commands and [glossary](glossary.md) for terms.

Authoritative sources: `crucible-engine/src/model/{debug.rs,temporal_graph/core/debug_navigation.rs,temporal_graph/debug_helpers.rs}`,
`crucible-session/src/session/{commands,engine,actor,debug_coordinator}.rs`,
`crucible-daemon/src/vm_lifecycle/runtime.rs`,
`crucible-control-server/src/{debug_gateway,server/debug_reposition}.rs`,
`crucible-qemu-protocol/src/debug_gateway.rs`, `crucible-qemu-debug-gateway/`,
`crucible-qemu-host/src/launch/control_channels.rs`, `crucible-cli/src/cli/triage_debug/`,
`crucible-cli/src/cli/run_save/qemu_live/local_debug.rs`,
and `pkgs/tools/gdb.nix`.

## Process layout and license boundary

```text
operator GDB --(RSP/TCP loopback)--> crucible debug attach-gdb (stateless CLI relay)
  --(HTTP/2 + mTLS or trusted cleartext)--> crucible serve --production-qemu (Apache daemon)
  --(CRDBGW1 over private Unix socket)--> crucible-debug-gateway (GPL-2.0-only process)
  --(RSP over private Unix socket)--> QEMU -gdb <private socket> (replaced on time travel)
```

The gateway is a separate GPL-2.0-only process; the Apache daemon exchanges only
owned `CRDBGW1` frames from dual-licensed `crucible-qemu-protocol`
([../../legal/licensing.md](../../legal/licensing.md)).

## Attach, read-only inspection, and canonical breakpoints

- **Attach = `instantiate`**: `TemporalGraph::debug_attach` calls `resume`
  (identical realization priority as ordinary runs) and adds a fourth
  out-of-band channel role (`DebugAttachChannelKind::Gdbstub` alongside
  `PluginIpcControl`, `SharedMemoryHotPath`, `QmpMachineControl`). QEMU exposes
  `-gdb` only on a private relative Unix socket inside its guarded run dir with
  the gateway as sole client; gdbstub carries zero per-quantum timing or frame
  data.
- **Read-only default**: Register/memory reads, backtraces, thread lists, and
  watchpoint reads (`TemporalGraph::read_only_debug_inspection(&self)`) emit
  only observational `debug.{attach,inspect.<kind>,detach}` diagnostics and
  leave configurations, causal log, and virtual time unchanged.
- **Canonical breakpoints**: Canonical runs never patch trap instructions into
  guest memory. `EngineCondition` targets evaluate at deterministic boundaries;
  `GuestAddress` uses QEMU hardware breakpoints; `GuestMemoryPatchOnly` fails
  with `DebugBreakpointRequiresAllowMutate`. The gateway rewrites client `Z0`/
  `z0` software breakpoints to `Z1`/`z1` hardware breakpoints on the wire and
  propagates hardware refusal to GDB without falling back to memory patching.

## Time travel

### `goto` and coordinates

`TemporalGraph::debug_goto` resolves a `DebugCoordinate` (`Configuration`,
`Checkpoint(hash)`, `EventSequence(seq)`, `VirtualTime(t)`, `NodeIcount { node,
icount }`), picks the exact snapshot, nearest cached ancestor, or baked genesis,
realizes the target via `resume`, and verifies it against the replay oracle
(emitting `DebugReplayOracleBisectionRequest` on mismatch). `DebugGotoReport`
preserves both requested and landed tuples (configuration, virtual time,
schedule prefix, replay suffix, oracle result).

`DebugTargetSelector` maps `--at`, `--at-event`, `--at-failure` (first
assertion violation), `--at-checkpoint`, and bisection
`Divergence(DebugDivergenceCoordinate)` directly to `debug_goto`.

### Reverse step, reverse continue, scope, and cadence

- **`DebugReverseStepGrain`** resolves the nearest earlier coordinate and
  delegates to `debug_goto` (`DebugTimeTravelNoEarlierCoordinate` at history
  start): `Instruction` (drop last schedule decision), `Quantum`, `Event`,
  `Assertion`, or `Timer` (event-log grains require pre-point log history).
- **`debug_reverse_continue`** scans checked event-log prefixes backward with
  `ConditionEvaluationPass` (pure log evaluation, zero guest re-execution) and
  calls `debug_goto` on the latest matching coordinate.
- **Scope**: `debug_per_node_time_travel` re-derives only the target node's
  material on the linear schedule family; `debug_whole_world_time_travel` moves
  the whole world to a schedule prefix. Live production repositioning is always
  whole-world.
- **Checkpoint cadence**: `debug_apply_checkpoint_cadence` (`--checkpoint-stride`)
  requests advisory cache materialization every `N` decisions (`thin_only` keeps
  pure thin replay; fat checkpoints require complete snapshots).

## Non-canonical debug branches

After any debugger reposition, the session sets `debug_branch_required` and
rejects `Continue`, `Step`, `SetBreakpoint`, `RemoveBreakpoint`, and
`GuestIntrospection` with `DebugNonCanonicalBranchRequired` (read-only debug
commands remain available). Only `SessionCommand::DebugForkNonCanonical` (CLI
`fork-debug --allow-mutate`) clears the gate.

`TemporalGraph::debug_non_canonical_branch` requires trigger evidence matching
the first action (`GuestRegisterWrite`, `GuestMemoryWrite`,
`MemoryPatchBreakpoint`, `OperatorContinue`, `OperatorStep`,
`ScheduleExpressibleEdit`, `GuestIntrospection`). Schedule-expressible actions
record as decisions/control ops; raw guest writes record as a `DebugEditScript`
(`model_reproducible: false`). The branch is marked everywhere — causal
`debug.non_canonical_fork` log entry (`non_canonical=true`), live status
`non-canonical-debug-branch`, and excluded from replay oracles and canonical
reproduction artifacts — while still executing deterministically under TCG and
the single scheduler (never a detached free-running QEMU).

## Debugger gateway (`crucible-debug-gateway`)

Spawned directly without a shell (`--control-socket`, optional
`--owner-gdb-socket` with 0700 dir / 0600 socket, 5 s startup timeout).

### `CRDBGW1` wire protocol

20-byte header: `"CRDBGW1\0"` (8 B), big-endian version `1` (2 B), message kind
(1 B), flags `0` (1 B), stream id (4 B), payload length (4 B, max 1 MiB):

- `1/2` `Hello`/`HelloAck` (`debug-gateway.v1`); `3/4/5` `Backend{Prepare,Commit,Abort}`;
  `6` `RspData`; `7..11` reserved/rejected; `12` `Ack`; `13` `RunControl`;
  `14/15` `BackendStatus{,Ack}`; `16/17` `OperatorStatus{,Ack}`; `18` `SchedulerLease`;
  `19` `OperatorAccess` (`branch-guest-write`, private `unix:` endpoint only);
  `255` `Error`.

### Backend replacement and RSP policy

`DebugGateway` manages `active` + optional `prepared` `QemuRspEndpoint`s with
monotonic `BackendGeneration`:

- **Prepare**: Connects with 5 s timeout, verifies `?` stop reply (`S`/`T`),
  replays persistent `RspSessionState` (`Hg`/`Hc` thread selections and `Z1`
  hardware breakpoints recorded only after QEMU `OK`; retries up to 3x on state
  change; idempotent per endpoint).
- **Commit / Abort**: Commit requires a clean boundary (no pending RSP reply,
  run control, or scheduler lease, and current hydration), swaps active backend
  under the live GDB socket, and revokes any `branch-guest-write` grant. Abort
  drops the candidate untouched.
- **RSP classification (`RspStreamDecoder`, 1 MiB buffer)**:
  - `SchedulerRunControl` (`c`, `C`, `s`, `S`, `vCont;...`, `0x03`): routed to
    session actor (`0x03` -> `Pause`/`T02`; `c`/`vCont;c` -> `Continue`/`T05`;
    `s` -> `Step(Quantum)`/`T05`; canonical branch gate returns `E31`; raw
    single-instruction step is never exposed).
  - `ForwardToQemu`: state reads (`?`, `g`, `p`, `m`, `T`, `H`), `Z1`/`z1` (and
    `Z0`/`z0` rewritten to `Z1`/`z1`), `vCont?`, `vMustReplyEmpty`, and
    allowlisted `q*` queries (bounded to 64 requests / 64 KiB; overflow or
    concurrent run-control returns `E20`).
  - `RejectReadOnly` (`G`, `P`, `M`, `X`, `A`, `qRcmd,`, `vFlash`): `E22` unless
    `branch-guest-write` granted.
  - `RejectUnsupported` (`k`, `D`, `vKill`, `vFile`, `QStartNoAckMode`, `Z2`-`Z4`,
    etc.): `E01`.
- **Disconnect**: Clean GDB disconnect reconnects and rehydrates the private
  QEMU endpoint; outstanding QEMU response, in-flight scheduler run, or
  reconnect failure deactivates the backend until a replacement commits.

## Live runtime replacement

In `crucible-daemon`, `goto`, reverse-step, reverse-continue, and `fork-debug`
replace the whole world atomically behind the stable GDB socket:

1. Every completed scheduler boundary seals per-node fingerprints into
   `ProductionVmDebugRuntimeEvidence` bound to the exact `RuntimeState`.
2. Reposition requests validate active endpoint, node, current configuration,
   and sealed target evidence.
3. The daemon launches **two independent whole-world replay candidates** to the
   target; both must agree and match the original live evidence.
4. The gateway prepares and commits the candidate's private RSP endpoint; any
   pre-commit failure cleans up the candidate and leaves the active world intact.
5. Gateway ownership transfers before the retired world loses scheduler
   authority and is reaped (`Reaped` vs `DetachedCleanupPending`). Indeterminate
   commit/abort quarantines the candidate and refuses further work until the
   gateway exits.

## Access control, guest introspection, and CLI

- **Access control (`DebugCoordinator`)**: Tracks lifecycle states
  (`Detached`, `Attaching`, `CanonicalReadOnly`, `Repositioning`,
  `NonCanonical`, `Detaching`, `Failed`), five closed `DebugCapability` roles
  (`Observe`, `Control`, `Mutate`, `Shell`, `Admin`), and a single generational
  `DebugControllerLease` (never bypasses branch gating). Remote HTTP/2 uses mTLS
  (`serve --debug-role`) or explicit `--trusted-unauthenticated-bind`; the CLI
  bridges via a local loopback relay.
- **Guest introspection (`exec`/`pty`/`ssh` after `fork-debug` with `Shell`)**:
  Every debug-capable launch attaches activation-only virtio-serial port
  `org.aos.crucible.debug` (silent on canonical runs). After the fork marker
  commits, host writes `CRUCIBLE_DEBUG_AGENT_V1\n` and waits up to 1024 quanta
  for agent features. All `CRGI` v1 data moves in 4608-byte `CRGX` v1 doorbell
  frames over the shmem introspection rings (never QMP/gateway) between
  completed quanta. `crucible-guest agent` execs argv directly without a shell
  (default 8 / max 64 channels, 64-record backlog); CLI records optional `CRGT`
  v1 transcripts capped at 64 MiB.
- **Source mapping & CLI**: No symbol server or DWARF parser in Crucible; the
  suite ships hermetic GNU GDB 17.2 (`pkgs/tools/gdb.nix`, multi-target +
  Python + TUI). `crucible debug` validates plans against
  `DebugCliSurfaceContract::canonical`, forbids raw single-stepping, and
  requires `--allow-mutate` for mutating verbs. Against a remote `--daemon`,
  live execution targets `--session id:epoch:seed`. For local
  `crucible debug <ARTIFACT|SAVEPOINT>` (`local_debug.rs`), the CLI decodes the
  reproduction artifact or savepoint handle, launches an ephemeral in-process
  `LifecycleControlPlane` (`crucible-cli-local-debug`) on `127.0.0.1:0` backed
  by production QEMU (`build_guarded_interactive_qemu_session`) and
  `crucible-qemu-debug-gateway` (`crucible-debug-gateway`), creates a paused
  inline session in an isolated run-state directory, executes the requested
  debug verb (enforcing `--read-only` via `DebugAuthorizationPolicy`, loopback
  `--gdb-listen`, optional `--checkpoint-stride`, and optional formal-oracle
  attachment), and destroys the session and shuts down the loopback server on
  exit or SIGINT/SIGTERM.

Covered by `checks.crucible.phase6.{debugAttach,readOnlyDebugInspection,canonicalDebugBreakpoint,debugTimeTravel,debugScopedTimeTravel,debugNonCanonicalBranch}`,
`phase5.sessionDebugTimeTravel`, `phase7.{debuggerPackage,debuggerLiveArchitectures}`,
and `crucible-qemu-debug-gateway` unit/lifecycle tests.
