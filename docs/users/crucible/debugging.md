# Interactive control and debugging

Crucible distinguishes canonical inspection from mutation. Reading state and
moving backward through recorded execution preserve the canonical run. Changing
execution after an attach point must create a non-canonical branch.

The current CLI exposes both concepts, but its interactive and debugger syntax
is still lower-level than the target design. Treat this page as an exact surface
reference, not as a promise of a full debugger UI.

What works today: `crucible debug` supports both local and remote debugging.
Passing a reproduction artifact or savepoint handle path
(`crucible debug <ARTIFACT|SAVEPOINT> ...`) runs locally without `--daemon` by
launching an ephemeral in-process `LifecycleControlPlane` and
`crucible-qemu-debug-gateway` listener on `127.0.0.1:0`, replaying to the
target boundary, running the requested debug verb, and tearing the session down
on exit or `SIGINT`/`SIGTERM`. Only `debug --session <id:epoch:seed>` requires
a running daemon started with `serve --production-qemu` and `--daemon`; see
[Remote GDB attachment](#remote-gdb-attachment) and
[Current limitations](#current-limitations).

The recommended workflow treats the packaged CLI as the source of truth,
preserves causal evidence, and requires a non-canonical fork before fault
injection or guest access. The
[failure investigation workflow](#failure-investigation-workflow) below is
suitable for both operators and automated debugging tools.

To run the complete production matrix manually and retain every command's
evidence outside the Nix checks, use:

```sh
./result/bin/crucible-debugger-live-matrix \
  --architecture all \
  --output debugger-live-evidence
```

The output directory must not exist. The matrix clears debugger backend and boot
asset overrides, generates each scenario from the BLAKE3 identities of the
packaged kernel and root image, and uses only the public daemon and CLI surfaces.
It preserves per-architecture logs, GDB transcripts, complete landed runtime
coordinates, guest-channel transcripts, the exact canonical kernel command line
alongside kernel/root-image identities, package build information, and an
aggregate `result` file. `--help` reports the architectures retained by that
suite; `all` fails closed unless both x86_64 and AArch64 assets are present.
On a native-only package, an operator may add retained AArch64 assets by setting
`CRUCIBLE_MATRIX_EXTERNAL_KERNEL_AARCH64`,
`CRUCIBLE_MATRIX_EXTERNAL_ROOT_IMAGE_AARCH64`,
`CRUCIBLE_MATRIX_EXTERNAL_KERNEL_CMDLINE_AARCH64`, and
`CRUCIBLE_MATRIX_EXTERNAL_DOORBELL_INSTRUCTION_ABI_AARCH64=4` together. The
runner passes that exact asset set to both scenario generation and the
production lifecycle. Partial overrides and instruction-ABI mismatches fail
before QEMU starts or an evidence directory is claimed as passing.

The live qualification matrix proves more than boot success. A passing
per-architecture `result` records non-empty reverse history, repeated complete
landed runtime coordinates, stable GDB attachment across atomic
controller/gateway replacement, scheduler-owned continue and single-step,
fork-time guest exec, PTY and SSH, and typed closure of an active stream during
reposition. The AArch64 instruction-ABI-v4 qualification and the combined
x86_64/AArch64 matrix have passed this complete surface. Treat a partial manual
probe as diagnostic evidence, not as a substitute for that result file.

## Interactive run control

Start paused at genesis and read commands from standard input:

```sh
./result/bin/crucible \
  run scenario.toml \
  --interactive
```

The line parser ignores blank lines and text after `#`. It accepts these command
keywords:

```text
continue
pause
step-quantum
step-event
step-assertion
step-timer
step-duration
create-savepoint
fork
query
stop
```

Commands are acknowledged at deterministic session boundaries, not at the host
wall-clock instant the line was read.

`query` writes an additional `interactive-query` line containing the current
lowercase lifecycle state. An accepted `stop` writes its acknowledgement,
preserves the joined actor's exact terminal snapshot across registry cleanup,
and ends interactive input immediately; lines after `stop` are not sent to the
removed session. The registry entry is already absent when the caller receives
the response. An interactive terminal therefore does not require a separate EOF
after `stop`.

The current parser accepts only the keyword; it does not parse payloads for a
duration, query selector, or savepoint label. Use the
top-level `save` and `resume` commands for parameterized workflows and
put deterministic fault behavior in the scenario's signal graph and bindings.

For a bounded inspection session, pipe commands explicitly:

```sh
printf 'query\nstep-quantum\nquery\nstop\n' | \
  ./result/bin/crucible run scenario.toml --interactive
```

Avoid an unbounded `continue` in a scripted interactive session unless the
scenario has an independent terminal condition.

## Live status

`run` and `resume` accept `--watch`. It adds live Campaign and attempt status
updates to the backend's collected run evidence. Table output prints collected updates as
human-readable `run-watch` lines. JSON and JSONL remain canonical event-log
renderings and do not add a separate non-canonical status stream.

The non-interactive local-QEMU `run` path reports authenticated campaign
snapshots instead of session summaries. Each collected status retains the
campaign name, exact snapshot identity, lifecycle state, scheduler frontier,
absolute quantum coordinate, and any observation incorporated at that head.
The CLI's synchronous backend contract buffers these statuses until the
guarded owner returns; it does not promise terminal output before completion.
A successful scenario-default run retains at most 65,540 status frames under
the owner's fixed choice bound.

## Debug command

`debug` accepts either a local reproduction-artifact/savepoint path or a
running daemon session:

```sh
# Local artifact or savepoint target (spawns an ephemeral loopback control plane on 127.0.0.1:0):
./result/bin/crucible \
  debug .crucible/repro-failed-<digest>.crucible --node node-a attach-gdb

# Running daemon session target (requires --daemon):
./result/bin/crucible [daemon TLS flags] \
  debug --session <id:epoch:seed> --node node-a attach-gdb
```

Coordinate selectors are mutually exclusive:

```text
--at <virtual-time-or-node-icount-coordinate>
--at-event <sequence>
--at-failure
--at-checkpoint <blake3:hash>
```

The command also exposes:

```text
--node <id>
--gdb-listen <addr>
--read-only
--allow-mutate
--checkpoint-stride <n>
--formal-model <model>
--workload-oracle <path>
--oracle-mode <observe|break|fail-closed>
```

Local `debug` supports attaching built-in Lean models (`--formal-model`,
repeatable) and external workload oracles (`--workload-oracle`, repeatable)
with `--oracle-mode break` for break-on-violation time-travel debugging,
pausing immediately at the violating quantum boundary so you can inspect or
rewind from that exact state. Formal-oracle attachment is local-only and is
rejected when targeting a remote `--daemon`.

Debugger verbs are subcommands:

```text
attach-gdb
fork-debug
goto <coordinate>
reverse-step <instruction|quantum|event|assertion|timer>
reverse-continue <condition>
exec -- <program> [args...]
pty [--columns N --rows N] -- <program> [args...]
ssh
```

The Crucible suite ships its matching hermetic GNU GDB as
`./result/bin/gdb`. Start the relay in one terminal, copy the loopback address
it prints, and connect from a second terminal:

```sh
./result/bin/crucible [daemon TLS flags] \
  debug --session <id:epoch:seed> --node node-a attach-gdb

./result/bin/gdb /path/to/guest-symbols \
  -ex 'target remote 127.0.0.1:<port>'
```

Start the remote run with `--interactive`. As soon as the daemon creates the
paused session, that client prints a diagnostic such as
`crucible: live-session ref=1:1:<seed>` on standard error. Copy the value after
`ref=` into `debug --session`; the original client may remain open while a
second process debugs it. The canonical identity uses decimal `id` and `epoch`
fields plus exactly 64 lowercase hexadecimal seed digits. It is not a network
address; the global `--daemon` option selects the daemon endpoint.

Crucible does not provide a symbol server. Supply the guest executable and
DWARF files to GDB locally. The packaged GDB includes Python scripting, TUI,
and both x86_64 and aarch64 target descriptions.

A suite reports the guest architectures whose matching kernels and root images
it actually retains. A scenario's `world.node.arch` selects the complete
machine/CPU/console and guest-artifact profile; do not override only
`CRUCIBLE_QEMU` when changing architectures. For custom assets, set the matching
`CRUCIBLE_KERNEL_<ARCH>`, `CRUCIBLE_ROOT_IMAGE_<ARCH>`, and
`CRUCIBLE_KERNEL_CMDLINE_<ARCH>` triplet together (`ARCH` is `X86_64` or
`AARCH64`). A partial triplet fails before QEMU starts.

Remote time travel uses the same authenticated controller lease and stable
gateway attachment. The client sends only the requested coordinate or reverse
operation; the daemon's session actor supplies the authoritative current
configuration and event history:

```sh
./result/bin/crucible [daemon TLS flags] \
  debug --session <id:epoch:seed> --node node-a goto vtime:42000

./result/bin/crucible [daemon TLS flags] \
  debug --session <id:epoch:seed> --node node-a reverse-step event

./result/bin/crucible [daemon TLS flags] \
  debug --session <id:epoch:seed> --node node-a reverse-continue quiescent
```

`reverse-continue` accepts `quiescent`, `at:<virtual-time-ticks>`, or
`hex:<compact-predicate>`. The compact form is the canonical binary encoding of
the [scenario predicate](reference-plan.md#properties-and-predicates) and supports
that complete condition vocabulary.
`goto` on a remote session accepts `vtime:<ticks>` (or a bare tick count) and
`icount:<node>:<retired>` coordinates.

A rejected coordinate, unavailable reverse history, or guest-introspection
policy check is returned to that debugger command without terminating the live
session. Correct the request and retry, or use the original run client to query
or stop the same session.

A session resumed from a checkpoint closure can use coordinate `goto` and
instruction reverse-step immediately. Because that closure does not contain the
pre-checkpoint event log, event, quantum, assertion, timer, and condition-based
reverse operations stop with an explicit history-floor error rather than
guessing across the missing history. Newly recorded post-resume history becomes
available at subsequent scheduler boundaries.

`--allow-mutate` only authorizes the explicit `fork-debug` verb. It does not
fork by itself, and mutation or operator-controlled execution remains rejected
until that whole-world non-canonical branch has been created.

For a retained campaign finding, `campaign debug ... --writable` performs that
fork as one owner-backed operation before opening the relay. The lifecycle
registry keeps the finding proof, exact checkpoint, private runtime resources,
and non-canonical branch identity for the complete session lifetime. The
printed `id:epoch:seed` can therefore be reused by later `debug --session`
commands; disconnecting GDB does not discard the derivative. Without
`--writable`, campaign debug remains exclusive and read-only.

Campaign-owned sessions survive daemon restart through the campaign owner's
bounded durable inventory. Restart reauthenticates the original snapshot-bound
finding proof and exact checkpoint before creating a replacement lifecycle
session. Use the lifecycle API's session-list operation to obtain its new
`id:epoch:seed` and its session-destroy operation to remove both the live
session and its durable inventory entry; the CLI has no subcommand for
either (see [Rust integration API](rust-api.md#lifecycle-control-plane)). Recovery returns to the authenticated canonical
checkpoint read-only. A prior non-canonical branch is ephemeral and must be
forked again after restart.

The shipped debug fixture keeps the guest agent inactive on canonical execution.
Its content-addressed launch includes a fixed activation-only port and a single
blocking guest reader, but no token is sent and no agent runs. `fork-debug` first
commits the explicit non-canonical branch, writes the fixed token over the
already-established private stream, and waits up to 1,024 scheduler quanta for the
agent's typed feature advertisement. The response lists argv exec, PTY, resize,
SSH bridge, and channel-capacity support. If activation or negotiation fails, the command
still reports the committed branch identity together with the failure reason so
the branch remains discoverable and diagnosable. All commands and stream bytes
after activation use the versioned shared-memory/doorbell protocol; the activation
port carries only the fixed activation token.

An open exec, PTY, or SSH channel temporarily owns the same scheduler-mediated
debug run used for activation. Crucible advances only bounded quanta between
channel exchanges, returns the VM to a paused boundary after the final exit or
error record, and releases that ownership before a `goto` or reverse operation.
It refreshes the attached runtime coordinate after every completed quantum.
Repositioning first releases scheduler ownership, then closes active streams
with a typed error when atomic runtime replacement commits; it never leaves a
forked guest running independently. Each
CLI acquisition also uses a fresh channel identity, making it infeasible for
delayed SSH-proxy cleanup to close a channel opened by a later command.

Custom images must include a blocking bootstrap for the fixed activation
port and must not start or poll the agent during canonical execution. A missing
bootstrap is reported as a bounded activation failure rather than a hanging
debug command.

The intended workflow first creates the explicit branch, then opens a channel
in a second invocation. Both commands acquire and release the exclusive
controller lease:

```sh
./result/bin/crucible [daemon TLS flags] \
  debug --session <id:epoch:seed> --node node-a --allow-mutate fork-debug

./result/bin/crucible [daemon TLS flags] \
  debug --session <id:epoch:seed> --node node-a --allow-mutate \
  exec -- /bin/uname -a

./result/bin/crucible [daemon TLS flags] \
  debug --session <id:epoch:seed> --node node-a --allow-mutate \
  pty --columns 120 --rows 40 -- /bin/bash
```

Add `--record-transcript <path>` before `exec`, `pty`, or `ssh` to retain the
exact bounded guest-agent exchange. The CLI creates the path exclusively and
refuses to overwrite an existing file. A transcript starts with the eight-byte
`CRGT` version-1 header. Each following frame contains a one-byte direction
(`1` host-to-guest or `2` guest-to-host), three zero bytes, a little-endian
32-bit record length, and one complete `CRGI` record. Recording stops with an
error at 64 MiB. The file is branch-local diagnostic evidence: it is available
only for an explicitly authorized non-canonical guest channel and is never
included in canonical replay artifacts.

Guest channels also have a response-idle deadline. The default is 30 seconds;
set `--guest-idle-timeout <duration>` before the verb when a legitimately quiet
command needs longer. If no response arrives, Crucible closes the channel,
attempts bounded cleanup and controller-lease release, and reports an error that
distinguishes a missing fork-time agent from an indefinitely running CLI.
Durations accept `ticks`, `ns`, `us`, `ms`, or `s`.

`exec` uses direct argv execution and does not invoke a shell. `pty` bridges the
local standard streams to a guest controlling terminal. When standard input is
a terminal, the client enters raw mode, restores the original mode on every
normal exit path, and forwards `SIGWINCH` size changes to the guest PTY.

`ssh` is a transport byte bridge to the SSH server configured in the guest
agent; it is intended as an SSH `ProxyCommand`, not as an interactive SSH client
by itself. The suite exposes its AOS-built client as `./result/bin/ssh`, so this
workflow does not depend on a host OpenSSH installation. For example, wrap the
Crucible invocation in a script and configure:

```text
Host crucible-guest
  ProxyCommand /path/to/crucible-guest-proxy
```

The bridge does not grant access to the daemon host. The daemon role must grant
`observe,control,mutate,shell` for the
fork workflow. Guest channels are bounded and fail closed on malformed records,
backpressure, stale controller leases, or canonical sessions.

After that fork, GDB `continue`, `step`, and `vCont` requests are mediated by the
gateway and admitted as ordinary scheduler-owned session commands. They are
never forwarded directly to QEMU. GDB `step` currently means one deterministic
scheduler quantum; raw QEMU single-instruction stepping remains disabled.

## Current limitations

- `debug --session <id:epoch:seed>` requires `--daemon`; invoking `--session`
  locally without a daemon endpoint exits `4` without executing an operation.
  Local debugging without `--daemon` targets a reproduction artifact or
  savepoint handle path (`crucible debug <ARTIFACT|SAVEPOINT>`) and tears down
  its ephemeral loopback session when the command exits.
- Formal-oracle flags (`--formal-model`, `--workload-oracle`, `--oracle-mode`)
  are local-only and are rejected when combined with `--daemon`.
- `--at-failure` requires a reproduction artifact with an embedded live-QEMU
  replay contract; it is rejected for savepoint handles.
- `fork-debug` creates a non-canonical branch. Do not use its output as a normal
  replay-oracle artifact.
- Packaged GDB can inspect registers and threads through both local and daemon
  relays. QEMU currently rejects GDB's optional trace-status and detach packets;
  GDB reports those packet errors even though inspection succeeds. After GDB
  disconnects on a persistent daemon session, the gateway reconnects and
  revalidates the private QEMU RSP endpoint, so a new `attach-gdb` invocation
  can inspect the same paused runtime without an intervening `goto`.
- The shipped fixtures activate the debug guest agent only after `fork-debug`
  commits the non-canonical branch. The packaged manual matrix requires feature
  negotiation and successful `exec`, PTY, resize, and SSH bridging on both
  architectures. A custom image without the activation reader still reaches the
  bounded response-idle error instead of hanging indefinitely.
- A successful debugger runtime reposition invalidates every active guest
  channel and the next channel poll returns a typed `ClosedChannel` error.
- `goto` reports the requested coordinate separately from the landed
  configuration, runtime state, virtual time, schedule/event prefixes, and
  per-node instruction counts. Two requested coordinates may still share a
  configuration identity when no schedule decision separates them, so compare
  the complete landed tuple. A virtual-time or node-icount request selects the
  latest recorded production boundary not after that coordinate; it does not
  substitute the newest boundary merely because the configuration identity is
  unchanged. Reverse-step requires an earlier recorded schedule
  or event coordinate and returns exit `4` when none is available, including a
  branch opened at genesis with an empty schedule.
- Guest transcripts are operator-owned files. Runtime reposition closes the
  recorded channel; reopen a new channel and choose a new transcript path after
  repositioning.

## Failure investigation workflow

Preserve the scenario, seed, trace, failure artifact, session identity, and
every debugger response needed to explain a failure. Use the packaged
`crucible`, QEMU, and plugin outputs together; substituting a model backend does
not establish a live-QEMU result. Give each investigation a new artifact
directory, prefer `--format json` for machine-readable evidence, and record the
exact command and exit status for every run. Never overwrite an existing
artifact or guest transcript.

Before changing anything, run the scenario at least twice with the same seed
and compare its terminal outcome, causal log, and fingerprint. When replay-byte
validation matters, capture JSONL with `--trace ORIGINAL` and pass that trace
directly to `replay ARTIFACT --check ORIGINAL`.

Inspect the canonical execution read-only first. Record the assertion state,
scheduler frontier, event offset, landed runtime coordinate, per-node
instruction counts, and fingerprints. Exercise `reverse-step`,
`reverse-continue`, and `goto` deliberately. A successful reverse operation
must land at a strictly earlier event/runtime tuple even when the configuration
hash repeats. A history-floor error means that the requested history was not
retained; it is not evidence of a match.

Create an explicit `fork-debug` branch before injecting a fault, advancing
execution under operator control, or opening `exec`, PTY, or SSH guest channels.
Preserve the branch identity and failure reason if guest-agent activation fails.
Use bounded commands for probes, record a transcript when its bytes matter, and
do not issue independent GDB run control while a guest channel owns the
scheduler-mediated debug run.

Diagnose from the earliest causal discrepancy:

1. Locate the first assertion failure or divergence in the causal log.
2. Rewind to the preceding event or quantum and inspect the landed coordinate.
3. Compare the relevant registers, memory, device state, logs, and guest process
   state.
4. Fork and replay the smallest hypothesis-changing action, including a typed
   fault when appropriate.
5. Repeat from the same recorded coordinate and seed, rejecting explanations
   that do not reproduce.

The final report should include the terminal outcome, violated assertion, seed,
frontier, quanta, artifact path, earliest causal discrepancy, supporting
commands, and any debugger behavior that prevented a conclusion. Distinguish a
product bug from a scenario-authoring error and report unsupported, timed-out,
malformed, or architecture-specific behavior without silently changing the
backend. Close guest channels, release the controller lease, and stop the live
session when the investigation finishes.

## Remote GDB attachment

Start `serve --production-qemu` with mutual TLS and grant the operator
certificate at least `observe,control`; see [Daemon operation](daemon.md). After
creating a paused inline-scenario session, use its full reference in
`id:epoch:64-lowercase-hex-seed` form:

```sh
./result/bin/crucible \
  --daemon https://daemon.example:9000 \
  --daemon-ca server-ca.crt \
  --daemon-cert operator.crt \
  --daemon-key operator.key \
  debug \
  --session 7:12:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --node node-a \
  --gdb-listen 127.0.0.1:0 \
  attach-gdb
```

The CLI acquires the session's exclusive controller lease, asks the daemon to
attach its private standalone gateway, binds the requested client-side loopback
listener, and prints the actual address. Connect ordinary GDB to that address in
a second terminal. Closing GDB or pressing Ctrl-C closes the relay and releases
its lease holder. Independent commands from the same authenticated operator use
separate holders, so finishing one command cannot close the relay or invalidate
another command already in flight. A different operator remains excluded until
the final holder closes. Internally, an acquisition token is reused for a
lost-response retry but never shared between independently released command
lifetimes. Direct release of a holder backing a live relay is rejected; relay
close owns that release. Retrying attachment for the same live session is idempotent: the
gateway reconnects the private QEMU RSP endpoint, verifies its paused state, and
replays acknowledged thread selections and hardware breakpoints before serving
the next GDB client. If a state-changing RSP reply or scheduler operation was
still pending at disconnect, or reconnection fails, the gateway deactivates the
backend and rejects later RSP requests until a runtime reposition promotes a
fresh backend.

The daemon-local address is never exposed directly to the remote operator. All
GDB bytes cross either mutual-TLS HTTP/2 or the explicitly trusted cleartext
transport, and the daemon rechecks the transport-derived principal and lease
generation on every chunk.
