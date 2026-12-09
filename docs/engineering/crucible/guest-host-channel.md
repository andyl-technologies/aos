# Guest-host channel

Crucible's default mode is **black-box**: unmodified guests require no agent,
kernel patch, or image edits. The guest-host channel is an opt-in **white-box**
addition (`WhiteBoxPolicy::Enabled`) where a guest rings a synchronous trapped
instruction to emit observational markers or request seeded app-controlled
randomness without perturbing determinism.

Authoritative sources: `crucible-qemu-protocol/src/{doorbell_abi,doorbell_frame,doorbell_marker,app_random_transport}.rs`
(permissive single source re-exported by plugin and guest),
`crucible-qemu-plugin/src/{whitebox_doorbell,runtime/live_whitebox}.rs`,
`crucible-qemu-host/src/launch/whitebox_setup.rs`,
`crucible-engine/src/trigger/`, and `crucible-guest` (`pkgs/tools/crucible-guest.nix`).

## Black-box floor and readiness

`BLACK_BOX_OBSERVATION_KINDS` (`crucible-engine/src/trigger/observability.rs`)
defines the 7 OS-agnostic host observation surfaces: `NetworkTraffic`,
`DiskOrNinePIo`, `ConsoleSerialOutput` (output-only sink, never host control or
guest input), `ArchitecturalStateSample`, `RunOutcome`, `CrashOrHangDetection`,
and `BasicBlockCoverage`. All black-box observations require icount stamps and
virtual-time order.

`ReadyPoint` (`FixedIcount`, `NetworkIdle`, `ConsoleMarker`, or white-box-only
`AgentSignal`) hashes into World identity and resolves deterministically via
`resolve_ready_point` over the checked log prefix (never wall clock;
`AgentSignal` fails without `WhiteBoxPolicy::Enabled`).

## Trapped-instruction doorbell (ABI v4)

A trapped instruction is synchronous with exact instruction retirement, touches
no device queue/interrupt state, and requires no guest driver. (Guest
introspection `CRGX`/`CRGI` and campaign selectables reuse the same trap with
independently versioned codecs.)

```text
WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION = 4
  x86_64:   out 0xe7, al   (bytes: e6 e7)       ptr=rax, len=rcx  (port 0x00e7 via ioperm)
  aarch64:  hint #0x4c     (bytes: 9f 29 03 d5) ptr=x0,  len=x1   (architecturally inert at EL0)
```

### Exact icount at the trap

At translation time, the plugin installs an execution callback only on the exact
doorbell bytes plus a TB-entry callback that caches
`qemu_plugin_icount_at_tb_entry()` per vCPU without allocation:

```text
userdata      = (tb_insns << 32) | (index + 1)
marker_icount = tb_entry_icount + index   (validated: tb_entry_icount + tb_insns == observed raw)
```

Published marker coordinates convert to pre-instruction logical ticks
(`pre_instruction_tick_ps` subtracts remaining instruction distance *
`TICKS_PER_INSTRUCTION` from block-end tick, preserving idle-advance bias).
Missing/stale TB metadata fails closed (`LiveWhiteboxError::IcountObservation`).

### Setup validation, collisions, and memory addressing

- With `whitebox=off`, no trap is installed (x86 port `0xe7` is unhandled,
  aarch64 `hint #0x4c` is a no-op).
- With `whitebox=on`, `PluginWhiteboxDoorbell::registration_plan` requires a
  matching `WhiteboxDoorbellSetupValidation::CollisionFree` attestation,
  `qemu_plugin_register_vcpu_insn_exec_cb`, `qemu_plugin_read_memory_vaddr`, and
  `max_payload_len in 1..=4608`. On x86, `crucible-qemu-host` probes `info mtree
  -f` on the stopped machine to verify port `0x00e7` falls into unassigned `io`
  before passing `whitebox_setup=x86-port-00e7-unclaimed-v1` (aarch64:
  `aarch64-hint-4c-inert-v1`). Collisions fail setup loudly.
- Guest memory reads use `qemu_plugin_read_memory_vaddr` once at the trap
  coordinate when `checks.crucible.phase0.s5VirtualMemory` evidence passes
  (`VirtualPointerLength`), falling back fail-closed to a pinned shared page if
  evidence is absent.

## Frame format (`CRBL` v3) and marker vocabulary

`WhiteboxDoorbellFrame` (12 B little-endian header, frozen golden vectors):
`magic = 0x4c425243 ("CRBL")` (4 B), `version = 3` (2 B), `kind` (2 B),
`payload_len` (4 B), `payload[payload_len]`. `decode_bounded` validates length,
magic, version, and `payload_len <= max_payload_len` (<= 4608 B) **before**
reading or allocating guest memory. Malformed frames emit a decode diagnostic
and drop safely without crashing or perturbing guest state.

Closed kind table (`WhiteboxDoorbellMarkerKind`, v3; all observational except
kind 5):

| Kind | Name | Body (`lp_str` = u16 LE + UTF-8; `lp_id` = 1..=128 ASCII id) |
| --- | --- | --- |
| 1 | `assert` | `flavor` (0=always..3=unreachable), `condition`, `must_hit`, `id`, `msg`, `location`, `lp_kv[] details` |
| 2 | `lifecycle` | `event: u16` (`1=setup_complete`, `2=test_done`) |
| 3 | `event` | `lp_str name`, `lp_kv[] details` |
| 4 | `coverage` | `lp_str point` |
| 5 | `random_request` | `request_id: u32`, `width: u8 (1..=8)`, `lp_str stream_tag` (causal; see below) |
| 6–8 | `measurement_{begin,sample,end}` | `measurement`, `instance` (+ `metric`, `typed_value` for sample: i64, u64, reduced rational, bool, enum, <=512-elem vec) |
| 9 | `semantic_marker` | `marker`, `instance`, sorted `typed_detail[]` (<=64) |

Observational markers cross the dedicated plugin-to-host `WhiteboxMarkerEntry`
ring (never causal frame rings), drain at quantum boundaries, and enter the
event log as `Observational` (`ObservableEvent::guest_*` / `coverage_marker`),
excluded from causal comparison and execution fingerprints.

## App-controlled randomness (kind 5)

Kind 5 is the sole reply-bearing, state-affecting kind:

1. Plugin decodes `random_request`, forms length-framed stream name
   `app-random/node:<len>:<node>/stream:<len>:<tag>` (preventing cross-node
   prefix collisions), checks the scenario's `app_random_draw_cap` (default
   `u64::MAX`, enters `ScenarioDef` hash; overflow fails loudly with
   `AppRandomDrawCapExceeded`), and draws `next_u64` masked to `width * 8` bits.
2. Plugin writes `value LE[..width]` into the start of the guest request buffer
   at the exact `trap_icount` via `qemu_plugin_crucible_write_memory_vaddr`
   (gated by registration proof token; rejects early/late delivery) and publishes
   a `0xff05` (`WHITEBOX_SHMEM_KIND_APP_RANDOM_DECISION`) record on the marker
   ring (internal kinds `0xff06..=0xff09` serve campaign selectables).
3. Host independently re-derives the value from scenario seed and admits
   `Decision::RngDraw` (+ `Decision::Selection` for campaign branches).

A run with white-box enabled and zero random requests is fingerprint-identical
to white-box disabled.

## Optional static guest emitter (`crucible-guest`)

`crates/crucible/crucible-guest` (`pkgs/tools/crucible-guest.nix`, statically
linked with no ELF interpreter, emitting `doorbell_instruction_abi_version`
build metadata) wraps the shared codec and inline-assembly doorbell (`ioperm(2)`
on x86_64) for `always`, `sometimes`, `reachable`, `unreachable`,
`setup-complete`, `test-done`, `event`, `coverage`, `measurement-{begin,end}`,
`metric-sample`, `semantic-marker`, `get-random`, `selectable`, and `agent`.
Removing `crucible-guest` affects no core capability.

Verified by `checks.crucible.phase4.guestHost*`,
`phase2.qemuLiveWhiteboxDoorbell`, and `gate:abi-conformance`.
