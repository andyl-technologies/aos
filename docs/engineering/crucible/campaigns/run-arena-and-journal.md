# Run Arena, Run Authority Journal, and Run Journal

A campaign attempt is one deterministic execution of a multi-VM QEMU world
under the host scheduler. Apart from guest memory and device state inside QEMU,
every piece of host state belongs to one of three explicit architectural
owners:

- the **Run Arena**, which owns modeled host-side state and its canonical
  verification identity;
- the **Run Authority** and its durable **Run Authority Journal**, which own
  live operating-system resources and crash-safe startup reclamation; and
- the **Run Journal**, which is the single append-only, segmented event log for
  the run.

These structures keep hot fork, exact checkpoint, pause, restart recovery, and
offline verification interchangeable realizations of the same modeled execution
without changing configuration identity, campaign truth, or the Crucible/QEMU
process boundary.

## Five-class state separation

`ProductionVmLifecycleLoop` (`crates/crucible/crucible-daemon/src/vm_lifecycle/run_state.rs`)
regroups all host state reachable from a running attempt into five explicit,
disjoint structs (enforced by an exhaustive-destructure unit test):

| Struct | Meaning | Persistence and cloning |
| --- | --- | --- |
| `RunArena` | Modeled host state that evolves with the run (network routing/fault state, trigger/assertion evaluation cursor, recorded controls, console state, signal-fault ledger, guest-selectable state, terminal checkpoint metadata) | Frozen into `FrozenRunArena`, persisted as canonical chunks, hashed into `StateRootV0` |
| `RunInputs` | Immutable construction inputs (scenario definition, configuration, authored artifacts, attempt bounds, stop frontier) | Referenced by content identity; excluded from the mutable state root |
| `RunAuthority` | Non-`Clone` live operating-system resources (QEMU node set, cgroups, sockets, shared-memory rings, temporary directories, leases, hot-fork disk/backing owners) in strict fail-closed drop order | Never cloned or serialized; rebound from explicit resource recipes and proofs |
| `RunCaches` | Reconstructible caches (lowered lookup indexes, launch profiles, run-local catalogs) | Rebuilt or discarded on restore and adoption |
| `RunTransients` | Per-quantum scratch and unsettled boundary state (held host outcomes, live-network prefixes, pending branch continuations, active publication handoffs) | Must satisfy `settle(purpose)` before freezing for a given purpose |

A value that may legitimately differ between two equivalent realizations of the
same configuration — such as process generations, host paths, descriptor
numbers, or execution bindings — lives outside `RunArena` and never enters
canonical identity.

### Unified `FrozenRun`, settlement gate, and O(1) CoW staging

- **Unified continuation carrier (`FrozenRun`):** Both exact checkpoints and
  in-memory hot-fork continuations capture the same `FrozenRun { frozen_arena:
  FrozenRunArena, journal_position: JournalPosition, tier_attachment:
  FrozenRunTierAttachment }` value, where `FrozenRunTierAttachment` selects
  either `Exact(ExactTierAttachment)` or `Hot(HotTierAttachment)`.
- **Purpose-scoped settlement (`settle` / `unsettled`):** All capture-readiness
  checks and refusal diagnostics flow through `ProductionVmLifecycleLoop::unsettled(purpose)`
  and `settle(purpose)` parameterized by `SettlePurpose` (`ExactCheckpoint` or
  `HotForkWorld`), ensuring exact and hot capture enforce the same modeled
  quiescence invariants while preserving purpose-specific requirements (such as
  live-process quiescence vs. unresolved lifecycle ownership).
- **O(1) copy-on-write staging:** Per-quantum staging and rollback tables use
  persistent `Arc` sharing with `Arc::make_mut` mutation so quantum boundaries
  avoid deep cloning unchanged state: 9p `FsTree` (`Arc<Node>`), scheduler
  `TriggerActionState` (`Arc<TriggerActionState>`), fault evaluation cursors
  (`Arc<BTreeMap<u64, u64>>`), network fault effect state
  (`Arc<NetworkEffectRuntimeState>`), and `recorded_controls`
  (`Arc<Vec<ProductionVmRecordedControl>>`).

### Non-gating StateRoot v0 probe

`compute_state_root_v0` computes a domain-separated BLAKE3 digest (`StateRootV0`)
over the canonical modeled fields of `RunArena` (or `FrozenRunArena`) combined
with the `JournalPosition` entry count and running entry-prefix / causal
digests. Because it excludes host process generations, file paths, and
`RunAuthority` handles, live runs, hot-fork continuations, and exact checkpoints
at the same settled boundary produce identical `StateRootV0` digests. The probe
is strictly diagnostic and non-gating: it does not alter configuration identity
or campaign truth.

## Graceful `draining` daemon restart

`LocalExecutorWorkerPool` supports a graceful `draining` state (`POOL_DRAINING`)
for planned daemon restarts via `ExecutorDrainPolicy` and
`drain_active_runs_to_paused_raw` (and
`drain_active_runs_to_paused_raw_with_hot_demotion`):

1. Entering `draining` rejects new `submit_attempt` and
   `resume_attempt_execution` requests with `LocalExecutorPoolServiceError::Draining`
   while preserving read-only status queries (`get_attempt_execution`,
   capacity/status inspection).
2. Idle workers stop claiming queued attempts so no new work starts during the
   drain window.
3. The pool issues checkpoint requests to every active execution through
   `LocalExecutorSupervisor::request_checkpoint_for_all_active`, letting active
   runs reach a clean settled boundary and publish `Paused(Raw)` checkpoints
   within `ExecutorDrainPolicy::checkpoint_timeout`.
4. Any straggler still active after the timeout is canceled cleanly so shutdown
   always terminates within bounded time.
5. Published hot-fork source worlds are demoted via
   `demote_published_boundaries` on `ManagedQemuHotForkSourceWorldPool` /
   `PackagedQemuHotForkSourceOwner` so only durable checkpoint roots remain
   across restart.

## Explicit `Raw | Promoted` pause admission

An exact pause produces a durable checkpoint root in two phases:

1. **Raw capture (`Paused(Raw)`):** the worker publishes the exact checkpoint
   closure root-last and transitions the attempt record from
   `CheckpointPublishing` to `Paused { phase: Raw, promotion_basis: Some(_) }`.
2. **Replay-oracle promotion (`CheckpointPromoting` -> `Paused(Promoted)`):**
   a promotion worker authenticates the raw root against an independently
   replayed thin baseline, publishes the promoted root, and commits
   `Paused { phase: Promoted, promotion_basis: None }`.

Admission rules enforce this distinction strictly:

- Attempt-state ledger records carry the explicit `PausedCheckpointPhase`
  (`Raw` or `Promoted`) in record version 16, rather than inferring promotion
  from an absent promotion basis. A `Promoted` record must have no remaining
  promotion basis, and a raw savepoint-capture record must retain its matching
  promotion basis.
- `submit_attempt` returns `AlreadyPaused` **only** when the durable record is
  `Paused(Promoted)`.
- `resume_attempt_execution` admits a resume **only** from `Paused(Promoted)`.
- While a record is `Paused(Raw)` or `CheckpointPromoting`, both
  `submit_attempt` and `resume_attempt_execution` return the retryable
  `NotCurrentPromotionPending` disposition (`not-current(promotion-pending)`),
  distinct from the stable `NotCurrent` of a stale or foreign request. Neither
  call mutates the ledger record or discards in-flight promotion work.
- The coordinator driver (`CampaignExecutorDriver`) treats
  `NotCurrentPromotionPending` as a retryable scheduling wait rather than a
  reason to resubmit from origin. Once promotion commits `Paused(Promoted)`,
  the next submission sees `AlreadyPaused` with the promoted checkpoint ID and
  proceeds to `resume_paused`.

## Demanded `ExactCheckpoint` hot-fork routing

`QemuHotFirstExecutionRouter` routes eligible `AttemptStartMode::Execute`
attempts through the hot-fork runner both at canonical genesis
(`resume_checkpoint == None`) and at an authenticated exact checkpoint
(`resume_checkpoint == Some(checkpoint)`), provided the attempt is not a
continuation-input replay or an `AfterAttempt` start.

When an `ExactCheckpoint` source is already retained or materialized on demand
by the hot-fork source provider, the attempt executes on the hot-fork path
directly. When no eligible source is available or the hot-fork factory declines,
the router falls through cleanly to the exact-origin fallback runner while
preserving exclusive reconciliation ownership on the chosen route.

### Hot-fork anchor roots and deepest-ancestor checkout

`HotForkAnchorCatalog` (`crates/crucible/crucible-daemon/src/qemu_hot_fork_world/anchor.rs`)
indexes retained hot-fork source roots (`HotForkAnchorRoot`) keyed by
`(scenario_id, seed, schedule_prefix_hash)` over `FrozenRun` boundaries.
When `QemuHotFirstExecutionRouter` receives an eligible `Execute` attempt,
`select_deepest_anchor` walks schedule prefixes from the target schedule length
down to `0` to select the deepest matching ancestor root and its remaining
suffix decisions (`HotForkAnchorSelection`), supporting multi-node topologies
(including 2-, 3-, and 5-node Envoy proxy worlds) while keeping schedule
determinism and `StateRootV0` equivalent across thin, exact, and hot
realizations.

## Durable Run Authority Journal and startup reclamation

Live operating-system resources belong to one daemon process and cannot survive
a crash cleanly through in-process drop guards alone. Because the packaged
executor retires ephemeral native namespaces (`campaign-workers`,
`campaign-finding-replays`, `campaign-checkpoint-promotions`,
`campaign-baked-genesis`, `campaign-debug`, `campaign-hot-fork-sources`, and
`campaign-hot-fork-demanded`) on restart, storing process journals only inside
those namespaces caused prior `run-state.json` records to be deleted unread.

The packaged executor therefore maintains a durable **Run Authority Journal**
in a dedicated non-retired namespace (`campaign-run-authority`) alongside the
assignment ledger and prepared-result journals:

- Each active run writes a checksummed, atomically renamed and fsynced
  `RunAuthorityRecord` containing the run/attempt identity, daemon epoch,
  recorded cgroup path, workspace path, and live QEMU process identities (PID,
  Linux start-time ticks, and executable path).
- At startup under a new daemon epoch, after acquiring the repository GC
  exclusion guard and opening the assignment ledger — and **strictly before**
  retiring any native namespace — the executor runs authority reconciliation:
  1. It scans every active or previously quarantined record in
     `campaign-run-authority` plus any legacy `run-state.json` process journals
     present under the soon-to-be-retired native namespaces.
  2. For each prior-epoch record, it reclaims resources in reverse dependency
     order: kill and reap verified QEMU processes (verifying PID + start-time
     ticks so recycled PIDs are never signaled), remove orphaned cgroups, and
     clean up orphaned workspace directories.
  3. Reaped records are marked reaped and removed; resources that cannot be
     reaped are recorded as `Quarantined` with their cause. A quarantined
     resource blocks startup only if it remains live and conflicts with a
     resource required by the new daemon epoch.
- Only after authority reconciliation completes does startup retire the
  ephemeral native namespaces.

## Unified Run Journal and O(1) streaming evaluation

Every run has one **Run Journal** (`crucible_engine::scheduler::run_journal`)
acting as the single source of event-log entries:

- **Single writer, shared `Send + Sync` readers:** the scheduler owns the sole
  mutable `RunJournal` writer and appends each quantum's dense batch once.
  Observers, drivers, session hubs, debuggers, and finding runners consume
  lightweight `Send + Sync` `RunJournalHandle` snapshots that share immutable
  sealed segment descriptors and a bounded tail view without copying the log.
- **Size and modeled-stop sealing only:** the open tail seals strictly before
  an entry would push its canonical segment encoding past the 8 MiB target
  (hard ceiling 16 MiB; any single entry exceeding 8 MiB fails closed), and at
  the attempt's modeled stop. Checkpoint, pause, fork, retention, and
  materialization decisions **never** seal a segment.
- **Open tail carried by value:** a `JournalPosition` records the entry count,
  running digests, sealed segment references, and (for captures) the open tail
  bytes/entries (`<= 8 MiB`) by value. A restored or forked journal installs
  that open tail and seals at the exact same offsets as an uninterrupted run,
  making segment IDs and chain hashes invariant to checkpoint, pause, and fork
  boundaries.
- **Unified segment identity:** every sealed segment is canonically encoded
  once and identified everywhere by `ContentId(ObjectKind::Trace, schema,
  bytes)`. Durable executor segment stores synchronize segment bytes and parent
  directories before issuing a seal receipt binding `ContentId` to byte length.
- **O(1) incremental digests and hash-only offset chain:**
  - The running **entry-prefix digest** folds each appended entry via
    domain-separated BLAKE3 (`crucible.run-journal.entry-prefix.v1`) over
    `(previous_digest, u64be(sequence), entry.content_hash)`, depending only on
    the entry sequence and never on seal or batch boundaries.
  - The running **causal digest** (`crucible.run-journal.causal-prefix.v1`)
    folds causal-class entries incrementally in O(1) per entry using their
    dense causal index, eliminating O(N) whole-log rescans at checkpoints and
    observations.
  - The per-append `EventLogOffset` chain is maintained as a hash-only
    projection over each appended batch's canonical bytes without persisting
    redundant per-append segment blobs.

### Streaming trigger, identity, and 9p helpers

Complementing the Run Journal, host evaluation avoids quadratic rescans and
unbounded retention on long attempts:

- **Streaming byte-automata console matching:** console marker and substring
  matchers advance an incremental KMP failure-function automaton per incoming
  console chunk (`ConsoleSubstringAutomaton`) instead of concatenating the
  entire console stream and rescanning from byte zero on every chunk.
- **Single-pass condition and coverage folding:** condition evaluation and
  observability folds avoid repeated multi-pass scans over the event prefix.
- **Memoized configuration identity:** `Configuration` caches its derived
  `ContentHash` cleanly so repeated `Configuration::id()` calls during
  scheduling, routing, and search do not re-encode and re-hash the full
  schedule on every boundary.
- **9p visibility compaction:** `NinepVisibilityState` compacts updates below
  the universally visible compaction floor into a bounded per-path residue,
  indexes live updates by path for O(1) lookups instead of linear full-history
  scans, and retires superseded sessions on session reset.

## Process and license boundary

Run Arena, Run Authority Journal, and Run Journal code lives entirely in the
Apache-licensed host crates (`crucible-engine`, `crucible-device`,
`crucible-campaign`, `crucible-daemon`). QEMU guest memory, device VMState, and
plugin internals remain inside the GPL-side QEMU process and appear on the host
only as opaque content-addressed artifacts crossed through the versioned socket
and shared-memory protocols.
