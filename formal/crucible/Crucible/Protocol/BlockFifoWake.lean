/-
Copyright 2026 Andyl, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-/
import Crucible.Core.Machine

/-!
# Multi-chunk `crucible-shmem` block-I/O coroutine FIFO wake protocol (`BlockFifoWake`)

Formal small-step model of the coroutine submission, `CoQueue` parking,
`wake_generation` / `wake_bh` initial yield, `LiveDeviceCallbackState::poll_block`
inbound ring consumption, and `crucible_shmem_wake` fixpoint draining protocol
for multi-request, multi-chunk `virtio-blk` batches over `crucible-shmem`.

## Configurable policy knobs (`Rules`)

* `deferPreYieldPoll`: return `PENDING` from `poll_block` while
  `reqId ∈ blockInitialWaitPending` (the initial post-submit pre-yield poll).
* `strictInboundHeadOrder`: allow a waiter for `reqId` to consume from
  `inboundRing` **only** when the head of `inboundRing` is due and belongs to
  `reqId`, never demuxing a sibling's due head frame into `blockCompleted`.
  Paired with the bounded fixpoint wake loop in `crucible_shmem_wake` that
  repeats `qemu_co_enter_all(&waiters)` while `completionsConsumed` advances
  and `pendingRequests` is non-empty.
* `forceInitialYieldViaBh`: on a coroutine's initial wait after `block_submit`,
  even when `wakeGeneration ≠ observedGeneration`, schedule `wakeBhPending = true`
  (`wake_bh`) and still yield into `pendingRequests`, so every sibling in the
  `virtio_blk_handle_vq` batch submits Chunk 1 in exact guest order before
  `wake_bh` runs `crucible_shmem_wake`.

## Pre-fix counterexamples

* `preFixDemux_splitWake_3_2_diverges_replay`: for batch `[A(3 chunks), B(2 chunks)]`
  under `strictInboundHeadOrder = false`, a mid-batch split wake after `100`
  inverts `pendingRequests` to `[A(102), B(101)]`; on `Wake #2`, `A(102)` wakes
  first, demuxes `101` into `blockCompleted`, consumes `102`, and submits `A3`
  ahead of `B2`, diverging in `submittedChunks`, `coordinator.trace`, and
  `virtioUsedOrder` relative to unsplit batch wake.
* `preFixDemux_splitWake_2_1_diverges_virtioUsedOrder_only`: for batch
  `[A(2 chunks), B(1 chunk)]` under `strictInboundHeadOrder = false`, split wake
  produces 100% bit-identical `submittedReqIds`, `submittedChunks`, and
  `coordinator.trace` (`[A1, B1, A2]`), yet flips `virtioUsedOrder` (`vring_used`
  push order) from `[B, A]` to `[A, B]`.
* `preFixNoInitialBhYield_earlyGenBump_reorders_chunk2_ahead_of_sibling`: under
  `forceInitialYieldViaBh = false` (even with `deferPreYieldPoll = true` and
  `strictInboundHeadOrder = true`), an early `wake_generation` bump during
  `on_block_wait` lets Coroutine `A` return from `crucible_shmem_wait_one_poll`
  without yielding, re-poll, consume `A1`, and submit `A2` ahead of sibling
  Coroutine `B`'s `B1`.

## Positive theorems (under `defaultRules`)

* Concrete split-vs-unsplit invariance for `[A(3), B(2)]`
  (`defaultRules_splitWake_3_2_matches_unsplit`), `[A(2), B(1)]`
  (`defaultRules_splitWake_2_1_matches_unsplit`), and early `wake_generation`
  bump (`defaultRules_earlyGenBump_2_1_matches_unsplit`).
* Head-order preservation (`strictHeadOrder_pollOneWaiter_head_only`,
  `strictHeadOrder_enterWaiters_fifo_prefix`,
  `strictHeadOrder_wakeFixpoint_fifo_prefix`, and inductive
  `defaultRules_consumed_is_fifo_prefix_of_delivered`): under
  `strictInboundHeadOrder = true`, consumed request IDs are always an exact FIFO
  prefix of `inboundRing` / `deliveredReqIds` regardless of `pendingRequests`
  permutation, and `blockCompleted` remains empty.
* Fixpoint progress and deadlock-freedom
  (`strictHeadOrder_wakeSinglePass_progress`,
  `strictHeadOrder_wakeFixpoint_quiescent`): whenever the head of `inboundRing`
  is due and its owning waiter is parked in `pendingRequests`, one wake pass
  strictly increases `completionsConsumed` and pops that head, and the bounded
  fixpoint loop leaves no due head frame stranded while its owner is parked.
* No lost wake and unconditional initial yield
  (`forceInitialYield_early_gen_bump_sets_wakeBhPending`,
  `forceInitialYield_remaining_batch_wakes_all_siblings`,
  `defaultRules_never_skips_initial_yield`): an early `wake_generation` bump
  before initial park sets `wakeBhPending = true` while still yielding the
  coroutine, all remaining batch siblings submit Chunk 1 in exact guest order
  and park, and `runWakeBh` is enabled and observes every parked batch sibling.
-/

namespace Crucible.Protocol.BlockFifoWake

open Crucible

/-! ## Rules, domain types, and state -/

/-- Logical guest `virtio-blk` request / coroutine identifier (`A = 0`, `B = 1`, ...). -/
abbrev CoroutineId := Nat

/-- Policy knobs controlling the multi-chunk coroutine FIFO wake fixes. -/
structure Rules where
  /-- Defer pre-yield `poll_block` while `reqId ∈ blockInitialWaitPending`. -/
  deferPreYieldPoll : Bool := true
  /-- Enforce strict FIFO head-order consumption in `poll_block` (no out-of-order
  demux into `blockCompleted`) paired with the fixpoint loop in `crucible_shmem_wake`. -/
  strictInboundHeadOrder : Bool := true
  /-- Unconditionally yield on a coroutine's initial wait after `block_submit`,
  scheduling `wakeBhPending = true` when `wakeGeneration ≠ observedGeneration`. -/
  forceInitialYieldViaBh : Bool := true
  deriving DecidableEq, Repr, BEq

/-- Fixed production rules (`true, true, true`). -/
def defaultRules : Rules :=
  { deferPreYieldPoll := true
    strictInboundHeadOrder := true
    forceInitialYieldViaBh := true }

/-- Pre-fix rules with out-of-order `poll_block` demux enabled (`strictInboundHeadOrder = false`)
and single-pass `crucible_shmem_wake`. -/
def preFixDemuxRules : Rules :=
  { deferPreYieldPoll := true
    strictInboundHeadOrder := false
    forceInitialYieldViaBh := true }

/-- Pre-fix rules where `crucible_shmem_wait_one_poll` skips yielding on an early
`wake_generation` bump (`forceInitialYieldViaBh = false`), even with
`deferPreYieldPoll = true` and `strictInboundHeadOrder = true`. -/
def preFixNoInitialBhYieldRules : Rules :=
  { deferPreYieldPoll := true
    strictInboundHeadOrder := true
    forceInitialYieldViaBh := false }

/-- Combined pre-fix rules with both new fixes disabled while keeping
`deferPreYieldPoll = true`. -/
def preFixUnpatchedRules : Rules :=
  { deferPreYieldPoll := true
    strictInboundHeadOrder := false
    forceInitialYieldViaBh := false }

/-- One multi-chunk guest `virtio-blk` request submitted in a `virtio_blk_handle_vq` kick. -/
structure BatchRequestSpec where
  /-- Logical coroutine / guest request identifier. -/
  coId : CoroutineId
  /-- Total number of 4 KiB chunks (`totalChunks ≥ 1`). -/
  totalChunks : Nat
  /-- Deterministic host service latency (`0` for zero-latency requests). -/
  latency : Nat := 0
  deriving DecidableEq, Repr

/-- Outbound `SLOT_BLK_IO` frame pushed by a coroutine onto `outboundRing`. -/
structure OutboundFrame where
  /-- Monotonic `crucible-shmem` request ID. -/
  reqId : Nat
  /-- Owning guest `virtio-blk` coroutine. -/
  coId : CoroutineId
  /-- 1-based chunk index within `coId`. -/
  chunkIdx : Nat
  /-- Guest virtual icount at submission. -/
  requestIcount : Nat
  /-- Deterministic host service latency. -/
  latency : Nat
  deriving DecidableEq, Repr

/-- Inbound `SLOT_BLK_IO` completion frame pushed by the host onto `inboundRing`. -/
structure InboundFrame where
  /-- Matching `crucible-shmem` request ID. -/
  reqId : Nat
  /-- Owning guest `virtio-blk` coroutine. -/
  coId : CoroutineId
  /-- 1-based chunk index within `coId`. -/
  chunkIdx : Nat
  /-- Deterministic delivery coordinate (`requestIcount + latency`). -/
  deliveryIcount : Nat
  deriving DecidableEq, Repr

/-- Host coordinator lifecycle phase for a serviced chunk. -/
inductive CoordPhase where
  | admit
  | resolve
  | deliver
  deriving DecidableEq, Repr, BEq

/-- One phase record in `CoordinatorState.trace`. -/
structure CoordTraceEntry where
  reqId : Nat
  coId : CoroutineId
  chunkIdx : Nat
  phase : CoordPhase
  serviceIcount : Nat
  deriving DecidableEq, Repr

/-- Host-side coordinator trace state. -/
structure CoordinatorState where
  /-- Append-only phase trace (`admit`, `resolve`, `deliver`). -/
  trace : List CoordTraceEntry := []
  deriving DecidableEq, Repr

/-- Execution phase of a coroutine currently running inside `crucible_shmem_poll_until_ready`
before it yields into `pendingRequests`. -/
inductive ActivePhase where
  /-- Submitted `reqId`, awaiting initial `wake_generation` snapshot, pre-yield
  `poll_block`, and `on_block_wait(reqId)`. -/
  | preInitialWait
  /-- Completed `on_block_wait(reqId)` with snapshot `observedGen`, awaiting
  `crucible_shmem_wait_one_poll`. -/
  | awaitingWaitOnePoll (observedGen : Nat)
  /-- Returned immediately from `crucible_shmem_wait_one_poll` without yielding
  (`forceInitialYieldViaBh = false`), about to re-poll in `crucible_shmem_poll_until_ready`. -/
  | retryPollNoYield
  deriving DecidableEq, Repr

/-- A coroutine parked in `BDRVCrucibleShmemState.pending_requests` (`CoQueue`). -/
structure ParkedWaiter where
  /-- Owning guest `virtio-blk` coroutine. -/
  coId : CoroutineId
  /-- In-flight `crucible-shmem` request ID this waiter is blocked on. -/
  reqId : Nat
  /-- 1-based chunk index of `reqId`. -/
  chunkIdx : Nat
  /-- Number of 4 KiB chunks remaining strictly after `reqId` completes (`0` means
  completing `reqId` calls `virtqueue_push(coId)`). -/
  remainingChunks : Nat
  /-- Deterministic latency for follow-up chunks. -/
  latency : Nat
  deriving DecidableEq, Repr

/-- A coroutine actively running in `crucible_shmem` (not yet yielded into `pendingRequests`). -/
structure ActiveCoroutine where
  coId : CoroutineId
  reqId : Nat
  chunkIdx : Nat
  remainingChunks : Nat
  latency : Nat
  /-- Whether this coroutine is executing its initial wait after `block_submit`. -/
  isInitialWait : Bool
  phase : ActivePhase
  deriving DecidableEq, Repr

/-- Projects an active coroutine to the `ParkedWaiter` entry queued by `qemu_co_queue_wait`. -/
def ActiveCoroutine.toParkedWaiter (ac : ActiveCoroutine) : ParkedWaiter where
  coId := ac.coId
  reqId := ac.reqId
  chunkIdx := ac.chunkIdx
  remainingChunks := ac.remainingChunks
  latency := ac.latency

/-- Complete coupled state of multi-chunk `crucible-shmem` coroutine batching and wake FIFO. -/
structure State where
  /-- Guest virtual icount `T`. -/
  guestIcount : Nat
  /-- Next monotonic `crucible-shmem` request ID. -/
  nextReqId : Nat
  /-- Unstarted guest requests remaining in the active `virtio_blk_handle_vq` kick. -/
  pendingBatch : List BatchRequestSpec
  /-- Currently running coroutine prior to yielding into `pendingRequests`, if any. -/
  activeCo : Option ActiveCoroutine
  /-- `BDRVCrucibleShmemState.pending_requests` (`CoQueue` FIFO order: head wakes first). -/
  pendingRequests : List ParkedWaiter
  /-- `BDRVCrucibleShmemState.wake_generation`. -/
  wakeGeneration : Nat
  /-- Whether the deferred initial-yield bottom-half (`wake_bh`) is scheduled. -/
  wakeBhPending : Bool
  /-- Whether a host wake doorbell is pending on `wake_fd`. -/
  wakeDoorbellPending : Bool
  /-- Plugin → host `SLOT_BLK_IO` ring (FIFO). -/
  outboundRing : List OutboundFrame
  /-- Host → plugin `SLOT_BLK_IO` ring (FIFO). -/
  inboundRing : List InboundFrame
  /-- Host-side coordinator trace. -/
  coordinator : CoordinatorState
  /-- Out-of-order completions buffered in `LiveDeviceCallbackState::block_completed`
  (always empty under `strictInboundHeadOrder = true`). -/
  blockCompleted : List InboundFrame
  /-- Request IDs awaiting their initial post-submit `on_block_wait`. -/
  blockInitialWaitPending : List Nat
  /-- Monotonic counter of completed chunk responses consumed by waiters. -/
  completionsConsumed : Nat
  /-- Append-only log of request IDs in exact host delivery order onto `inboundRing`. -/
  deliveredReqIds : List Nat
  /-- Append-only log of request IDs in exact submission order onto `outboundRing`. -/
  submittedReqIds : List Nat
  /-- Append-only log of `(coId, chunkIdx, reqId)` triples in exact submission order. -/
  submittedChunks : List (CoroutineId × Nat × Nat)
  /-- Append-only log of request IDs in exact consumption order by waiters. -/
  consumedReqIds : List Nat
  /-- Append-only log of `virtqueue_push` completions (`coId`) when `remainingChunks = 0`. -/
  virtioUsedOrder : List CoroutineId
  deriving DecidableEq, Repr

/-- Initial quiescent state parameterized by starting guest icount and request ID. -/
def State.initWith (startIcount startReqId : Nat) : State where
  guestIcount := startIcount
  nextReqId := startReqId
  pendingBatch := []
  activeCo := none
  pendingRequests := []
  wakeGeneration := 0
  wakeBhPending := false
  wakeDoorbellPending := false
  outboundRing := []
  inboundRing := []
  coordinator := { trace := [] }
  blockCompleted := []
  blockInitialWaitPending := []
  completionsConsumed := 0
  deliveredReqIds := []
  submittedReqIds := []
  submittedChunks := []
  consumedReqIds := []
  virtioUsedOrder := []

/-- Default initial state at `icount = 1` with `nextReqId = 100`. -/
abbrev State.init : State := State.initWith 1 100

/-! ## `poll_block`, single-pass wake, and fixpoint wake helpers -/

/-- Removes the first frame matching `reqId` from `blockCompleted` (pre-fix path only). -/
def takeBufferedByReqId (reqId : Nat) :
    List InboundFrame → Option (InboundFrame × List InboundFrame)
  | [] => none
  | f :: rest =>
    if f.reqId == reqId then
      some (f, rest)
    else
      match takeBufferedByReqId reqId rest with
      | none => none
      | some (found, rest') => some (found, f :: rest')

/-- Pre-fix out-of-order demux loop (`strictInboundHeadOrder = false`): drains due
sibling frames from `inboundRing` into `buf` until `reqId` reaches the head or no
further due frame is available. -/
def demuxInboundFor (guestIcount reqId : Nat) :
    List InboundFrame → List InboundFrame →
      Option InboundFrame × List InboundFrame × List InboundFrame
  | [], buf => (none, [], buf)
  | f :: rest, buf =>
    if f.deliveryIcount ≤ guestIcount then
      if f.reqId == reqId then
        (some f, rest, buf)
      else
        demuxInboundFor guestIcount reqId rest (buf ++ [f])
    else
      (none, f :: rest, buf)

/-- Models `LiveDeviceCallbackState::poll_block(reqId)` parameterized by `rules`. -/
def pollForReqId (rules : Rules) (s : State) (reqId : Nat) :
    Option InboundFrame × List InboundFrame × List InboundFrame :=
  if rules.deferPreYieldPoll && s.blockInitialWaitPending.contains reqId then
    (none, s.inboundRing, s.blockCompleted)
  else if rules.strictInboundHeadOrder then
    match s.inboundRing with
    | f :: rest =>
      if f.deliveryIcount ≤ s.guestIcount && f.reqId == reqId then
        (some f, rest, s.blockCompleted)
      else
        (none, s.inboundRing, s.blockCompleted)
    | [] => (none, [], s.blockCompleted)
  else
    match takeBufferedByReqId reqId s.blockCompleted with
    | some (f, bufRest) => (some f, s.inboundRing, bufRest)
    | none => demuxInboundFor s.guestIcount reqId s.inboundRing s.blockCompleted

/-- Executes one woken waiter `w` inside `qemu_co_enter_all(&waiters)`:
polls `poll_block(w.reqId)`, consumes if ready (pushing `virtqueue_push` when
`remainingChunks = 0`, or submitting the next chunk and re-parking at the tail
of `pendingRequests`), or re-parks `w` at the tail of `pendingRequests` on `PENDING`. -/
def pollOneWaiter (rules : Rules) (s : State) (w : ParkedWaiter) : State :=
  let (res, newInb, newBuf) := pollForReqId rules s w.reqId
  match res with
  | none =>
    { s with
      inboundRing := newInb
      blockCompleted := newBuf
      pendingRequests := s.pendingRequests ++ [w] }
  | some f =>
    let sConsumed :=
      { s with
        inboundRing := newInb
        blockCompleted := newBuf
        completionsConsumed := s.completionsConsumed + 1
        consumedReqIds := s.consumedReqIds ++ [f.reqId] }
    match w.remainingChunks with
    | 0 =>
      { sConsumed with
        virtioUsedOrder := sConsumed.virtioUsedOrder ++ [w.coId] }
    | r + 1 =>
      let newReqId := sConsumed.nextReqId
      let nextChunk := w.chunkIdx + 1
      let outFrame : OutboundFrame :=
        { reqId := newReqId
          coId := w.coId
          chunkIdx := nextChunk
          requestIcount := sConsumed.guestIcount
          latency := w.latency }
      let nextWaiter : ParkedWaiter :=
        { coId := w.coId
          reqId := newReqId
          chunkIdx := nextChunk
          remainingChunks := r
          latency := w.latency }
      { sConsumed with
        nextReqId := newReqId + 1
        outboundRing := sConsumed.outboundRing ++ [outFrame]
        submittedReqIds := sConsumed.submittedReqIds ++ [newReqId]
        submittedChunks := sConsumed.submittedChunks ++ [(w.coId, nextChunk, newReqId)]
        pendingRequests := sConsumed.pendingRequests ++ [nextWaiter] }

/-- Enters a snapshot list of waiters in `CoQueue` order (`qemu_co_enter_all(&waiters)`). -/
def enterWaiters (rules : Rules) (s : State) (ws : List ParkedWaiter) : State :=
  ws.foldl (pollOneWaiter rules) s

/-- Executes one swap-and-enter pass of `crucible_shmem_wake`. -/
def wakeSinglePass (rules : Rules) (s : State) : State :=
  let waiters := s.pendingRequests
  enterWaiters rules { s with pendingRequests := [] } waiters

/-- Bounded fixpoint wake loop of patched `crucible_shmem_wake`: repeats
`wakeSinglePass` while `completionsConsumed` advances and `pendingRequests` is
non-empty. Under `strictInboundHeadOrder = true`, `fuel = s.inboundRing.length + 1`
always reaches quiescence. -/
def wakeFixpointLoop (rules : Rules) : Nat → State → State
  | 0, s => s
  | fuel + 1, s =>
    if s.pendingRequests.isEmpty then
      s
    else
      let s1 := wakeSinglePass rules s
      if s1.completionsConsumed > s.completionsConsumed && !s1.pendingRequests.isEmpty then
        wakeFixpointLoop rules fuel s1
      else
        s1

/-- Dispatches the wake pass body according to `rules.strictInboundHeadOrder`. -/
def runWakeBody (rules : Rules) (s : State) : State :=
  if rules.strictInboundHeadOrder then
    wakeFixpointLoop rules (s.inboundRing.length + 1) s
  else
    wakeSinglePass rules s

/-- Executes the post-skip retry poll when `forceInitialYieldViaBh = false` allowed
`crucible_shmem_wait_one_poll` to return without yielding. -/
def pollActiveNoYield (rules : Rules) (s : State) (ac : ActiveCoroutine) : State :=
  let (res, newInb, newBuf) := pollForReqId rules s ac.reqId
  match res with
  | none =>
    { s with
      inboundRing := newInb
      blockCompleted := newBuf
      activeCo := some { ac with phase := .awaitingWaitOnePoll s.wakeGeneration } }
  | some f =>
    let sConsumed :=
      { s with
        inboundRing := newInb
        blockCompleted := newBuf
        completionsConsumed := s.completionsConsumed + 1
        consumedReqIds := s.consumedReqIds ++ [f.reqId] }
    match ac.remainingChunks with
    | 0 =>
      { sConsumed with
        activeCo := none
        virtioUsedOrder := sConsumed.virtioUsedOrder ++ [ac.coId] }
    | r + 1 =>
      let newReqId := sConsumed.nextReqId
      let nextChunk := ac.chunkIdx + 1
      let outFrame : OutboundFrame :=
        { reqId := newReqId
          coId := ac.coId
          chunkIdx := nextChunk
          requestIcount := sConsumed.guestIcount
          latency := ac.latency }
      let nextAc : ActiveCoroutine :=
        { coId := ac.coId
          reqId := newReqId
          chunkIdx := nextChunk
          remainingChunks := r
          latency := ac.latency
          isInitialWait := true
          phase := .preInitialWait }
      { sConsumed with
        nextReqId := newReqId + 1
        outboundRing := sConsumed.outboundRing ++ [outFrame]
        blockInitialWaitPending := sConsumed.blockInitialWaitPending ++ [newReqId]
        submittedReqIds := sConsumed.submittedReqIds ++ [newReqId]
        submittedChunks := sConsumed.submittedChunks ++ [(ac.coId, nextChunk, newReqId)]
        activeCo := some nextAc }

/-! ## Events, refusals, guards, and step machine -/

/-- Small-step transitions of the coupled multi-chunk block FIFO wake protocol. -/
inductive Event where
  /-- Guest `virtio_blk_handle_vq` opens a synchronous multi-request batch kick. -/
  | beginVirtioBatch (specs : List BatchRequestSpec)
  /-- `virtio_blk_handle_vq` starts the next batch coroutine, submitting Chunk 1
  onto `outboundRing` and recording `reqId` in `blockInitialWaitPending`. -/
  | startNextBatchCo
  /-- Active coroutine snapshots `observedGen := wakeGeneration`, runs its initial
  pre-yield `poll_block`, and invokes `on_block_wait(reqId)`. -/
  | coRunInitialPollAndWait
  /-- Active coroutine executes `crucible_shmem_wait_one_poll(observedGen)`. -/
  | coWaitOnePoll
  /-- Pre-fix non-yielding retry poll after `coWaitOnePoll` returned early on a
  `wakeGeneration` mismatch (`forceInitialYieldViaBh = false`). -/
  | coRetryPollNoYield
  /-- Host services the head frame of `outboundRing` into `inboundRing` and
  appends `admit`/`resolve`/`deliver` entries to `coordinator.trace`. -/
  | hostServiceOne
  /-- Host signals the plugin wake doorbell (`write_wake_doorbell`). -/
  | hostRingWakeDoorbell
  /-- Early `wake_fd` drain bumps `wakeGeneration` while `pendingRequests` is
  empty (e.g. during Coroutine 1's `on_block_wait` prior to `qemu_co_queue_wait`). -/
  | hostWakeFdBumpGeneration
  /-- QEMU main loop handles `wake_fd` by running `crucible_shmem_wake`. -/
  | shmemWake
  /-- QEMU main loop runs the deferred `wake_bh` bottom-half. -/
  | runWakeBh
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  | emptyOrInvalidBatch
  | batchOrCoroutineActive
  | noPendingBatchCo
  | noActiveCoInPreInitialWait
  | noActiveCoAwaitingWaitOnePoll
  | noActiveCoInRetryPollNoYield
  | outboundRingEmpty
  | noWakeDoorbellPending
  | pendingRequestsNotEmpty
  | noWakeBhPending
  deriving DecidableEq, Repr, BEq

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .beginVirtioBatch specs =>
    specs ≠ [] ∧
      specs.all (fun sp => decide (0 < sp.totalChunks)) = true ∧
      s.pendingBatch = [] ∧
      s.activeCo = none
  | .startNextBatchCo =>
    s.activeCo = none ∧ s.pendingBatch ≠ []
  | .coRunInitialPollAndWait =>
    ∃ ac, s.activeCo = some ac ∧ ac.phase = .preInitialWait
  | .coWaitOnePoll =>
    ∃ ac obsGen, s.activeCo = some ac ∧ ac.phase = .awaitingWaitOnePoll obsGen
  | .coRetryPollNoYield =>
    ∃ ac, s.activeCo = some ac ∧ ac.phase = .retryPollNoYield
  | .hostServiceOne =>
    s.outboundRing ≠ []
  | .hostRingWakeDoorbell =>
    True
  | .hostWakeFdBumpGeneration =>
    s.wakeDoorbellPending = true ∧ s.pendingRequests = []
  | .shmemWake =>
    s.wakeDoorbellPending = true ∧ s.pendingBatch = [] ∧ s.activeCo = none
  | .runWakeBh =>
    s.wakeBhPending = true ∧ s.pendingBatch = [] ∧ s.activeCo = none

/-- Executable guard check matching `AllowedWith`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .beginVirtioBatch specs =>
    if specs.isEmpty || !specs.all (fun sp => decide (0 < sp.totalChunks)) then
      .error .emptyOrInvalidBatch
    else if !s.pendingBatch.isEmpty || s.activeCo.isSome then
      .error .batchOrCoroutineActive
    else
      .ok ()
  | .startNextBatchCo =>
    if s.activeCo.isSome then .error .batchOrCoroutineActive
    else if s.pendingBatch.isEmpty then .error .noPendingBatchCo
    else .ok ()
  | .coRunInitialPollAndWait =>
    match s.activeCo with
    | some ac =>
      match ac.phase with
      | .preInitialWait => .ok ()
      | _ => .error .noActiveCoInPreInitialWait
    | none => .error .noActiveCoInPreInitialWait
  | .coWaitOnePoll =>
    match s.activeCo with
    | some ac =>
      match ac.phase with
      | .awaitingWaitOnePoll _ => .ok ()
      | _ => .error .noActiveCoAwaitingWaitOnePoll
    | none => .error .noActiveCoAwaitingWaitOnePoll
  | .coRetryPollNoYield =>
    match s.activeCo with
    | some ac =>
      match ac.phase with
      | .retryPollNoYield => .ok ()
      | _ => .error .noActiveCoInRetryPollNoYield
    | none => .error .noActiveCoInRetryPollNoYield
  | .hostServiceOne =>
    if s.outboundRing.isEmpty then .error .outboundRingEmpty
    else .ok ()
  | .hostRingWakeDoorbell =>
    .ok ()
  | .hostWakeFdBumpGeneration =>
    if !s.wakeDoorbellPending then .error .noWakeDoorbellPending
    else if !s.pendingRequests.isEmpty then .error .pendingRequestsNotEmpty
    else .ok ()
  | .shmemWake =>
    if !s.wakeDoorbellPending then .error .noWakeDoorbellPending
    else if !s.pendingBatch.isEmpty || s.activeCo.isSome then .error .batchOrCoroutineActive
    else .ok ()
  | .runWakeBh =>
    if !s.wakeBhPending then .error .noWakeBhPending
    else if !s.pendingBatch.isEmpty || s.activeCo.isSome then .error .batchOrCoroutineActive
    else .ok ()

/-- Deterministic state transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .beginVirtioBatch specs =>
    { s with pendingBatch := specs }
  | .startNextBatchCo =>
    match s.pendingBatch with
    | [] => s
    | sp :: rest =>
      let reqId := s.nextReqId
      let outFrame : OutboundFrame :=
        { reqId := reqId
          coId := sp.coId
          chunkIdx := 1
          requestIcount := s.guestIcount
          latency := sp.latency }
      let ac : ActiveCoroutine :=
        { coId := sp.coId
          reqId := reqId
          chunkIdx := 1
          remainingChunks := sp.totalChunks - 1
          latency := sp.latency
          isInitialWait := true
          phase := .preInitialWait }
      { s with
        nextReqId := reqId + 1
        pendingBatch := rest
        activeCo := some ac
        outboundRing := s.outboundRing ++ [outFrame]
        blockInitialWaitPending := s.blockInitialWaitPending ++ [reqId]
        submittedReqIds := s.submittedReqIds ++ [reqId]
        submittedChunks := s.submittedChunks ++ [(sp.coId, 1, reqId)] }
  | .coRunInitialPollAndWait =>
    match s.activeCo with
    | none => s
    | some ac =>
      let obsGen := s.wakeGeneration
      let cleared := s.blockInitialWaitPending.filter (· != ac.reqId)
      if rules.deferPreYieldPoll then
        { s with
          blockInitialWaitPending := cleared
          activeCo := some { ac with phase := .awaitingWaitOnePoll obsGen } }
      else
        { s with
          blockInitialWaitPending := cleared
          activeCo := some { ac with phase := .retryPollNoYield } }
  | .coWaitOnePoll =>
    match s.activeCo with
    | none => s
    | some ac =>
      match ac.phase with
      | .awaitingWaitOnePoll obsGen =>
        let w := ac.toParkedWaiter
        if s.wakeGeneration == obsGen then
          { s with
            activeCo := none
            pendingRequests := s.pendingRequests ++ [w] }
        else if rules.forceInitialYieldViaBh && ac.isInitialWait then
          { s with
            activeCo := none
            pendingRequests := s.pendingRequests ++ [w]
            wakeBhPending := true }
        else
          { s with
            activeCo := some { ac with phase := .retryPollNoYield } }
      | _ => s
  | .coRetryPollNoYield =>
    match s.activeCo with
    | none => s
    | some ac => pollActiveNoYield rules s ac
  | .hostServiceOne =>
    match s.outboundRing with
    | [] => s
    | f :: rest =>
      let serviceIcount := max s.guestIcount f.requestIcount
      let deliveryIcount := f.requestIcount + f.latency
      let inFrame : InboundFrame :=
        { reqId := f.reqId
          coId := f.coId
          chunkIdx := f.chunkIdx
          deliveryIcount := deliveryIcount }
      let traceEntries : List CoordTraceEntry :=
        [ { reqId := f.reqId, coId := f.coId, chunkIdx := f.chunkIdx,
            phase := .admit, serviceIcount := serviceIcount },
          { reqId := f.reqId, coId := f.coId, chunkIdx := f.chunkIdx,
            phase := .resolve, serviceIcount := serviceIcount },
          { reqId := f.reqId, coId := f.coId, chunkIdx := f.chunkIdx,
            phase := .deliver, serviceIcount := serviceIcount } ]
      { s with
        outboundRing := rest
        inboundRing := s.inboundRing ++ [inFrame]
        deliveredReqIds := s.deliveredReqIds ++ [f.reqId]
        coordinator := { trace := s.coordinator.trace ++ traceEntries } }
  | .hostRingWakeDoorbell =>
    { s with wakeDoorbellPending := true }
  | .hostWakeFdBumpGeneration =>
    { s with
      wakeDoorbellPending := false
      wakeGeneration := s.wakeGeneration + 1 }
  | .shmemWake =>
    let s0 :=
      { s with
        wakeDoorbellPending := false
        wakeGeneration := s.wakeGeneration + 1 }
    runWakeBody rules s0
  | .runWakeBh =>
    let s0 :=
      { s with
        wakeBhPending := false
        wakeGeneration := s.wakeGeneration + 1 }
    runWakeBody rules s0

/-- Small-step transition relation parameterized by `rules`. -/
def stepWith (rules : Rules) (s s' : State) : Prop :=
  ∃ e : Event, AllowedWith rules s e ∧ s' = applyWith rules s e

/-- Production small-step transition relation (`defaultRules`). -/
abbrev step : State → State → Prop := stepWith defaultRules

/-- Soundness and completeness of `checkWith` with respect to `AllowedWith`. -/
theorem checkWith_ok_iff_allowed (rules : Rules) (s : State) (e : Event) :
    checkWith rules s e = .ok () ↔ AllowedWith rules s e := by
  cases e with
  | beginVirtioBatch specs =>
    cases specs with
    | nil => simp [checkWith, AllowedWith]
    | cons sp rest =>
      cases hall : (sp :: rest).all (fun x => decide (0 < x.totalChunks)) <;>
        cases hpb : s.pendingBatch <;>
        cases hac : s.activeCo <;>
        simp [checkWith, AllowedWith, hall, hpb, hac]
  | startNextBatchCo =>
    cases hac : s.activeCo <;> cases hpb : s.pendingBatch <;>
      simp [checkWith, AllowedWith, hac, hpb]
  | coRunInitialPollAndWait =>
    cases hac : s.activeCo with
    | none => simp [checkWith, AllowedWith, hac]
    | some ac =>
      cases hph : ac.phase <;> simp [checkWith, AllowedWith, hac, hph]
  | coWaitOnePoll =>
    cases hac : s.activeCo with
    | none => simp [checkWith, AllowedWith, hac]
    | some ac =>
      cases hph : ac.phase <;> simp [checkWith, AllowedWith, hac, hph]
  | coRetryPollNoYield =>
    cases hac : s.activeCo with
    | none => simp [checkWith, AllowedWith, hac]
    | some ac =>
      cases hph : ac.phase <;> simp [checkWith, AllowedWith, hac, hph]
  | hostServiceOne =>
    cases hout : s.outboundRing <;> simp [checkWith, AllowedWith, hout]
  | hostRingWakeDoorbell =>
    simp [checkWith, AllowedWith]
  | hostWakeFdBumpGeneration =>
    cases hdb : s.wakeDoorbellPending <;> cases hpr : s.pendingRequests <;>
      simp [checkWith, AllowedWith, hdb, hpr]
  | shmemWake =>
    cases hdb : s.wakeDoorbellPending <;> cases hpb : s.pendingBatch <;>
      cases hac : s.activeCo <;> simp [checkWith, AllowedWith, hdb, hpb, hac]
  | runWakeBh =>
    cases hbh : s.wakeBhPending <;> cases hpb : s.pendingBatch <;>
      cases hac : s.activeCo <;> simp [checkWith, AllowedWith, hbh, hpb, hac]

/-- Executable `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := fun s e h => (checkWith_ok_iff_allowed rules s e).mp h

/-- Production `StepMachine` (`defaultRules`). -/
abbrev machine : StepMachine State Event Refusal := machineWith defaultRules

/-- Executable trace validity checker for constructing kernel-verified `Star` proofs. -/
def replayOk (rules : Rules) : State → List Event → Bool
  | _, [] => true
  | s, e :: es =>
    match checkWith rules s e with
    | .ok () => replayOk rules (applyWith rules s e) es
    | .error _ => false

/-- Any trace validated by `replayOk` yields a `Star (stepWith rules)` reachability proof. -/
theorem replayOk_reaches (rules : Rules) (s : State) (es : List Event)
    (hok : replayOk rules s es = true) :
    Star (stepWith rules) s (run (applyWith rules) s es) := by
  induction es generalizing s with
  | nil => exact Star.refl s
  | cons e rest ih =>
    simp only [replayOk] at hok
    cases hc : checkWith rules s e with
    | error err => rw [hc] at hok; cases hok
    | ok u =>
      cases u
      rw [hc] at hok
      have hallow : AllowedWith rules s e := (checkWith_ok_iff_allowed rules s e).mp hc
      exact Star.head ⟨e, hallow, rfl⟩ (ih (applyWith rules s e) hok)

/-! ## General structural theorems: Head-order preservation (`strictInboundHeadOrder = true`) -/

private theorem enterWaiters_nil (rules : Rules) (s : State) :
    enterWaiters rules s [] = s := rfl

private theorem enterWaiters_cons (rules : Rules) (s : State) (w : ParkedWaiter)
    (rest : List ParkedWaiter) :
    enterWaiters rules s (w :: rest) = enterWaiters rules (pollOneWaiter rules s w) rest := rfl

/-- Under `strictInboundHeadOrder = true`, `pollOneWaiter` never touches `blockCompleted`,
preserves `guestIcount` / `blockInitialWaitPending` / `deliveredReqIds` / `activeCo` /
`pendingBatch` / `wakeBhPending`, and either consumes **only** the due head frame matching
`w.reqId` or leaves `inboundRing`, `consumedReqIds`, and `completionsConsumed` unchanged. -/
theorem strictHeadOrder_pollOneWaiter_head_only
    (rules : Rules) (hstrict : rules.strictInboundHeadOrder = true)
    (s : State) (w : ParkedWaiter) :
    let s' := pollOneWaiter rules s w
    s'.blockCompleted = s.blockCompleted ∧
      s'.guestIcount = s.guestIcount ∧
      s'.blockInitialWaitPending = s.blockInitialWaitPending ∧
      s'.deliveredReqIds = s.deliveredReqIds ∧
      s'.activeCo = s.activeCo ∧
      s'.pendingBatch = s.pendingBatch ∧
      s'.wakeBhPending = s.wakeBhPending ∧
      ((∃ f rest,
          s.inboundRing = f :: rest ∧
          f.deliveryIcount ≤ s.guestIcount ∧
          f.reqId = w.reqId ∧
          (rules.deferPreYieldPoll && s.blockInitialWaitPending.contains w.reqId) = false ∧
          s'.inboundRing = rest ∧
          s'.consumedReqIds = s.consumedReqIds ++ [f.reqId] ∧
          s'.completionsConsumed = s.completionsConsumed + 1) ∨
       (s'.inboundRing = s.inboundRing ∧
          s'.consumedReqIds = s.consumedReqIds ∧
          s'.completionsConsumed = s.completionsConsumed)) := by
  cases hdef : (rules.deferPreYieldPoll && s.blockInitialWaitPending.contains w.reqId) with
  | true =>
    have hpoll : pollForReqId rules s w.reqId = (none, s.inboundRing, s.blockCompleted) := by
      unfold pollForReqId; rw [hdef]; rfl
    dsimp only
    unfold pollOneWaiter
    rw [hpoll]
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, .inr ⟨rfl, rfl, rfl⟩⟩
  | false =>
    cases hinb : s.inboundRing with
    | nil =>
      have hpoll : pollForReqId rules s w.reqId = (none, [], s.blockCompleted) := by
        unfold pollForReqId; rw [hdef, hstrict, hinb]; rfl
      dsimp only
      unfold pollOneWaiter
      rw [hpoll]
      exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, .inr ⟨rfl, rfl, rfl⟩⟩
    | cons f rest =>
      cases hmatch : (decide (f.deliveryIcount ≤ s.guestIcount) && (f.reqId == w.reqId)) with
      | true =>
        have hdue : f.deliveryIcount ≤ s.guestIcount :=
          of_decide_eq_true ((Bool.and_eq_true _ _).mp hmatch).1
        have hreq : f.reqId = w.reqId :=
          beq_iff_eq.mp ((Bool.and_eq_true _ _).mp hmatch).2
        have hpoll : pollForReqId rules s w.reqId = (some f, rest, s.blockCompleted) := by
          unfold pollForReqId; rw [hdef, hstrict, hinb]; dsimp only; rw [hmatch]; rfl
        dsimp only
        unfold pollOneWaiter
        rw [hpoll]
        cases w.remainingChunks with
        | zero =>
          exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl,
            .inl ⟨f, rest, rfl, hdue, hreq, rfl, rfl, rfl, rfl⟩⟩
        | succ r =>
          exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl,
            .inl ⟨f, rest, rfl, hdue, hreq, rfl, rfl, rfl, rfl⟩⟩
      | false =>
        have hpoll : pollForReqId rules s w.reqId = (none, f :: rest, s.blockCompleted) := by
          unfold pollForReqId; rw [hdef, hstrict, hinb]; dsimp only; rw [hmatch]; rfl
        dsimp only
        unfold pollOneWaiter
        rw [hpoll]
        exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, .inr ⟨rfl, rfl, rfl⟩⟩

/-- **Head-order preservation across any `pendingRequests` permutation**:
under `strictInboundHeadOrder = true`, running `enterWaiters` over **any** list of
waiters `ws` pops an exact prefix `consumed` of `s.inboundRing`, appends
`consumed.map (·.reqId)` to `consumedReqIds`, increases `completionsConsumed` by
`consumed.length`, and leaves `blockCompleted` untouched. -/
theorem strictHeadOrder_enterWaiters_fifo_prefix
    (rules : Rules) (hstrict : rules.strictInboundHeadOrder = true)
    (s : State) (ws : List ParkedWaiter) :
    let s' := enterWaiters rules s ws
    ∃ consumed : List InboundFrame,
      s.inboundRing = consumed ++ s'.inboundRing ∧
      s'.consumedReqIds = s.consumedReqIds ++ consumed.map (·.reqId) ∧
      s'.completionsConsumed = s.completionsConsumed + consumed.length ∧
      s'.blockCompleted = s.blockCompleted ∧
      s'.guestIcount = s.guestIcount ∧
      s'.blockInitialWaitPending = s.blockInitialWaitPending ∧
      s'.deliveredReqIds = s.deliveredReqIds ∧
      s'.activeCo = s.activeCo ∧
      s'.pendingBatch = s.pendingBatch ∧
      s'.wakeBhPending = s.wakeBhPending := by
  induction ws generalizing s with
  | nil =>
    exact ⟨[], rfl, by simp [enterWaiters_nil], by simp [enterWaiters_nil],
      rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  | cons w rest ih =>
    dsimp only
    rw [enterWaiters_cons]
    have hstep := strictHeadOrder_pollOneWaiter_head_only rules hstrict s w
    rcases hstep with ⟨hbuf1, hic1, hinit1, hdel1, hac1, hpb1, hbh1, hcase⟩
    obtain ⟨c2, hinb2, hcons2, hcnt2, hbuf2, hic2, hinit2, hdel2, hac2, hpb2, hbh2⟩ :=
      ih (pollOneWaiter rules s w)
    rcases hcase with ⟨f, tail, hinb1, _, _, _, hinb1', hcons1', hcnt1'⟩ | ⟨hinb1', hcons1', hcnt1'⟩
    · refine ⟨f :: c2, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
      · rw [hinb1, ← hinb1', hinb2]; rfl
      · rw [hcons2, hcons1']; simp [List.append_assoc]
      · rw [hcnt2, hcnt1']; simp; omega
      · exact hbuf2.trans hbuf1
      · exact hic2.trans hic1
      · exact hinit2.trans hinit1
      · exact hdel2.trans hdel1
      · exact hac2.trans hac1
      · exact hpb2.trans hpb1
      · exact hbh2.trans hbh1
    · refine ⟨c2, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
      · rw [← hinb1', hinb2]
      · rw [hcons2, hcons1']
      · rw [hcnt2, hcnt1']
      · exact hbuf2.trans hbuf1
      · exact hic2.trans hic1
      · exact hinit2.trans hinit1
      · exact hdel2.trans hdel1
      · exact hac2.trans hac1
      · exact hpb2.trans hpb1
      · exact hbh2.trans hbh1

/-- Head-order preservation across one `wakeSinglePass` call. -/
theorem strictHeadOrder_wakeSinglePass_fifo_prefix
    (rules : Rules) (hstrict : rules.strictInboundHeadOrder = true) (s : State) :
    let s' := wakeSinglePass rules s
    ∃ consumed : List InboundFrame,
      s.inboundRing = consumed ++ s'.inboundRing ∧
      s'.consumedReqIds = s.consumedReqIds ++ consumed.map (·.reqId) ∧
      s'.completionsConsumed = s.completionsConsumed + consumed.length ∧
      s'.blockCompleted = s.blockCompleted ∧
      s'.guestIcount = s.guestIcount ∧
      s'.blockInitialWaitPending = s.blockInitialWaitPending ∧
      s'.deliveredReqIds = s.deliveredReqIds ∧
      s'.activeCo = s.activeCo ∧
      s'.pendingBatch = s.pendingBatch ∧
      s'.wakeBhPending = s.wakeBhPending :=
  strictHeadOrder_enterWaiters_fifo_prefix rules hstrict
    { s with pendingRequests := [] } s.pendingRequests

/-- Head-order preservation across the entire bounded fixpoint wake loop
`wakeFixpointLoop` for any `fuel : Nat` and any `pendingRequests` permutation. -/
theorem strictHeadOrder_wakeFixpoint_fifo_prefix
    (rules : Rules) (hstrict : rules.strictInboundHeadOrder = true)
    (fuel : Nat) (s : State) :
    let s' := wakeFixpointLoop rules fuel s
    ∃ consumed : List InboundFrame,
      s.inboundRing = consumed ++ s'.inboundRing ∧
      s'.consumedReqIds = s.consumedReqIds ++ consumed.map (·.reqId) ∧
      s'.completionsConsumed = s.completionsConsumed + consumed.length ∧
      s'.blockCompleted = s.blockCompleted ∧
      s'.guestIcount = s.guestIcount ∧
      s'.blockInitialWaitPending = s.blockInitialWaitPending ∧
      s'.deliveredReqIds = s.deliveredReqIds ∧
      s'.activeCo = s.activeCo ∧
      s'.pendingBatch = s.pendingBatch ∧
      s'.wakeBhPending = s.wakeBhPending := by
  induction fuel generalizing s with
  | zero =>
    exact ⟨[], rfl, by simp [wakeFixpointLoop], by simp [wakeFixpointLoop],
      rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  | succ k ih =>
    dsimp only
    unfold wakeFixpointLoop
    cases hemp : s.pendingRequests.isEmpty with
    | true =>
      exact ⟨[], by simp⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      obtain ⟨c1, hinb1, hcons1, hcnt1, hbuf1, hic1, hinit1, hdel1, hac1, hpb1, hbh1⟩ :=
        strictHeadOrder_wakeSinglePass_fifo_prefix rules hstrict s
      cases hcont :
          (decide ((wakeSinglePass rules s).completionsConsumed > s.completionsConsumed) &&
            !(wakeSinglePass rules s).pendingRequests.isEmpty) with
      | true =>
        simp only [↓reduceIte]
        obtain ⟨c2, hinb2, hcons2, hcnt2, hbuf2, hic2, hinit2, hdel2, hac2, hpb2, hbh2⟩ :=
          ih (wakeSinglePass rules s)
        refine ⟨c1 ++ c2, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
        · rw [List.append_assoc, ← hinb2]; exact hinb1
        · rw [hcons2, hcons1, List.map_append, List.append_assoc]
        · rw [hcnt2, hcnt1, List.length_append]; omega
        · exact hbuf2.trans hbuf1
        · exact hic2.trans hic1
        · exact hinit2.trans hinit1
        · exact hdel2.trans hdel1
        · exact hac2.trans hac1
        · exact hpb2.trans hpb1
        · exact hbh2.trans hbh1
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        exact ⟨c1, hinb1, hcons1, hcnt1, hbuf1, hic1, hinit1, hdel1, hac1, hpb1, hbh1⟩

/-! ## General structural theorems: Fixpoint progress and deadlock-freedom -/

/-- Whenever the head `f` of `inboundRing` is due, not deferred by `blockInitialWaitPending`,
and owned by some waiter `w ∈ ws` (at any position in `ws`), `enterWaiters` strictly
increases `completionsConsumed` and pops `f` from the head of `inboundRing`. -/
theorem strictHeadOrder_enterWaiters_pops_due_head
    (rules : Rules) (hstrict : rules.strictInboundHeadOrder = true)
    (s : State) (ws : List ParkedWaiter) (f : InboundFrame) (rest : List InboundFrame)
    (hinb : s.inboundRing = f :: rest)
    (hdue : f.deliveryIcount ≤ s.guestIcount)
    (hnodef : (rules.deferPreYieldPoll && s.blockInitialWaitPending.contains f.reqId) = false)
    (hmem : ∃ w ∈ ws, w.reqId = f.reqId) :
    let s' := enterWaiters rules s ws
    s.completionsConsumed < s'.completionsConsumed ∧
      ∃ popped : List InboundFrame,
        popped ≠ [] ∧
        popped.head? = some f ∧
        s.inboundRing = popped ++ s'.inboundRing ∧
        s'.inboundRing.length < s.inboundRing.length := by
  induction ws generalizing s with
  | nil =>
    obtain ⟨w, hw, _⟩ := hmem
    cases hw
  | cons w0 ws' ih =>
    dsimp only
    rw [enterWaiters_cons]
    by_cases heq : w0.reqId = f.reqId
    · have hdefW0 : (rules.deferPreYieldPoll && s.blockInitialWaitPending.contains w0.reqId) = false := by
        rw [heq]; exact hnodef
      have hmatch : (decide (f.deliveryIcount ≤ s.guestIcount) && (f.reqId == w0.reqId)) = true := by
        simp [hdue, heq]
      have hpoll : pollForReqId rules s w0.reqId = (some f, rest, s.blockCompleted) := by
        unfold pollForReqId; rw [hdefW0, hstrict, hinb]; dsimp only; rw [hmatch]; rfl
      have hs1Inb : (pollOneWaiter rules s w0).inboundRing = rest := by
        unfold pollOneWaiter; rw [hpoll]; cases w0.remainingChunks <;> rfl
      have hs1Cnt : (pollOneWaiter rules s w0).completionsConsumed = s.completionsConsumed + 1 := by
        unfold pollOneWaiter; rw [hpoll]; cases w0.remainingChunks <;> rfl
      obtain ⟨c2, hinb2, _, hcnt2, _, _, _, _, _, _, _⟩ :=
        strictHeadOrder_enterWaiters_fifo_prefix rules hstrict (pollOneWaiter rules s w0) ws'
      have hfull : s.inboundRing = (f :: c2) ++ (enterWaiters rules (pollOneWaiter rules s w0) ws').inboundRing := by
        rw [hinb, ← hs1Inb, hinb2]; rfl
      refine ⟨?_, f :: c2, List.cons_ne_nil _ _, rfl, hfull, ?_⟩
      · rw [hcnt2, hs1Cnt]; omega
      · have hlen := congrArg List.length hfull
        simp only [List.length_append, List.length_cons] at hlen
        omega
    · have hstep := strictHeadOrder_pollOneWaiter_head_only rules hstrict s w0
      rcases hstep with ⟨_, hic1, hinit1, _, _, _, _, hcase⟩
      have hnop :
          (pollOneWaiter rules s w0).inboundRing = s.inboundRing ∧
            (pollOneWaiter rules s w0).completionsConsumed = s.completionsConsumed := by
        rcases hcase with ⟨f', rest', hinb', _, hreq', _, _, _, _⟩ | ⟨hinb', _, hcnt'⟩
        · rw [hinb] at hinb'
          injection hinb' with hf' _
          subst hf'
          exact absurd hreq'.symm heq
        · exact ⟨hinb', hcnt'⟩
      have hmem' : ∃ w ∈ ws', w.reqId = f.reqId := by
        obtain ⟨w, hw, hwr⟩ := hmem
        rcases List.mem_cons.mp hw with rfl | htail
        · exact absurd hwr heq
        · exact ⟨w, htail, hwr⟩
      have hih := ih (pollOneWaiter rules s w0)
        (hnop.1.trans hinb)
        (hic1.symm ▸ hdue)
        (hinit1.symm ▸ hnodef)
        hmem'
      rcases hih with ⟨hlt, popped, hne, hhd, heqInb, hlen⟩
      refine ⟨?_, popped, hne, hhd, ?_, ?_⟩
      · rw [← hnop.2]; exact hlt
      · rw [← hnop.1]; exact heqInb
      · rw [← hnop.1]; exact hlen

/-- **Single-pass fixpoint progress**: whenever `inboundRing` head `f` is due,
not deferred by `blockInitialWaitPending`, and its owning waiter is in
`pendingRequests` (at any position), one pass `wakeSinglePass` strictly increases
`completionsConsumed` and pops `f` from `inboundRing`. -/
theorem strictHeadOrder_wakeSinglePass_progress
    (rules : Rules) (hstrict : rules.strictInboundHeadOrder = true)
    (s : State) (f : InboundFrame) (rest : List InboundFrame)
    (hinb : s.inboundRing = f :: rest)
    (hdue : f.deliveryIcount ≤ s.guestIcount)
    (hnodef : (rules.deferPreYieldPoll && s.blockInitialWaitPending.contains f.reqId) = false)
    (hmem : ∃ w ∈ s.pendingRequests, w.reqId = f.reqId) :
    let s' := wakeSinglePass rules s
    s.completionsConsumed < s'.completionsConsumed ∧
      ∃ popped : List InboundFrame,
        popped ≠ [] ∧
        popped.head? = some f ∧
        s.inboundRing = popped ++ s'.inboundRing ∧
        s'.inboundRing.length < s.inboundRing.length := by
  exact strictHeadOrder_enterWaiters_pops_due_head rules hstrict
    { s with pendingRequests := [] } s.pendingRequests f rest hinb hdue hnodef hmem

/-- When `pollOneWaiter` makes zero completions under `strictInboundHeadOrder = true`,
it re-parks `w` verbatim at the tail of `pendingRequests`. -/
private theorem strictHeadOrder_pollOneWaiter_no_progress_reparks
    (rules : Rules) (hstrict : rules.strictInboundHeadOrder = true)
    (s : State) (w : ParkedWaiter)
    (hcnt : (pollOneWaiter rules s w).completionsConsumed = s.completionsConsumed) :
    (pollOneWaiter rules s w).pendingRequests = s.pendingRequests ++ [w] := by
  cases hdef : (rules.deferPreYieldPoll && s.blockInitialWaitPending.contains w.reqId) with
  | true =>
    have hpoll : pollForReqId rules s w.reqId = (none, s.inboundRing, s.blockCompleted) := by
      unfold pollForReqId; rw [hdef]; rfl
    unfold pollOneWaiter; rw [hpoll]
  | false =>
    cases hinb : s.inboundRing with
    | nil =>
      have hpoll : pollForReqId rules s w.reqId = (none, [], s.blockCompleted) := by
        unfold pollForReqId; rw [hdef, hstrict, hinb]; rfl
      unfold pollOneWaiter; rw [hpoll]
    | cons f rest =>
      cases hmatch : (decide (f.deliveryIcount ≤ s.guestIcount) && (f.reqId == w.reqId)) with
      | true =>
        have hpoll : pollForReqId rules s w.reqId = (some f, rest, s.blockCompleted) := by
          unfold pollForReqId; rw [hdef, hstrict, hinb]; dsimp only; rw [hmatch]; rfl
        unfold pollOneWaiter at hcnt
        rw [hpoll] at hcnt
        cases hrem : w.remainingChunks with
        | zero => rw [hrem] at hcnt; dsimp only at hcnt; omega
        | succ r => rw [hrem] at hcnt; dsimp only at hcnt; omega
      | false =>
        have hpoll : pollForReqId rules s w.reqId = (none, f :: rest, s.blockCompleted) := by
          unfold pollForReqId; rw [hdef, hstrict, hinb]; dsimp only; rw [hmatch]; rfl
        unfold pollOneWaiter; rw [hpoll]

/-- When `enterWaiters` consumes zero frames, every waiter in `ws` is re-parked
in exact order onto `s.pendingRequests`. -/
private theorem strictHeadOrder_enterWaiters_no_progress_reparks
    (rules : Rules) (hstrict : rules.strictInboundHeadOrder = true)
    (s : State) (ws : List ParkedWaiter)
    (hcnt : (enterWaiters rules s ws).completionsConsumed = s.completionsConsumed) :
    (enterWaiters rules s ws).pendingRequests = s.pendingRequests ++ ws := by
  induction ws generalizing s with
  | nil => simp [enterWaiters_nil]
  | cons w rest ih =>
    rw [enterWaiters_cons] at hcnt ⊢
    have hstep := strictHeadOrder_pollOneWaiter_head_only rules hstrict s w
    obtain ⟨c2, _, _, hcnt2, _, _, _, _, _, _, _⟩ :=
      strictHeadOrder_enterWaiters_fifo_prefix rules hstrict (pollOneWaiter rules s w) rest
    have hs1Cnt : (pollOneWaiter rules s w).completionsConsumed = s.completionsConsumed := by
      rcases hstep.2.2.2.2.2.2.2 with ⟨_, _, _, _, _, _, _, _, hinc⟩ | ⟨_, _, hsame⟩
      · omega
      · exact hsame
    have hs1Pr := strictHeadOrder_pollOneWaiter_no_progress_reparks rules hstrict s w hs1Cnt
    have hrestCnt : (enterWaiters rules (pollOneWaiter rules s w) rest).completionsConsumed =
        (pollOneWaiter rules s w).completionsConsumed := by
      rw [hs1Cnt]; exact hcnt
    rw [ih (pollOneWaiter rules s w) hrestCnt, hs1Pr, List.append_assoc]
    rfl

/-- **Fixpoint quiescence / deadlock-freedom**: under `strictInboundHeadOrder = true`,
when `blockInitialWaitPending = []` and `fuel ≥ s.inboundRing.length + 1`, the bounded
fixpoint loop `wakeFixpointLoop` drains all contiguous due head frames whose owning
waiters are parked in `pendingRequests`: upon termination, no due head frame in
`inboundRing` has its owning waiter left parked in `pendingRequests`. -/
theorem strictHeadOrder_wakeFixpoint_quiescent
    (rules : Rules) (hstrict : rules.strictInboundHeadOrder = true)
    (fuel : Nat) (s : State)
    (hinit : s.blockInitialWaitPending = [])
    (hfuel : s.inboundRing.length + 1 ≤ fuel) :
    let s' := wakeFixpointLoop rules fuel s
    ∀ f rest, s'.inboundRing = f :: rest → f.deliveryIcount ≤ s'.guestIcount →
      ∀ w ∈ s'.pendingRequests, w.reqId ≠ f.reqId := by
  induction fuel generalizing s with
  | zero => omega
  | succ k ih =>
    dsimp only
    unfold wakeFixpointLoop
    cases hpr0 : s.pendingRequests with
    | nil =>
      simp only [List.isEmpty, ↓reduceIte]
      intro f rest _ _ w hw
      rw [hpr0] at hw
      cases hw
    | cons wHead wTail =>
      simp only [List.isEmpty, Bool.false_eq_true, ↓reduceIte]
      have hpass := strictHeadOrder_enterWaiters_fifo_prefix rules hstrict
        { s with pendingRequests := [] } s.pendingRequests
      obtain ⟨c1, hinb1, _, hcnt1, _, hic1, hinit1, _, _, _, _⟩ := hpass
      split
      next hcont =>
        have hgt : (wakeSinglePass rules s).completionsConsumed > s.completionsConsumed :=
          of_decide_eq_true ((Bool.and_eq_true _ _).mp hcont).1
        have hc1pos : 0 < c1.length := by
          change (wakeSinglePass rules s).completionsConsumed = s.completionsConsumed + c1.length at hcnt1
          omega
        have hlenEq : s.inboundRing.length = c1.length + (wakeSinglePass rules s).inboundRing.length := by
          have := congrArg List.length hinb1
          simpa [wakeSinglePass, List.length_append] using this
        have hfuel' : (wakeSinglePass rules s).inboundRing.length + 1 ≤ k := by omega
        have hinit' : (wakeSinglePass rules s).blockInitialWaitPending = [] :=
          hinit1.trans hinit
        exact ih (wakeSinglePass rules s) hinit' hfuel'
      next hcont =>
        intro f rest hinb' hdue' w hw hweq
        cases hpr1 : (wakeSinglePass rules s).pendingRequests with
        | nil =>
          rw [hpr1] at hw
          cases hw
        | cons w1 ws1 =>
          have hnotGt : ¬ ((wakeSinglePass rules s).completionsConsumed > s.completionsConsumed) := by
            intro hgt
            have htrue :
                (decide ((wakeSinglePass rules s).completionsConsumed > s.completionsConsumed) &&
                  !(wakeSinglePass rules s).pendingRequests.isEmpty) = true := by
              rw [hpr1]
              simp [hgt]
            exact hcont htrue
          have hc1zero : c1.length = 0 := by
            change (wakeSinglePass rules s).completionsConsumed = s.completionsConsumed + c1.length at hcnt1
            omega
          have hc1nil : c1 = [] := List.eq_nil_of_length_eq_zero hc1zero
          have hinbSame : s.inboundRing = (wakeSinglePass rules s).inboundRing := by
            simpa [wakeSinglePass, hc1nil] using hinb1
          have hcntSame : (wakeSinglePass rules s).completionsConsumed = s.completionsConsumed := by
            change (wakeSinglePass rules s).completionsConsumed = s.completionsConsumed + c1.length at hcnt1
            omega
          have hprSame : (wakeSinglePass rules s).pendingRequests = s.pendingRequests := by
            have hrep := strictHeadOrder_enterWaiters_no_progress_reparks rules hstrict
              { s with pendingRequests := [] } s.pendingRequests hcntSame
            simpa [wakeSinglePass] using hrep
          have hnodef : (rules.deferPreYieldPoll && s.blockInitialWaitPending.contains f.reqId) = false := by
            simp [hinit]
          have hprog := strictHeadOrder_wakeSinglePass_progress rules hstrict s f rest
            (hinbSame.trans hinb')
            (hic1 ▸ hdue')
            hnodef
            ⟨w, hprSame ▸ hw, hweq⟩
          exact hnotGt hprog.1

/-! ## General structural theorems: Unconditional initial yield and no lost wake (`forceInitialYieldViaBh = true`) -/

/-- **No lost wake on early `wake_generation` bump**: under `forceInitialYieldViaBh = true`,
when a coroutine on its initial wait enters `coWaitOnePoll` after an early
`wake_generation` bump (`s.wakeGeneration ≠ obsGen`), it unconditionally yields into
`pendingRequests` (`activeCo = none`) and sets `wakeBhPending = true`. -/
theorem forceInitialYield_early_gen_bump_sets_wakeBhPending
    (rules : Rules) (hforce : rules.forceInitialYieldViaBh = true)
    (s : State) (ac : ActiveCoroutine) (obsGen : Nat)
    (hac : s.activeCo = some ac)
    (hinit : ac.isInitialWait = true)
    (hphase : ac.phase = .awaitingWaitOnePoll obsGen)
    (hbump : s.wakeGeneration ≠ obsGen) :
    let s' := applyWith rules s .coWaitOnePoll
    stepWith rules s s' ∧
      s'.activeCo = none ∧
      s'.pendingRequests = s.pendingRequests ++ [ac.toParkedWaiter] ∧
      s'.wakeBhPending = true := by
  have hneq : (s.wakeGeneration == obsGen) = false := beq_false_of_ne hbump
  have hallow : AllowedWith rules s .coWaitOnePoll := ⟨ac, obsGen, hac, hphase⟩
  refine ⟨⟨.coWaitOnePoll, hallow, rfl⟩, ?_, ?_, ?_⟩ <;>
    simp [applyWith, hac, hphase, hneq, hforce, hinit]

/-- Event sequence submitting and parking one batch sibling's Chunk 1. -/
def submitOneSiblingEvents : List Event :=
  [.startNextBatchCo, .coRunInitialPollAndWait, .coWaitOnePoll]

/-- Event sequence submitting and parking all `n` remaining batch siblings in guest order. -/
def submitBatchSiblingsEvents : Nat → List Event
  | 0 => []
  | n + 1 => submitOneSiblingEvents ++ submitBatchSiblingsEvents n

/-- Waiter entries produced by submitting Chunk 1 of `specs` starting at `startReqId`. -/
def batchChunk1Waiters (startReqId : Nat) : List BatchRequestSpec → List ParkedWaiter
  | [] => []
  | sp :: rest =>
    { coId := sp.coId
      reqId := startReqId
      chunkIdx := 1
      remainingChunks := sp.totalChunks - 1
      latency := sp.latency } ::
      batchChunk1Waiters (startReqId + 1) rest

/-- `(coId, 1, reqId)` submission records for Chunk 1 of `specs` starting at `startReqId`. -/
def batchChunk1Submissions (startReqId : Nat) : List BatchRequestSpec → List (CoroutineId × Nat × Nat)
  | [] => []
  | sp :: rest =>
    (sp.coId, 1, startReqId) :: batchChunk1Submissions (startReqId + 1) rest

/-- **Remaining batch preserves `wakeBhPending` and exact guest Chunk-1 order**:
under `deferPreYieldPoll = true ∧ forceInitialYieldViaBh = true`, starting from any
state where `activeCo = none`, `wakeBhPending = true` (set by an early `wake_generation`
bump on an earlier coroutine), and `pendingBatch = rest`, running `submitBatchSiblingsEvents rest.length`
submits Chunk 1 for every sibling in exact guest order, parks every sibling into
`pendingRequests` after `s.pendingRequests`, preserves `wakeBhPending = true`, and
reaches a state where `.runWakeBh` is enabled and observes every parked batch sibling. -/
theorem forceInitialYield_remaining_batch_wakes_all_siblings
    (rules : Rules)
    (hdef : rules.deferPreYieldPoll = true)
    (s : State) (rest : List BatchRequestSpec)
    (hac : s.activeCo = none)
    (hbh : s.wakeBhPending = true)
    (hpb : s.pendingBatch = rest) :
    let sFinal := run (applyWith rules) s (submitBatchSiblingsEvents rest.length)
    Star (stepWith rules) s sFinal ∧
      sFinal.pendingBatch = [] ∧
      sFinal.activeCo = none ∧
      sFinal.wakeBhPending = true ∧
      sFinal.pendingRequests = s.pendingRequests ++ batchChunk1Waiters s.nextReqId rest ∧
      sFinal.submittedChunks = s.submittedChunks ++ batchChunk1Submissions s.nextReqId rest ∧
      AllowedWith rules sFinal .runWakeBh := by
  induction rest generalizing s with
  | nil =>
    refine ⟨Star.refl s, hpb, hac, hbh, by simp [batchChunk1Waiters, submitBatchSiblingsEvents, run],
      by simp [batchChunk1Submissions, submitBatchSiblingsEvents, run],
      ⟨hbh, hpb, hac⟩⟩
  | cons sp tail ih =>
    let s1 := applyWith rules s .startNextBatchCo
    let s2 := applyWith rules s1 .coRunInitialPollAndWait
    let s3 := applyWith rules s2 .coWaitOnePoll
    have hstep1 : stepWith rules s s1 :=
      ⟨.startNextBatchCo, ⟨hac, by rw [hpb]; exact List.cons_ne_nil _ _⟩, rfl⟩
    have hs1Ac : s1.activeCo = some
        { coId := sp.coId, reqId := s.nextReqId, chunkIdx := 1,
          remainingChunks := sp.totalChunks - 1, latency := sp.latency,
          isInitialWait := true, phase := .preInitialWait } := by
      simp [s1, applyWith, hpb]
    have hstep2 : stepWith rules s1 s2 :=
      ⟨.coRunInitialPollAndWait, ⟨_, hs1Ac, rfl⟩, rfl⟩
    have hs2Ac : s2.activeCo = some
        { coId := sp.coId, reqId := s.nextReqId, chunkIdx := 1,
          remainingChunks := sp.totalChunks - 1, latency := sp.latency,
          isInitialWait := true, phase := .awaitingWaitOnePoll s.wakeGeneration } := by
      simp [s2, s1, applyWith, hpb, hdef]
    have hs2Gen : s2.wakeGeneration = s.wakeGeneration := by
      simp [s2, s1, applyWith, hpb, hdef]
    have hstep3 : stepWith rules s2 s3 :=
      ⟨.coWaitOnePoll, ⟨_, s.wakeGeneration, hs2Ac, rfl⟩, rfl⟩
    have hs3Ac : s3.activeCo = none := by
      simp [s3, applyWith, hs2Ac, hs2Gen]
    have hs3Bh : s3.wakeBhPending = true := by
      simp [s3, applyWith, s2, s1, hpb, hdef, hbh]
    have hs3Pb : s3.pendingBatch = tail := by
      simp [s3, applyWith, s2, s1, hpb, hdef]
    have hs3Req : s3.nextReqId = s.nextReqId + 1 := by
      simp [s3, applyWith, s2, s1, hpb, hdef]
    have hs3Pr : s3.pendingRequests = s.pendingRequests ++
        [{ coId := sp.coId, reqId := s.nextReqId, chunkIdx := 1,
           remainingChunks := sp.totalChunks - 1, latency := sp.latency }] := by
      simp [s3, applyWith, s2, s1, hpb, hdef, ActiveCoroutine.toParkedWaiter]
    have hs3Sub : s3.submittedChunks = s.submittedChunks ++ [(sp.coId, 1, s.nextReqId)] := by
      simp [s3, applyWith, s2, s1, hpb, hdef]
    have hih := ih s3 hs3Ac hs3Bh hs3Pb
    rcases hih with ⟨hstarTail, hpbF, hacF, hbhF, hprF, hsubF, hallowBh⟩
    have hrunSplit :
        run (applyWith rules) s (submitBatchSiblingsEvents (sp :: tail).length) =
          run (applyWith rules) s3 (submitBatchSiblingsEvents tail.length) := by
      simp [submitBatchSiblingsEvents, submitOneSiblingEvents, run, s1, s2, s3]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · rw [hrunSplit]
      exact Star.head hstep1 (Star.head hstep2 (Star.head hstep3 hstarTail))
    · rw [hrunSplit]; exact hpbF
    · rw [hrunSplit]; exact hacF
    · rw [hrunSplit]; exact hbhF
    · rw [hrunSplit, hprF, hs3Pr, hs3Req, List.append_assoc]
      rfl
    · rw [hrunSplit, hsubF, hs3Sub, hs3Req, List.append_assoc]
      rfl
    · rw [hrunSplit]; exact hallowBh

/-! ## Inductive global safety invariant under `defaultRules` -/

/-- Global coupled invariant preserved by every transition under `defaultRules`. -/
structure Inv (s : State) : Prop where
  /-- `blockCompleted` is never populated under `strictInboundHeadOrder = true`. -/
  blockCompletedEmpty : s.blockCompleted = []
  /-- Consumed request IDs are always an exact FIFO prefix of host-delivered request IDs. -/
  fifoConsumptionOrder :
    s.deliveredReqIds = s.consumedReqIds ++ s.inboundRing.map (·.reqId)
  /-- `completionsConsumed` matches `consumedReqIds.length`. -/
  completionsCountMatches : s.completionsConsumed = s.consumedReqIds.length
  /-- Under `forceInitialYieldViaBh = true ∧ deferPreYieldPoll = true`, every active
  coroutine is on its initial wait and never enters `.retryPollNoYield`. -/
  noSkippedInitialYield :
    ∀ ac, s.activeCo = some ac →
      ac.isInitialWait = true ∧ ac.phase ≠ .retryPollNoYield
  /-- Whenever no coroutine is in `.preInitialWait`, `blockInitialWaitPending` is empty. -/
  initialWaitPendingCleared :
    (∀ ac, s.activeCo = some ac → ac.phase ≠ .preInitialWait) →
      s.blockInitialWaitPending = []
  /-- Whenever a coroutine is in `.preInitialWait`, `blockInitialWaitPending = [ac.reqId]`. -/
  preInitialWaitExact :
    ∀ ac, s.activeCo = some ac → ac.phase = .preInitialWait →
      s.blockInitialWaitPending = [ac.reqId]

/-- `Inv` holds in every initial quiescent state. -/
theorem Inv.init (startIcount startReqId : Nat) : Inv (State.initWith startIcount startReqId) where
  blockCompletedEmpty := rfl
  fifoConsumptionOrder := rfl
  completionsCountMatches := rfl
  noSkippedInitialYield := by intro ac h; cases h
  initialWaitPendingCleared := by intro _; rfl
  preInitialWaitExact := by intro ac h _; cases h

/-- `Inv` is preserved by every `defaultRules` transition. -/
theorem Inv.step {s s' : State} (hinv : Inv s) (hstep : step s s') : Inv s' := by
  obtain ⟨e, hallow, rfl⟩ := hstep
  cases e with
  | beginVirtioBatch specs =>
    exact
      { blockCompletedEmpty := hinv.blockCompletedEmpty
        fifoConsumptionOrder := hinv.fifoConsumptionOrder
        completionsCountMatches := hinv.completionsCountMatches
        noSkippedInitialYield := hinv.noSkippedInitialYield
        initialWaitPendingCleared := hinv.initialWaitPendingCleared
        preInitialWaitExact := hinv.preInitialWaitExact }
  | startNextBatchCo =>
    rcases hallow with ⟨hacNone, hpbNe⟩
    cases hpb : s.pendingBatch with
    | nil => exact absurd hpb hpbNe
    | cons sp rest =>
      have hclr : s.blockInitialWaitPending = [] :=
        hinv.initialWaitPendingCleared (fun ac h => by rw [hacNone] at h; cases h)
      refine
        { blockCompletedEmpty := by simp [applyWith, hpb, hinv.blockCompletedEmpty]
          fifoConsumptionOrder := by simp [applyWith, hpb, hinv.fifoConsumptionOrder]
          completionsCountMatches := by simp [applyWith, hpb, hinv.completionsCountMatches]
          noSkippedInitialYield := by
            intro ac hac
            simp only [applyWith, hpb, Option.some.injEq] at hac
            subst hac
            exact ⟨rfl, by intro h; cases h⟩
          initialWaitPendingCleared := by
            intro hno
            exfalso
            have hac' : (applyWith defaultRules s .startNextBatchCo).activeCo = some
                { coId := sp.coId, reqId := s.nextReqId, chunkIdx := 1,
                  remainingChunks := sp.totalChunks - 1, latency := sp.latency,
                  isInitialWait := true, phase := .preInitialWait } := by
              simp [applyWith, hpb]
            exact hno _ hac' rfl
          preInitialWaitExact := by
            intro ac hac _
            simp only [applyWith, hpb, Option.some.injEq] at hac
            subst hac
            simp [applyWith, hpb, hclr] }
  | coRunInitialPollAndWait =>
    obtain ⟨ac, hac, hph⟩ := hallow
    have hpend : s.blockInitialWaitPending = [ac.reqId] := hinv.preInitialWaitExact ac hac hph
    have hinitFlag : ac.isInitialWait = true := (hinv.noSkippedInitialYield ac hac).1
    have hfilt : ([ac.reqId]).filter (· != ac.reqId) = [] := by simp
    refine
      { blockCompletedEmpty := by simp [applyWith, hac, defaultRules, hinv.blockCompletedEmpty]
        fifoConsumptionOrder := by simp [applyWith, hac, defaultRules, hinv.fifoConsumptionOrder]
        completionsCountMatches := by simp [applyWith, hac, defaultRules, hinv.completionsCountMatches]
        noSkippedInitialYield := by
          intro ac' hac'
          simp only [applyWith, hac, defaultRules, ↓reduceIte, Option.some.injEq] at hac'
          subst hac'
          exact ⟨hinitFlag, by intro h; cases h⟩
        initialWaitPendingCleared := by
          intro _
          simp [applyWith, hac, defaultRules, hpend, hfilt]
        preInitialWaitExact := by
          intro ac' hac' hph'
          simp only [applyWith, hac, defaultRules, ↓reduceIte, Option.some.injEq] at hac'
          subst hac'
          cases hph' }
  | coWaitOnePoll =>
    obtain ⟨ac, obsGen, hac, hph⟩ := hallow
    have hinitFlag : ac.isInitialWait = true := (hinv.noSkippedInitialYield ac hac).1
    have hclr : s.blockInitialWaitPending = [] :=
      hinv.initialWaitPendingCleared fun ac' h' => by
        rw [hac] at h'
        injection h' with heq
        subst heq
        rw [hph]
        intro hc; cases hc
    by_cases hgen : (s.wakeGeneration == obsGen) = true
    · refine
        { blockCompletedEmpty := by simp [applyWith, hac, hph, hgen, hinv.blockCompletedEmpty]
          fifoConsumptionOrder := by simp [applyWith, hac, hph, hgen, hinv.fifoConsumptionOrder]
          completionsCountMatches := by simp [applyWith, hac, hph, hgen, hinv.completionsCountMatches]
          noSkippedInitialYield := by
            intro ac' hac'
            simp [applyWith, hac, hph, hgen] at hac'
          initialWaitPendingCleared := by
            intro _
            simp [applyWith, hac, hph, hgen, hclr]
          preInitialWaitExact := by
            intro ac' hac' _
            simp [applyWith, hac, hph, hgen] at hac' }
    · have hgenFalse : (s.wakeGeneration == obsGen) = false := Bool.eq_false_iff.mpr hgen
      refine
        { blockCompletedEmpty := by
            simp [applyWith, hac, hph, hgenFalse, defaultRules, hinitFlag, hinv.blockCompletedEmpty]
          fifoConsumptionOrder := by
            simp [applyWith, hac, hph, hgenFalse, defaultRules, hinitFlag, hinv.fifoConsumptionOrder]
          completionsCountMatches := by
            simp [applyWith, hac, hph, hgenFalse, defaultRules, hinitFlag, hinv.completionsCountMatches]
          noSkippedInitialYield := by
            intro ac' hac'
            simp [applyWith, hac, hph, hgenFalse, defaultRules, hinitFlag] at hac'
          initialWaitPendingCleared := by
            intro _
            simp [applyWith, hac, hph, hgenFalse, defaultRules, hinitFlag, hclr]
          preInitialWaitExact := by
            intro ac' hac' _
            simp [applyWith, hac, hph, hgenFalse, defaultRules, hinitFlag] at hac' }
  | coRetryPollNoYield =>
    obtain ⟨ac, hac, hph⟩ := hallow
    exact absurd hph (hinv.noSkippedInitialYield ac hac).2
  | hostServiceOne =>
    cases hout : s.outboundRing with
    | nil => exact absurd hout hallow
    | cons f rest =>
      refine
        { blockCompletedEmpty := by simp [applyWith, hout, hinv.blockCompletedEmpty]
          fifoConsumptionOrder := by
            simp only [applyWith, hout, List.map_append, List.map_cons, List.map_nil]
            rw [hinv.fifoConsumptionOrder, List.append_assoc]
          completionsCountMatches := by simp [applyWith, hout, hinv.completionsCountMatches]
          noSkippedInitialYield := by simpa [applyWith, hout] using hinv.noSkippedInitialYield
          initialWaitPendingCleared := by simpa [applyWith, hout] using hinv.initialWaitPendingCleared
          preInitialWaitExact := by simpa [applyWith, hout] using hinv.preInitialWaitExact }
  | hostRingWakeDoorbell =>
    exact
      { blockCompletedEmpty := hinv.blockCompletedEmpty
        fifoConsumptionOrder := hinv.fifoConsumptionOrder
        completionsCountMatches := hinv.completionsCountMatches
        noSkippedInitialYield := hinv.noSkippedInitialYield
        initialWaitPendingCleared := hinv.initialWaitPendingCleared
        preInitialWaitExact := hinv.preInitialWaitExact }
  | hostWakeFdBumpGeneration =>
    exact
      { blockCompletedEmpty := hinv.blockCompletedEmpty
        fifoConsumptionOrder := hinv.fifoConsumptionOrder
        completionsCountMatches := hinv.completionsCountMatches
        noSkippedInitialYield := hinv.noSkippedInitialYield
        initialWaitPendingCleared := hinv.initialWaitPendingCleared
        preInitialWaitExact := hinv.preInitialWaitExact }
  | shmemWake =>
    rcases hallow with ⟨_, _, hacNone⟩
    let s0 : State :=
      { s with
        wakeDoorbellPending := false
        wakeGeneration := s.wakeGeneration + 1 }
    have hfix := strictHeadOrder_wakeFixpoint_fifo_prefix defaultRules rfl (s0.inboundRing.length + 1) s0
    obtain ⟨c, hinb, hcons, hcnt, hbuf, _, hinitW, hdel, hac, _, _⟩ := hfix
    have hclr : s.blockInitialWaitPending = [] :=
      hinv.initialWaitPendingCleared (fun ac h => by rw [hacNone] at h; cases h)
    refine
      { blockCompletedEmpty := by
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).blockCompleted = []
          exact hbuf.trans hinv.blockCompletedEmpty
        fifoConsumptionOrder := by
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).deliveredReqIds =
            (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).consumedReqIds ++
              (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).inboundRing.map (·.reqId)
          rw [hdel, hcons, List.append_assoc, ← List.map_append, ← hinb]
          exact hinv.fifoConsumptionOrder
        completionsCountMatches := by
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).completionsConsumed =
            (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).consumedReqIds.length
          rw [hcnt, hcons, List.length_append, List.length_map, hinv.completionsCountMatches]
        noSkippedInitialYield := by
          intro ac' hac'
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).activeCo = some ac' at hac'
          rw [hac] at hac'
          change s.activeCo = some ac' at hac'
          rw [hacNone] at hac'
          cases hac'
        initialWaitPendingCleared := by
          intro _
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).blockInitialWaitPending = []
          exact hinitW.trans hclr
        preInitialWaitExact := by
          intro ac' hac' _
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).activeCo = some ac' at hac'
          rw [hac] at hac'
          change s.activeCo = some ac' at hac'
          rw [hacNone] at hac'
          cases hac' }
  | runWakeBh =>
    rcases hallow with ⟨_, _, hacNone⟩
    let s0 : State :=
      { s with
        wakeBhPending := false
        wakeGeneration := s.wakeGeneration + 1 }
    have hfix := strictHeadOrder_wakeFixpoint_fifo_prefix defaultRules rfl (s0.inboundRing.length + 1) s0
    obtain ⟨c, hinb, hcons, hcnt, hbuf, _, hinitW, hdel, hac, _, _⟩ := hfix
    have hclr : s.blockInitialWaitPending = [] :=
      hinv.initialWaitPendingCleared (fun ac h => by rw [hacNone] at h; cases h)
    refine
      { blockCompletedEmpty := by
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).blockCompleted = []
          exact hbuf.trans hinv.blockCompletedEmpty
        fifoConsumptionOrder := by
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).deliveredReqIds =
            (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).consumedReqIds ++
              (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).inboundRing.map (·.reqId)
          rw [hdel, hcons, List.append_assoc, ← List.map_append, ← hinb]
          exact hinv.fifoConsumptionOrder
        completionsCountMatches := by
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).completionsConsumed =
            (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).consumedReqIds.length
          rw [hcnt, hcons, List.length_append, List.length_map, hinv.completionsCountMatches]
        noSkippedInitialYield := by
          intro ac' hac'
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).activeCo = some ac' at hac'
          rw [hac] at hac'
          change s.activeCo = some ac' at hac'
          rw [hacNone] at hac'
          cases hac'
        initialWaitPendingCleared := by
          intro _
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).blockInitialWaitPending = []
          exact hinitW.trans hclr
        preInitialWaitExact := by
          intro ac' hac' _
          change (wakeFixpointLoop defaultRules (s0.inboundRing.length + 1) s0).activeCo = some ac' at hac'
          rw [hac] at hac'
          change s.activeCo = some ac' at hac'
          rw [hacNone] at hac'
          cases hac' }

/-- `Inv` holds for every state reachable under `defaultRules`. -/
theorem Inv.reach {startIcount startReqId : Nat} {s : State}
    (hreach : Star BlockFifoWake.step (State.initWith startIcount startReqId) s) : Inv s := by
  induction hreach with
  | refl => exact Inv.init startIcount startReqId
  | tail _ hstep ih => exact ih.step hstep

/-- Global FIFO head-order corollary: in every reachable state under `defaultRules`,
`consumedReqIds` is an exact FIFO prefix of `deliveredReqIds` and `blockCompleted = []`. -/
theorem defaultRules_consumed_is_fifo_prefix_of_delivered {startIcount startReqId : Nat} {s : State}
    (hreach : Star step (State.initWith startIcount startReqId) s) :
    s.deliveredReqIds = s.consumedReqIds ++ s.inboundRing.map (·.reqId) ∧
      s.blockCompleted = [] :=
  ⟨(Inv.reach hreach).fifoConsumptionOrder, (Inv.reach hreach).blockCompletedEmpty⟩

/-- Global unconditional initial-yield corollary: in every reachable state under
`defaultRules`, no coroutine ever enters `.retryPollNoYield` and `.coRetryPollNoYield`
is never enabled. -/
theorem defaultRules_never_skips_initial_yield {startIcount startReqId : Nat} {s : State}
    (hreach : Star step (State.initWith startIcount startReqId) s) :
    ¬ AllowedWith defaultRules s .coRetryPollNoYield := by
  intro ⟨ac, hac, hph⟩
  exact (Inv.reach hreach).noSkippedInitialYield ac hac |>.2 hph

/-! ## Concrete workload scenarios: `[A(3), B(2)]`, `[A(2), B(1)]`, and early `wake_generation` bump -/

/-- Logical coroutine ID for guest request `A`. -/
def coA : CoroutineId := 0

/-- Logical coroutine ID for guest request `B`. -/
def coB : CoroutineId := 1

/-- Batch `[A(3 chunks), B(2 chunks)]` at zero latency (`icount = 1`, `nextReqId = 100`). -/
def batch32 : List BatchRequestSpec :=
  [ { coId := coA, totalChunks := 3, latency := 0 },
    { coId := coB, totalChunks := 2, latency := 0 } ]

/-- Batch `[A(2 chunks), B(1 chunk)]` at zero latency (`icount = 1`, `nextReqId = 100`). -/
def batch21 : List BatchRequestSpec :=
  [ { coId := coA, totalChunks := 2, latency := 0 },
    { coId := coB, totalChunks := 1, latency := 0 } ]

/-- Initial `virtio_blk_handle_vq` kick events submitting and parking `[A, B]` Chunk 1. -/
def kickTwoRequests (specs : List BatchRequestSpec) : List Event :=
  [ .beginVirtioBatch specs,
    .startNextBatchCo, .coRunInitialPollAndWait, .coWaitOnePoll,
    .startNextBatchCo, .coRunInitialPollAndWait, .coWaitOnePoll ]

/-- Unsplit batch-wake schedule for `[A(3), B(2)]`: host services each whole wave
before ringing `crucible_shmem_wake`. -/
def unsplitTrace32 : List Event :=
  kickTwoRequests batch32 ++
  [ .hostServiceOne, .hostServiceOne, .hostRingWakeDoorbell, .shmemWake,
    .hostServiceOne, .hostServiceOne, .hostRingWakeDoorbell, .shmemWake,
    .hostServiceOne, .hostRingWakeDoorbell, .shmemWake ]

/-- Mid-batch split-wake prefix for `[A(3), B(2)]` up through `Wake #1` (host services
ONLY `100` and wakes mid-batch, inverting `pendingRequests` to `[A(102), B(101)]`). -/
def splitWake1Prefix32 : List Event :=
  kickTwoRequests batch32 ++
  [ .hostServiceOne, .hostRingWakeDoorbell, .shmemWake ]

/-- Complete mid-batch split-wake schedule for `[A(3), B(2)]` continuing through
`Wake #2` (host services `101`, `102`) and `Wake #3` (host services `103`, `104`). -/
def splitTrace32 : List Event :=
  splitWake1Prefix32 ++
  [ .hostServiceOne, .hostServiceOne, .hostRingWakeDoorbell, .shmemWake,
    .hostServiceOne, .hostServiceOne, .hostRingWakeDoorbell, .shmemWake ]

/-- Unsplit batch-wake schedule for `[A(2), B(1)]`. -/
def unsplitTrace21 : List Event :=
  kickTwoRequests batch21 ++
  [ .hostServiceOne, .hostServiceOne, .hostRingWakeDoorbell, .shmemWake,
    .hostServiceOne, .hostRingWakeDoorbell, .shmemWake ]

/-- Mid-batch split-wake schedule for `[A(2), B(1)]`: host services ONLY `100` before
`Wake #1`, then services `101` and `102` before `Wake #2`. -/
def splitTrace21 : List Event :=
  kickTwoRequests batch21 ++
  [ .hostServiceOne, .hostRingWakeDoorbell, .shmemWake,
    .hostServiceOne, .hostServiceOne, .hostRingWakeDoorbell, .shmemWake ]

/-- Pre-fix early `wake_generation` bump trace under `forceInitialYieldViaBh = false`
(with `deferPreYieldPoll = true` and `strictInboundHeadOrder = true`):
`A` submits `A1(100)`, host services `100` and rings doorbell, `A` completes its
pre-yield `poll_block` (`PENDING`) and `on_block_wait(100)`, wake-fd bumps
`wakeGeneration` before `coWaitOnePoll`, `A` skips yielding and submits `A2(101)`
ahead of `B`'s `B1(102)`. -/
def earlyGenBumpPreFixTrace : List Event :=
  [ .beginVirtioBatch batch21,
    .startNextBatchCo,
    .hostServiceOne,
    .hostRingWakeDoorbell,
    .coRunInitialPollAndWait,
    .hostWakeFdBumpGeneration,
    .coWaitOnePoll,
    .coRetryPollNoYield,
    .coRunInitialPollAndWait,
    .coWaitOnePoll,
    .startNextBatchCo,
    .coRunInitialPollAndWait,
    .coWaitOnePoll ]

/-- Patched early `wake_generation` bump trace under `defaultRules`:
the same early `wake_generation` bump before `A`'s `coWaitOnePoll` sets
`wakeBhPending = true` while still yielding `A`; `B` submits `B1(101)` and parks;
`runWakeBh` wakes both `[A(100), B(101)]` (`A` consumes `100` and submits `A2(102)`,
`B` stays parked on `101`); then host services `101`, `102` and `shmemWake` completes
`B` then `A`. -/
def earlyGenBumpFixedTrace : List Event :=
  [ .beginVirtioBatch batch21,
    .startNextBatchCo,
    .hostServiceOne,
    .hostRingWakeDoorbell,
    .coRunInitialPollAndWait,
    .hostWakeFdBumpGeneration,
    .coWaitOnePoll,
    .startNextBatchCo,
    .coRunInitialPollAndWait,
    .coWaitOnePoll,
    .runWakeBh,
    .hostServiceOne,
    .hostServiceOne,
    .hostRingWakeDoorbell,
    .shmemWake ]

/-! ## Mechanized pre-fix counterexamples -/

/-- **Counterexample 1A (`[A(3 chunks), B(2 chunks)]` → `ReplayMismatch`)**:
under `preFixDemuxRules` (`strictInboundHeadOrder = false`), a mid-batch split wake
after `100` inverts `pendingRequests` to `[A(102), B(101)]` while `outboundRing`
holds `[B(101), A(102)]`; on `Wake #2`, `A(102)` demuxes `101` into `blockCompleted`,
consumes `102` ahead of `B`, and submits `A3(103)` before `B2(104)`, diverging in
`submittedChunks`, `coordinator.trace`, and `virtioUsedOrder` from unsplit batch wake. -/
theorem preFixDemux_splitWake_3_2_diverges_replay :
    let sUnsplit := run (applyWith preFixDemuxRules) State.init unsplitTrace32
    let sMid := run (applyWith preFixDemuxRules) State.init splitWake1Prefix32
    let sSplit := run (applyWith preFixDemuxRules) State.init splitTrace32
    Star (stepWith preFixDemuxRules) State.init sUnsplit ∧
      Star (stepWith preFixDemuxRules) State.init sMid ∧
      Star (stepWith preFixDemuxRules) State.init sSplit ∧
      sMid.pendingRequests.map (fun w => (w.coId, w.reqId)) = [(coA, 102), (coB, 101)] ∧
      sMid.outboundRing.map (fun f => (f.coId, f.reqId)) = [(coB, 101), (coA, 102)] ∧
      sUnsplit.submittedChunks =
        [(coA, 1, 100), (coB, 1, 101), (coA, 2, 102), (coB, 2, 103), (coA, 3, 104)] ∧
      sSplit.submittedChunks =
        [(coA, 1, 100), (coB, 1, 101), (coA, 2, 102), (coA, 3, 103), (coB, 2, 104)] ∧
      sUnsplit.submittedChunks ≠ sSplit.submittedChunks ∧
      sUnsplit.coordinator.trace ≠ sSplit.coordinator.trace ∧
      sUnsplit.virtioUsedOrder = [coB, coA] ∧
      sSplit.virtioUsedOrder = [coA, coB] := by
  refine
    ⟨replayOk_reaches preFixDemuxRules State.init unsplitTrace32 (by decide +kernel),
     replayOk_reaches preFixDemuxRules State.init splitWake1Prefix32 (by decide +kernel),
     replayOk_reaches preFixDemuxRules State.init splitTrace32 (by decide +kernel),
     by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel,
     by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel⟩

/-- **Counterexample 1B (`[A(2 chunks), B(1 chunk)]` → `ram_digest`-only `vring_used` divergence)**:
under `preFixDemuxRules` (`strictInboundHeadOrder = false`), split wake produces
**100% bit-identical** `submittedReqIds`, `submittedChunks`, and `coordinator.trace`
(`A1(100), B1(101), A2(102)`) relative to unsplit batch wake, yet flips
`virtioUsedOrder` (`virtqueue_push` order into guest `vring_used`) from `[B, A]`
to `[A, B]`. -/
theorem preFixDemux_splitWake_2_1_diverges_virtioUsedOrder_only :
    let sUnsplit := run (applyWith preFixDemuxRules) State.init unsplitTrace21
    let sSplit := run (applyWith preFixDemuxRules) State.init splitTrace21
    Star (stepWith preFixDemuxRules) State.init sUnsplit ∧
      Star (stepWith preFixDemuxRules) State.init sSplit ∧
      sUnsplit.submittedReqIds = [100, 101, 102] ∧
      sSplit.submittedReqIds = sUnsplit.submittedReqIds ∧
      sSplit.submittedChunks = sUnsplit.submittedChunks ∧
      sSplit.coordinator.trace = sUnsplit.coordinator.trace ∧
      sUnsplit.virtioUsedOrder = [coB, coA] ∧
      sSplit.virtioUsedOrder = [coA, coB] ∧
      sSplit.virtioUsedOrder ≠ sUnsplit.virtioUsedOrder := by
  refine
    ⟨replayOk_reaches preFixDemuxRules State.init unsplitTrace21 (by decide +kernel),
     replayOk_reaches preFixDemuxRules State.init splitTrace21 (by decide +kernel),
     by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel,
     by decide +kernel, by decide +kernel, by decide +kernel⟩

/-- **Counterexample 2 (early `wake_generation` bump skipping `qemu_co_queue_wait`)**:
under `preFixNoInitialBhYieldRules` (`forceInitialYieldViaBh = false`, even with
`deferPreYieldPoll = true` and `strictInboundHeadOrder = true`), an early
`wake_generation` bump between `on_block_wait` and `crucible_shmem_wait_one_poll`
causes Coroutine `A` to skip yielding, re-poll, consume `A1(100)`, and submit
`A2(101)` ahead of batch sibling Coroutine `B`'s `B1(102)`. -/
theorem preFixNoInitialBhYield_earlyGenBump_reorders_chunk2_ahead_of_sibling :
    let s := run (applyWith preFixNoInitialBhYieldRules) State.init earlyGenBumpPreFixTrace
    Star (stepWith preFixNoInitialBhYieldRules) State.init s ∧
      s.submittedChunks = [(coA, 1, 100), (coA, 2, 101), (coB, 1, 102)] ∧
      s.submittedReqIds = [100, 101, 102] := by
  refine
    ⟨replayOk_reaches preFixNoInitialBhYieldRules State.init earlyGenBumpPreFixTrace (by decide +kernel),
     by decide +kernel, by decide +kernel⟩

/-- Companion verification of Counterexample 2 under `preFixUnpatchedRules` (both
new fixes disabled while keeping `deferPreYieldPoll = true`). -/
theorem preFixUnpatched_earlyGenBump_reorders_chunk2_ahead_of_sibling :
    let s := run (applyWith preFixUnpatchedRules) State.init earlyGenBumpPreFixTrace
    Star (stepWith preFixUnpatchedRules) State.init s ∧
      s.submittedChunks = [(coA, 1, 100), (coA, 2, 101), (coB, 1, 102)] := by
  exact ⟨replayOk_reaches preFixUnpatchedRules State.init earlyGenBumpPreFixTrace (by decide +kernel),
    by decide +kernel⟩

/-! ## Mechanized positive invariance theorems under `defaultRules` -/

/-- **Positive invariance 1A (`[A(3 chunks), B(2 chunks)]`)**:
under `defaultRules` (`strictInboundHeadOrder = true ∧ forceInitialYieldViaBh = true`),
split wake and unsplit wake produce identical `submittedReqIds`, `submittedChunks`,
`coordinator.trace`, and `virtioUsedOrder`, draining all rings cleanly with empty
`blockCompleted`. -/
theorem defaultRules_splitWake_3_2_matches_unsplit :
    let sUnsplit := run (applyWith defaultRules) State.init unsplitTrace32
    let sSplit := run (applyWith defaultRules) State.init splitTrace32
    Star step State.init sUnsplit ∧
      Star step State.init sSplit ∧
      sSplit.submittedReqIds = sUnsplit.submittedReqIds ∧
      sSplit.submittedReqIds = [100, 101, 102, 103, 104] ∧
      sSplit.submittedChunks = sUnsplit.submittedChunks ∧
      sSplit.submittedChunks =
        [(coA, 1, 100), (coB, 1, 101), (coA, 2, 102), (coB, 2, 103), (coA, 3, 104)] ∧
      sSplit.coordinator.trace = sUnsplit.coordinator.trace ∧
      sSplit.virtioUsedOrder = sUnsplit.virtioUsedOrder ∧
      sSplit.virtioUsedOrder = [coB, coA] ∧
      sSplit.pendingRequests = [] ∧
      sSplit.outboundRing = [] ∧
      sSplit.inboundRing = [] ∧
      sSplit.blockCompleted = [] := by
  refine
    ⟨replayOk_reaches defaultRules State.init unsplitTrace32 (by decide +kernel),
     replayOk_reaches defaultRules State.init splitTrace32 (by decide +kernel),
     by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel,
     by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel,
     by decide +kernel, by decide +kernel, by decide +kernel⟩

/-- **Positive invariance 1B (`[A(2 chunks), B(1 chunk)]`)**:
under `defaultRules`, split wake and unsplit wake produce identical `submittedReqIds`,
`submittedChunks`, `coordinator.trace`, and `virtioUsedOrder = [coB, coA]`, eliminating
the `ram_digest`-only `vring_used` divergence. -/
theorem defaultRules_splitWake_2_1_matches_unsplit :
    let sUnsplit := run (applyWith defaultRules) State.init unsplitTrace21
    let sSplit := run (applyWith defaultRules) State.init splitTrace21
    Star step State.init sUnsplit ∧
      Star step State.init sSplit ∧
      sSplit.submittedReqIds = sUnsplit.submittedReqIds ∧
      sSplit.submittedReqIds = [100, 101, 102] ∧
      sSplit.submittedChunks = sUnsplit.submittedChunks ∧
      sSplit.submittedChunks = [(coA, 1, 100), (coB, 1, 101), (coA, 2, 102)] ∧
      sSplit.coordinator.trace = sUnsplit.coordinator.trace ∧
      sSplit.virtioUsedOrder = sUnsplit.virtioUsedOrder ∧
      sSplit.virtioUsedOrder = [coB, coA] ∧
      sSplit.pendingRequests = [] ∧
      sSplit.outboundRing = [] ∧
      sSplit.inboundRing = [] ∧
      sSplit.blockCompleted = [] := by
  refine
    ⟨replayOk_reaches defaultRules State.init unsplitTrace21 (by decide +kernel),
     replayOk_reaches defaultRules State.init splitTrace21 (by decide +kernel),
     by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel,
     by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel,
     by decide +kernel, by decide +kernel, by decide +kernel⟩

/-- **Positive invariance 2 (early `wake_generation` bump via `wake_bh`)**:
under `defaultRules`, an early `wake_generation` bump before Coroutine `A`'s initial
`coWaitOnePoll` sets `wakeBhPending = true` while still yielding `A` into
`pendingRequests`, lets sibling `B` submit `B1(101)` in exact guest order, and then
drains through `runWakeBh` + `shmemWake` to produce identical `submittedReqIds`,
`submittedChunks`, `coordinator.trace`, and `virtioUsedOrder = [coB, coA]` as the
unsplit baseline, with zero lost wakes. -/
theorem defaultRules_earlyGenBump_2_1_matches_unsplit :
    let sUnsplit := run (applyWith defaultRules) State.init unsplitTrace21
    let sEarly := run (applyWith defaultRules) State.init earlyGenBumpFixedTrace
    Star step State.init sUnsplit ∧
      Star step State.init sEarly ∧
      sEarly.submittedReqIds = sUnsplit.submittedReqIds ∧
      sEarly.submittedChunks = sUnsplit.submittedChunks ∧
      sEarly.coordinator.trace = sUnsplit.coordinator.trace ∧
      sEarly.virtioUsedOrder = sUnsplit.virtioUsedOrder ∧
      sEarly.virtioUsedOrder = [coB, coA] ∧
      sEarly.wakeBhPending = false ∧
      sEarly.pendingRequests = [] ∧
      sEarly.inboundRing = [] ∧
      sEarly.blockCompleted = [] := by
  refine
    ⟨replayOk_reaches defaultRules State.init unsplitTrace21 (by decide +kernel),
     replayOk_reaches defaultRules State.init earlyGenBumpFixedTrace (by decide +kernel),
     by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel,
     by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel,
     by decide +kernel⟩

end Crucible.Protocol.BlockFifoWake
