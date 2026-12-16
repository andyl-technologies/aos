import Crucible.Core.Machine
import Crucible.Protocol.Shmem

/-!
# Coupled mid-quantum block-I/O rendezvous protocol

Formal small-step concurrency model closing the abstraction boundary between
the shared-memory `NodeSlot`, the directed `SLOT_BLK_IO` SPSC rings, the
`crucible-block-host-work` background worker, the host-side
`ProductionBlockFaultCoordinator`, and QEMU plugin coroutines / vCPU halt-edge
tracking.

## State separation

Unlike disjoint component specs, this model keeps non-atomic cross-object
reads and writes explicitly separated:

* `NodeSlot`: `{ currentIcount, maxAdvanceIcount, deviceIoActive, deviceCompletionDeadlineTick }`
  where `NodeSlot.currentIcount` may lag behind the plugin's live `guestIcount`.
* `outboundRing`: `SLOT_BLK_IO` plugin-to-host frames `(reqId, requestIcount, latency, raisesWakeIrq)`
  carrying `requestIcount` independently of `NodeSlot.currentIcount`.
* `inboundRing`: `SLOT_BLK_IO` host-to-plugin frames `(reqId, deliveryIcount, raisesWakeIrq)`.
* `blockWorker`: `idle | inFlight reqId pinnedDeadline` alongside the host
  owner thread's stale pre-dispatch `ownerCachedDeadline` and sibling 9p writes.
* `coordinator`: pending admitted requests and append-only phase trace
  (`admit`, `queue`, `resolve`, `deliver`).
* `plugin`: `{ blockCompletedPending, bufferedCompleted, blockInitialWaitPending,
  haltedVcpus, dispatchableVcpus, allHaltedIdleHandled, pendingCompletionIrq }`.

## Positive invariants (proved inductively for all reachable states)

* **Causality** (`causality_serviceIcount_ge_requestIcount`,
  `causality_zeroLatency_settled_before_next_admit`): every admitted and settled
  block request uses `serviceIcount ≥ requestIcount`, and zero-latency
  `resolve`/`deliver` phases for request `k` settle before `admit` for request
  `k + 1`, regardless of stale `NodeSlot.currentIcount` snapshots.
* **No premature virtual-time advance** (`no_premature_virtual_time_advance`,
  `no_premature_advance_min_deadline`,
  `effective_deadline_frozen_while_rings_or_buffered_active`): `guestIcount`
  never advances past any pending deadline while unsubmitted batch frames,
  outbound frames, inbound frames, `blockCompletedPending`, an initial
  batch-submit wait, or an un-dispatched completion IRQ is active.
* **No stale worker-deadline clobber** (`no_stale_worker_deadline_clobber`,
  `worker_inFlight_forbids_owner_and_ninep_writes`): neither the host owner
  thread nor a sibling 9p device overwrites `NodeSlot.deviceCompletionDeadlineTick`
  while `blockWorker` is `inFlight`.
* **Progress / deadlock freedom** (`dispatchable_clears_idle_edge`,
  `progress_step_exists`): whenever active block I/O or a pending completion
  IRQ exists within the published scheduler ceiling, an enabled internal
  protocol progress step exists.
* **No pre-yield `block_poll` completion / deterministic batch submission order**
  (`no_preYield_blockPoll_completion`, `batch_submission_order_strictly_monotonic`):
  `block_poll` returns `PENDING` while `reqId ∈ plugin.blockInitialWaitPending`,
  forcing every submitted chunk to yield through its initial `on_block_wait`
  before completing so a multi-chunk coroutine cannot submit its next chunk
  ahead of sibling coroutines in the same submission batch.

## Negative counterexamples (weakened bug rules)

Each protocol fix has an explicit rule knob in `Rules` and a mechanized
counterexample proving that disabling that fix violates its invariant:

* `staleSnapshot_violates_causality`
* `ignoreInboundRing_advances_past_unconsumed_response`
* `ignoreCompletedPending_advances_past_buffered_response`
* `noInitialWaitDefer_advances_past_batch_request`
* `noDispatchableOnComplete_advances_past_pending_irq`
* `staleOwnerClobber_overwrites_worker_deadline`
* `siblingNinepClobber_overwrites_worker_deadline`
* `omitClearIdleHandled_reaches_deadlock`
* `preYieldBlockPoll_reorders_multichunk_ahead_of_sibling`
-/

namespace Crucible.Protocol.BlockRendezvous

open Crucible

/-! ## Minimum-deadline helpers -/

/-- Minimum of two optional natural-number deadlines (`none` = no deadline). -/
def minOpt (a b : Option Nat) : Option Nat :=
  match a, b with
  | none, x => x
  | x, none => x
  | some x, some y => some (min x y)

/-- Minimum element of a list of deadlines, or `none` when empty. -/
def minList : List Nat → Option Nat
  | [] => none
  | x :: xs => minOpt (some x) (minList xs)

/-- Minimum of two `NodeSlot` deadline words where `0` encodes unset/frozen. -/
def minNonZero (a b : Nat) : Nat :=
  if a == 0 then b
  else if b == 0 then a
  else min a b

theorem minOpt_some_isSome (x : Nat) (b : Option Nat) :
    ∃ m, minOpt (some x) b = some m := by
  cases b with
  | none => exact ⟨x, rfl⟩
  | some y => exact ⟨min x y, rfl⟩

theorem minList_eq_none_iff {xs : List Nat} :
    minList xs = none ↔ xs = [] := by
  cases xs with
  | nil => simp [minList]
  | cons x rest =>
    obtain ⟨m, hm⟩ := minOpt_some_isSome x (minList rest)
    simp [minList, hm]

theorem minList_isSome_of_ne_nil {xs : List Nat} (h : xs ≠ []) :
    ∃ m, minList xs = some m := by
  cases hm : minList xs with
  | some m => exact ⟨m, rfl⟩
  | none => exact absurd (minList_eq_none_iff.mp hm) h

theorem minList_mem {xs : List Nat} {m : Nat} (h : minList xs = some m) :
    m ∈ xs := by
  induction xs generalizing m with
  | nil => simp [minList] at h
  | cons x rest ih =>
    simp only [minList] at h
    cases hr : minList rest with
    | none =>
      rw [hr] at h
      simp only [minOpt, Option.some.injEq] at h
      subst h
      exact List.mem_cons_self
    | some m' =>
      rw [hr] at h
      simp only [minOpt, Option.some.injEq] at h
      subst h
      by_cases hle : x ≤ m'
      · rw [Nat.min_eq_left hle]
        exact List.mem_cons_self
      · rw [Nat.min_eq_right (Nat.le_of_lt (Nat.lt_of_not_ge hle))]
        exact List.mem_cons_of_mem x (ih hr)

theorem minList_le {xs : List Nat} {m x : Nat} (h : minList xs = some m) (hx : x ∈ xs) :
    m ≤ x := by
  induction xs generalizing m with
  | nil => cases hx
  | cons y rest ih =>
    simp only [minList] at h
    cases hr : minList rest with
    | none =>
      rw [hr] at h
      simp only [minOpt, Option.some.injEq] at h
      subst h
      have hnil : rest = [] := minList_eq_none_iff.mp hr
      subst hnil
      simp only [List.mem_singleton] at hx
      subst hx
      exact Nat.le_refl _
    | some m' =>
      rw [hr] at h
      simp only [minOpt, Option.some.injEq] at h
      subst h
      rcases List.mem_cons.mp hx with rfl | hrest
      · exact Nat.min_le_left _ _
      · exact Nat.le_trans (Nat.min_le_right _ _) (ih hr hrest)

theorem le_minList {xs : List Nat} {m k : Nat} (h : minList xs = some m)
    (hle : ∀ x ∈ xs, k ≤ x) : k ≤ m :=
  hle m (minList_mem h)

theorem minList_getD_mem {xs : List Nat} (hne : xs ≠ []) :
    (minList xs).getD 0 ∈ xs := by
  obtain ⟨m, hm⟩ := minList_isSome_of_ne_nil hne
  rw [hm]
  exact minList_mem hm

theorem minList_getD_le {xs : List Nat} {x : Nat} (hx : x ∈ xs) :
    (minList xs).getD 0 ≤ x := by
  have hne : xs ≠ [] := by intro h; subst h; cases hx
  obtain ⟨m, hm⟩ := minList_isSome_of_ne_nil hne
  rw [hm]
  exact minList_le hm hx

theorem minList_getD_pos {xs : List Nat} (hne : xs ≠ []) (hpos : ∀ x ∈ xs, 0 < x) :
    0 < (minList xs).getD 0 :=
  hpos _ (minList_getD_mem hne)

theorem minNonZero_eq_left_of_le {a b : Nat} (ha : 0 < a) (hb : b = 0 ∨ a ≤ b) :
    minNonZero a b = a := by
  have hne : (a == 0) = false := by
    cases a with
    | zero => omega
    | succ _ => rfl
  rcases hb with rfl | hle
  · simp [minNonZero, hne]
  · by_cases hb0 : b = 0
    · subst hb0; omega
    · have hbne : (b == 0) = false := by
        cases b with
        | zero => contradiction
        | succ _ => rfl
      simp [minNonZero, hne, hbne, Nat.min_eq_left hle]

/-! ## State and rules -/

/-- Policy knobs toggling each coupled block-I/O protocol invariant fix.
Default rules (`{}`) represent the production protocol. -/
structure Rules where
  /-- Clamp `serviceIcount` up to `req.requestIcount` when admitting and settling
  block requests so stale `NodeSlot.currentIcount` snapshots never reorder
  zero-latency phases. -/
  clampServiceIcountToRequest : Bool := true
  /-- Freeze `effectiveDeviceCompletionDeadlineTick` to `0` while `inboundRing`
  holds unconsumed host response frames. -/
  checkInboundRingForDeadline : Bool := true
  /-- Freeze `effectiveDeviceCompletionDeadlineTick` to `0` while
  `plugin.blockCompletedPending > 0`. -/
  checkBlockCompletedPendingForDeadline : Bool := true
  /-- Defer the synchronous initial `on_block_wait` right after `block_submit`
  so multi-request submission batches enqueue every request first. -/
  deferInitialBlockWait : Bool := true
  /-- Mark halted vCPUs dispatchable on `block_poll` completion so sibling
  coroutines cannot advance virtual time past a pending completion IRQ. -/
  markDispatchableOnCompletion : Bool := true
  /-- Keep `NodeSlot.deviceCompletionDeadlineTick` owned by an in-flight
  `blockWorker` instead of letting the host owner thread's stale cache or a
  sibling 9p device overwrite it. -/
  guardSlotOwnerWhileWorkerInFlight : Bool := true
  /-- Clear `plugin.allHaltedIdleHandled` whenever `block_poll` marks halted
  vCPUs dispatchable so an IRQ-less intermediate chunk completion cannot stall
  the RR idle loop. -/
  clearIdleHandledOnDispatchable : Bool := true
  /-- Return `PENDING` from `block_poll` while `reqId ∈ blockInitialWaitPending`
  so zero-latency responses cannot complete pre-yield and let a multi-chunk
  coroutine submit its follow-up chunk ahead of sibling batch requests. -/
  deferPreYieldBlockPoll : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rules omitting `serviceIcount` clamping on stale snapshots. -/
def staleSnapshotRules : Rules := { clampServiceIcountToRequest := false }

/-- Weakened rules omitting the unconsumed `inboundRing` deadline freeze. -/
def ignoreInboundRingRules : Rules := { checkInboundRingForDeadline := false }

/-- Weakened rules omitting the `blockCompletedPending` deadline freeze. -/
def ignoreCompletedPendingRules : Rules := { checkBlockCompletedPendingForDeadline := false }

/-- Weakened rules omitting initial synchronous `on_block_wait` deferral. -/
def noInitialWaitDeferRules : Rules := { deferInitialBlockWait := false }

/-- Weakened rules omitting `mark_dispatchable` on device completion. -/
def noDispatchableOnCompleteRules : Rules := { markDispatchableOnCompletion := false }

/-- Weakened rules allowing owner-thread / 9p writes while `blockWorker` is `inFlight`. -/
def allowStaleWorkerClobberRules : Rules := { guardSlotOwnerWhileWorkerInFlight := false }

/-- Weakened rules omitting the `allHaltedIdleHandled := false` reset on completion. -/
def omitClearIdleHandledRules : Rules := { clearIdleHandledOnDispatchable := false }

/-- Weakened rules allowing pre-yield `block_poll` completions while `reqId ∈ blockInitialWaitPending`. -/
def allowPreYieldBlockPollRules : Rules := { deferPreYieldBlockPoll := false }

/-- Shared-memory `NodeSlot` slice coupled to mid-quantum block I/O. -/
structure NodeSlot where
  /-- Node-published `current_icount` (may lag behind `State.guestIcount`). -/
  currentIcount : Nat
  /-- Scheduler-published `max_advance_icount`. -/
  maxAdvanceIcount : Nat
  /-- Plugin-published `device_io_active` flag. -/
  deviceIoActive : Bool
  /-- Host-published `device_completion_deadline_tick` (`0` = unset / frozen). -/
  deviceCompletionDeadlineTick : Nat
  deriving DecidableEq, Repr

/-- Projects `BlockRendezvous.NodeSlot` onto `Shmem.DeviceIoSlotView`. -/
def NodeSlot.toShmemView (slot : NodeSlot) : Crucible.Protocol.Shmem.DeviceIoSlotView where
  currentIcount := slot.currentIcount
  maxAdvanceIcount := slot.maxAdvanceIcount
  deviceIoActive := slot.deviceIoActive
  deviceCompletionDeadlineTick := slot.deviceCompletionDeadlineTick

/-- Outbound `SLOT_BLK_IO` frame (plugin → host). -/
structure OutboundFrame where
  /-- Monotonic request identifier. -/
  reqId : Nat
  /-- Guest virtual icount at submission (separate from `NodeSlot.currentIcount`). -/
  requestIcount : Nat
  /-- Deterministic service latency (`0` for zero-latency requests). -/
  latency : Nat
  /-- Whether completing this request raises a guest VirtIO wake IRQ
  (`false` models an intermediate chunk of a multi-chunk transfer). -/
  raisesWakeIrq : Bool := true
  deriving DecidableEq, Repr

/-- Inbound `SLOT_BLK_IO` response frame (host → plugin). -/
structure InboundFrame where
  /-- Request identifier matching the submitted `OutboundFrame`. -/
  reqId : Nat
  /-- Exact deterministic delivery coordinate (`requestIcount + latency`). -/
  deliveryIcount : Nat
  /-- Whether completing this response raises a guest VirtIO wake IRQ. -/
  raisesWakeIrq : Bool := true
  deriving DecidableEq, Repr

/-- Execution state of the `crucible-block-host-work` background worker. -/
inductive BlockWorkerState where
  /-- Worker is idle; the host owner thread owns `NodeSlot.deviceCompletionDeadlineTick`. -/
  | idle
  /-- Worker is servicing `reqId`; `pinnedDeadline` becomes `some d` once the
  worker dequeues the request and publishes `d` directly into `NodeSlot`. -/
  | inFlight (reqId : Nat) (pinnedDeadline : Option Nat)
  deriving DecidableEq, Repr

/-- Coordinator lifecycle phase for a block request. -/
inductive CoordPhase where
  | admit
  | queue
  | resolve
  | deliver
  deriving DecidableEq, Repr, BEq

/-- One phase record in the coordinator's resolved-effect trace. -/
structure CoordTraceEntry where
  reqId : Nat
  phase : CoordPhase
  requestIcount : Nat
  serviceIcount : Nat
  latency : Nat
  deriving DecidableEq, Repr

/-- A request admitted into the block coordinator and awaiting settlement. -/
structure PendingCoordReq where
  reqId : Nat
  requestIcount : Nat
  latency : Nat
  deliveryIcount : Nat
  raisesWakeIrq : Bool := true
  deriving DecidableEq, Repr

/-- Host-side block fault coordinator state. -/
structure CoordinatorState where
  /-- Admitted requests not yet resolved and delivered. -/
  pending : List PendingCoordReq
  /-- Append-only phase trace (`admit` / `queue` / `resolve` / `deliver`). -/
  trace : List CoordTraceEntry
  deriving DecidableEq, Repr

/-- Plugin-side coroutine, buffered-completion, halt-tracker, and idle-edge state. -/
structure PluginState where
  /-- Number of guest vCPUs (`vcpuCount ≥ 1`). -/
  vcpuCount : Nat
  /-- Atomic counter of out-of-order buffered completions (`block_completed_pending`). -/
  blockCompletedPending : Nat
  /-- Out-of-order completed responses buffered for their owning coroutines. -/
  bufferedCompleted : List InboundFrame
  /-- Request IDs whose synchronous post-submit `on_block_wait` is deferred. -/
  blockInitialWaitPending : List Nat
  /-- Halted vCPU indices. -/
  haltedVcpus : List Nat
  /-- Subset of halted vCPUs marked dispatchable. -/
  dispatchableVcpus : List Nat
  /-- One-shot edge flag guarding `on_vcpu_idle` planning while all vCPUs stay halted. -/
  allHaltedIdleHandled : Bool
  /-- Whether a completed response raised a VirtIO IRQ not yet observed by RR. -/
  pendingCompletionIrq : Bool
  /-- Earliest coordinate of an un-dispatched completion IRQ. -/
  pendingCompletionIrqTick : Option Nat
  deriving DecidableEq, Repr

/-- Whether every vCPU `0..vcpuCount-1` is currently marked halted. -/
def PluginState.allHalted (p : PluginState) : Bool :=
  (List.range p.vcpuCount).all (fun v => p.haltedVcpus.contains v)

/-- Whether every vCPU is halted and none is marked dispatchable. -/
def PluginState.allHaltedAndParked (p : PluginState) : Bool :=
  p.allHalted && p.dispatchableVcpus.isEmpty

theorem allHalted_implies_haltedVcpus_ne_nil {p : PluginState}
    (hpos : 0 < p.vcpuCount) (hall : p.allHalted = true) :
    p.haltedVcpus ≠ [] := by
  intro hnil
  have h0 : 0 ∈ List.range p.vcpuCount := List.mem_range.mpr hpos
  have hc := List.all_eq_true.mp hall 0 h0
  simp [hnil] at hc

/-- Complete coupled state of the mid-quantum block-I/O rendezvous. -/
structure State where
  /-- Live QEMU guest virtual clock (`icount_raw` / `last_icount`), which may
  advance ahead of `slot.currentIcount` until explicitly published. -/
  guestIcount : Nat
  /-- Shared-memory `NodeSlot`. -/
  slot : NodeSlot
  /-- Remaining frames in an open synchronous virtqueue submission batch. -/
  unsubmittedBatch : List OutboundFrame
  /-- Request IDs submitted in the current batch that have not yet executed
  their one synchronous post-submit `on_block_wait`. -/
  synchronousWaitEligible : List Nat
  /-- Plugin → host `SLOT_BLK_IO` ring. -/
  outboundRing : List OutboundFrame
  /-- Host → plugin `SLOT_BLK_IO` ring. -/
  inboundRing : List InboundFrame
  /-- `crucible-block-host-work` background worker state. -/
  blockWorker : BlockWorkerState
  /-- Host owner thread's pre-dispatch cached completion deadline. -/
  ownerCachedDeadline : Option Nat
  /-- Whether the host has signalled the plugin wake doorbell. -/
  wakeDoorbellPending : Bool
  /-- Host-side block coordinator state. -/
  coordinator : CoordinatorState
  /-- Plugin-side coroutine and halt/idle-edge state. -/
  plugin : PluginState
  /-- Next monotonic request ID. -/
  nextReqId : Nat
  /-- Witness flag set if a stale owner or 9p write clobbers an in-flight
  worker's tightened deadline in `NodeSlot.deviceCompletionDeadlineTick`. -/
  clobberObserved : Bool
  /-- Append-only log of request IDs in the exact order pushed onto `outboundRing`. -/
  submittedReqIds : List Nat := []
  /-- Witness flag set if `block_poll` ever completes a request while `reqId`
  is still present in `plugin.blockInitialWaitPending` (pre-yield window). -/
  preYieldCompletionObserved : Bool := false
  deriving DecidableEq, Repr

/-- Initial state for a VM with `vcpuCount` vCPUs (`vcpuCount ≥ 1`). -/
def State.initWith (vcpuCount : Nat) : State where
  guestIcount := 0
  slot :=
    { currentIcount := 0
      maxAdvanceIcount := 0
      deviceIoActive := false
      deviceCompletionDeadlineTick := 0 }
  unsubmittedBatch := []
  synchronousWaitEligible := []
  outboundRing := []
  inboundRing := []
  blockWorker := .idle
  ownerCachedDeadline := none
  wakeDoorbellPending := false
  coordinator := { pending := [], trace := [] }
  plugin :=
    { vcpuCount := max 1 vcpuCount
      blockCompletedPending := 0
      bufferedCompleted := []
      blockInitialWaitPending := []
      haltedVcpus := []
      dispatchableVcpus := []
      allHaltedIdleHandled := false
      pendingCompletionIrq := false
      pendingCompletionIrqTick := none }
  nextReqId := 1
  clobberObserved := false
  submittedReqIds := []
  preYieldCompletionObserved := false

/-- Default single-vCPU initial state. -/
abbrev State.init : State := State.initWith 1

/-- Projects the coupled state's `NodeSlot` onto `Shmem.DeviceIoSlotView`. -/
def State.toShmemDeviceIoView (s : State) : Crucible.Protocol.Shmem.DeviceIoSlotView :=
  s.slot.toShmemView

/-- Whether any block request is currently present across the coupled queues. -/
def hasPendingBlockQueues (unsub outb : List OutboundFrame) (pend : List PendingCoordReq)
    (inb buf : List InboundFrame) : Bool :=
  !unsub.isEmpty || !outb.isEmpty || !pend.isEmpty || !inb.isEmpty || !buf.isEmpty

/-- Effective device completion deadline computed by the plugin
(`LiveVcpuTimeCallbackState::effective_device_completion_deadline_tick`),
returning `0` when virtual time must remain frozen. -/
def State.effectiveDeviceCompletionDeadlineTick (rules : Rules) (s : State) : Nat :=
  if !s.outboundRing.isEmpty then
    0
  else
    let deadline := s.slot.deviceCompletionDeadlineTick
    if rules.checkInboundRingForDeadline && !s.inboundRing.isEmpty then
      0
    else if rules.checkBlockCompletedPendingForDeadline && s.plugin.blockCompletedPending != 0 then
      0
    else
      deadline

/-- All pending deterministic deadlines across the coupled block-I/O pipeline:
unsubmitted batch frames, outbound ring, coordinator pending queue, inbound
ring, out-of-order buffered completions, and un-dispatched completion IRQs. -/
def State.allPendingDeadlines (s : State) : List Nat :=
  (s.unsubmittedBatch.map (fun f => f.requestIcount + f.latency)) ++
  (s.outboundRing.map (fun f => f.requestIcount + f.latency)) ++
  (s.coordinator.pending.map (·.deliveryIcount)) ++
  (s.inboundRing.map (·.deliveryIcount)) ++
  (s.plugin.bufferedCompleted.map (·.deliveryIcount)) ++
  (match s.plugin.pendingCompletionIrqTick with | some t => [t] | none => [])

/-- Earliest pending deadline across the entire coupled pipeline, if any. -/
def State.minPendingDeadline (s : State) : Option Nat :=
  minList s.allPendingDeadlines

private theorem mem_allPendingDeadlines_unsub {s : State} {f : OutboundFrame}
    (hf : f ∈ s.unsubmittedBatch) :
    f.requestIcount + f.latency ∈ s.allPendingDeadlines := by
  simp only [State.allPendingDeadlines, List.mem_append, List.mem_map]
  exact .inl (.inl (.inl (.inl (.inl ⟨f, hf, rfl⟩))))

private theorem mem_allPendingDeadlines_outb {s : State} {f : OutboundFrame}
    (hf : f ∈ s.outboundRing) :
    f.requestIcount + f.latency ∈ s.allPendingDeadlines := by
  simp only [State.allPendingDeadlines, List.mem_append, List.mem_map]
  exact .inl (.inl (.inl (.inl (.inr ⟨f, hf, rfl⟩))))

private theorem mem_allPendingDeadlines_pend {s : State} {r : PendingCoordReq}
    (hr : r ∈ s.coordinator.pending) :
    r.deliveryIcount ∈ s.allPendingDeadlines := by
  simp only [State.allPendingDeadlines, List.mem_append, List.mem_map]
  exact .inl (.inl (.inl (.inr ⟨r, hr, rfl⟩)))

private theorem mem_allPendingDeadlines_inb {s : State} {f : InboundFrame}
    (hf : f ∈ s.inboundRing) :
    f.deliveryIcount ∈ s.allPendingDeadlines := by
  simp only [State.allPendingDeadlines, List.mem_append, List.mem_map]
  exact .inl (.inl (.inr ⟨f, hf, rfl⟩))

private theorem mem_allPendingDeadlines_buf {s : State} {f : InboundFrame}
    (hf : f ∈ s.plugin.bufferedCompleted) :
    f.deliveryIcount ∈ s.allPendingDeadlines := by
  simp only [State.allPendingDeadlines, List.mem_append, List.mem_map]
  exact .inl (.inr ⟨f, hf, rfl⟩)

private theorem mem_allPendingDeadlines_irq {s : State} {t : Nat}
    (ht : s.plugin.pendingCompletionIrqTick = some t) :
    t ∈ s.allPendingDeadlines := by
  simp only [State.allPendingDeadlines, ht, List.mem_append, List.mem_singleton]
  exact .inr trivial

private theorem mem_allPendingDeadlines_iff {s : State} {d : Nat} :
    d ∈ s.allPendingDeadlines ↔
      (∃ f ∈ s.unsubmittedBatch, f.requestIcount + f.latency = d) ∨
      (∃ f ∈ s.outboundRing, f.requestIcount + f.latency = d) ∨
      (∃ r ∈ s.coordinator.pending, r.deliveryIcount = d) ∨
      (∃ f ∈ s.inboundRing, f.deliveryIcount = d) ∨
      (∃ f ∈ s.plugin.bufferedCompleted, f.deliveryIcount = d) ∨
      (s.plugin.pendingCompletionIrqTick = some d) := by
  cases ht : s.plugin.pendingCompletionIrqTick with
  | none =>
    simp [State.allPendingDeadlines, ht, List.mem_append, List.mem_map]
  | some t =>
    simp [State.allPendingDeadlines, ht, List.mem_append, List.mem_map, eq_comm]

/-- Builds consecutive outbound frames for a synchronous submission batch. -/
def makeBatchFrames (startReqId requestIcount : Nat) : List (Nat × Bool) → List OutboundFrame
  | [] => []
  | (lat, irq) :: rest =>
    { reqId := startReqId
      requestIcount := requestIcount
      latency := lat
      raisesWakeIrq := irq } ::
      makeBatchFrames (startReqId + 1) requestIcount rest

/-- Builds `resolve`/`deliver` coordinator trace entries for due requests. -/
def settleTraceEntries (due : List PendingCoordReq) (serviceIcount : Nat) :
    List CoordTraceEntry :=
  due.flatMap fun r =>
    [ { reqId := r.reqId
        phase := .resolve
        requestIcount := r.requestIcount
        serviceIcount := serviceIcount
        latency := r.latency },
      { reqId := r.reqId
        phase := .deliver
        requestIcount := r.requestIcount
        serviceIcount := serviceIcount
        latency := r.latency } ]

/-- Helper: every frame produced by `makeBatchFrames` carries `requestIcount`. -/
theorem makeBatchFrames_requestIcount (startReqId requestIcount : Nat)
    (specs : List (Nat × Bool)) :
    ∀ f ∈ makeBatchFrames startReqId requestIcount specs, f.requestIcount = requestIcount := by
  induction specs generalizing startReqId with
  | nil => intro f hf; cases hf
  | cons p rest ih =>
    rcases p with ⟨lat, irq⟩
    intro f hf
    simp only [makeBatchFrames, List.mem_cons] at hf
    rcases hf with rfl | hrest
    · rfl
    · exact ih (startReqId + 1) f hrest

theorem makeBatchFrames_ne_nil (startReqId requestIcount : Nat)
    {specs : List (Nat × Bool)} (hne : specs ≠ []) :
    makeBatchFrames startReqId requestIcount specs ≠ [] := by
  cases specs with
  | nil => exact absurd rfl hne
  | cons p rest =>
    rcases p with ⟨lat, irq⟩
    simp [makeBatchFrames]

theorem makeBatchFrames_reqId_bounds (startReqId requestIcount : Nat)
    (specs : List (Nat × Bool)) :
    ∀ f ∈ makeBatchFrames startReqId requestIcount specs,
      startReqId ≤ f.reqId ∧ f.reqId < startReqId + specs.length := by
  induction specs generalizing startReqId with
  | nil => intro f hf; cases hf
  | cons p rest ih =>
    rcases p with ⟨lat, irq⟩
    intro f hf
    simp only [makeBatchFrames, List.mem_cons, List.length_cons] at hf ⊢
    rcases hf with rfl | hrest
    · dsimp only; exact ⟨Nat.le_refl _, by omega⟩
    · have hb := ih (startReqId + 1) f hrest
      exact ⟨by omega, by omega⟩

theorem makeBatchFrames_pairwise_lt (startReqId requestIcount : Nat)
    (specs : List (Nat × Bool)) :
    List.Pairwise (· < ·) ((makeBatchFrames startReqId requestIcount specs).map (·.reqId)) := by
  induction specs generalizing startReqId with
  | nil => exact .nil
  | cons p rest ih =>
    rcases p with ⟨lat, irq⟩
    simp only [makeBatchFrames, List.map_cons]
    refine List.pairwise_cons.mpr ⟨?_, ih (startReqId + 1)⟩
    intro id hid
    obtain ⟨f, hf, rfl⟩ := List.mem_map.mp hid
    have hb := makeBatchFrames_reqId_bounds (startReqId + 1) requestIcount rest f hf
    omega

theorem settleTraceEntries_no_admit (due : List PendingCoordReq) (svc : Nat) :
    ∀ e ∈ settleTraceEntries due svc, e.phase ≠ .admit := by
  induction due with
  | nil => intro e he; cases he
  | cons r rest ih =>
    intro e he
    simp only [settleTraceEntries, List.flatMap_cons, List.mem_append,
      List.mem_cons, List.not_mem_nil, or_false] at he
    rcases he with (rfl | rfl) | hrest
    · intro h; cases h
    · intro h; cases h
    · exact ih e hrest

theorem settleTraceEntries_service_ge (due : List PendingCoordReq) (svc : Nat)
    (hge : ∀ r ∈ due, r.requestIcount ≤ svc) :
    ∀ e ∈ settleTraceEntries due svc, e.requestIcount ≤ e.serviceIcount := by
  induction due with
  | nil => intro e he; cases he
  | cons r rest ih =>
    intro e he
    simp only [settleTraceEntries, List.flatMap_cons, List.mem_append,
      List.mem_cons, List.not_mem_nil, or_false] at he
    rcases he with (rfl | rfl) | hrest
    · exact hge r List.mem_cons_self
    · exact hge r List.mem_cons_self
    · exact ih (fun x hx => hge x (List.mem_cons_of_mem r hx)) e hrest

theorem settleTraceEntries_has_resolve_deliver (due : List PendingCoordReq) (svc : Nat)
    {r : PendingCoordReq} (hr : r ∈ due) :
    ∃ a b, ∃ (ha : a < (settleTraceEntries due svc).length)
      (hb : b < (settleTraceEntries due svc).length),
      a < b ∧
      (settleTraceEntries due svc)[a].reqId = r.reqId ∧
      (settleTraceEntries due svc)[a].phase = .resolve ∧
      (settleTraceEntries due svc)[b].reqId = r.reqId ∧
      (settleTraceEntries due svc)[b].phase = .deliver := by
  induction due with
  | nil => cases hr
  | cons hd rest ih =>
    rcases List.mem_cons.mp hr with rfl | hrest
    · refine ⟨0, 1, ?_, ?_, by omega, ?_, ?_, ?_, ?_⟩
      · simp [settleTraceEntries]
      · simp [settleTraceEntries]
      · simp [settleTraceEntries]
      · simp [settleTraceEntries]
      · simp [settleTraceEntries]
      · simp [settleTraceEntries]
    · obtain ⟨a, b, ha, hb, hab, hrid1, hph1, hrid2, hph2⟩ := ih hrest
      have hlenCons : (settleTraceEntries (hd :: rest) svc).length =
          2 + (settleTraceEntries rest svc).length := by
        unfold settleTraceEntries
        rw [List.flatMap_cons]
        simp
        omega
      refine ⟨a + 2, b + 2, by omega, by omega, by omega, ?_, ?_, ?_, ?_⟩
      · simpa [settleTraceEntries] using hrid1
      · simpa [settleTraceEntries] using hph1
      · simpa [settleTraceEntries] using hrid2
      · simpa [settleTraceEntries] using hph2

/-! ## Events and refusals -/

/-- Small-step concurrent transitions of the coupled block-I/O rendezvous. -/
inductive Event where
  /-- Scheduler raises `NodeSlot.max_advance_icount`. -/
  | hostPublishCeiling (newCeiling : Nat)
  /-- Running guest retires `delta` ticks (bounded by ceiling and effective device deadline). -/
  | guestStep (delta : Nat)
  /-- Plugin publishes live `guestIcount` to `NodeSlot.current_icount`. -/
  | pluginPublishCurrentIcount
  /-- Guest vCPU `v` halts (`HLT`/`WFI`). -/
  | vcpuHalt (v : Nat)
  /-- RR thread executes `on_vcpu_idle` when all vCPUs are halted. -/
  | rrOnVcpuIdle
  /-- RR thread observes a pending completion IRQ and wakes halted vCPUs (`on_vcpu_resume`). -/
  | rrDispatchCompletionIrq
  /-- Guest/virtqueue opens a synchronous submission batch of `(latency, raisesWakeIrq)` requests. -/
  | beginBlockSubmitBatch (specs : List (Nat × Bool))
  /-- Plugin submits the head frame of `unsubmittedBatch` onto `outboundRing` (`block_submit`). -/
  | pluginSubmitBlock
  /-- Coroutine runs its synchronous post-submit `on_block_wait(reqId)` before yielding. -/
  | pluginOnBlockWaitInitial (reqId : Nat)
  /-- Coroutine runs `on_block_wait(reqId)` on main-loop wake doorbell after batch yield. -/
  | pluginOnBlockWaitWake (reqId : Nat)
  /-- Owning coroutine directly consumes the head of `inboundRing` (`poll_block_direct`). -/
  | pluginPollBlockDirect
  /-- Non-owning coroutine demuxes `inboundRing` head into `bufferedCompleted` (`poll_block`). -/
  | pluginPollBlockOutOfOrderDemux
  /-- Owning coroutine consumes the head of `bufferedCompleted` (`complete_buffered_response`). -/
  | pluginPollBlockBuffered
  /-- Weakened pre-yield `block_poll` completing a zero-latency response while
  `reqId ∈ blockInitialWaitPending` and immediately submitting a multi-chunk
  follow-up chunk onto `outboundRing` before sibling batch requests submit. -/
  | pluginPollPreYieldAndSubmitFollowup (followupLatency : Nat) (followupIrq : Bool)
  /-- Host owner thread dispatches `crucible-block-host-work` for the head outbound frame. -/
  | hostDispatchBlockWorker
  /-- Background block worker dequeues head outbound frame, admits, settles due work, and writes `NodeSlot`. -/
  | workerAdmitAndSettle
  /-- Background block worker completes its pass and hands slot ownership back to host owner. -/
  | workerFinishPass
  /-- Host settles pending admitted requests whose `deliveryIcount ≤ slot.currentIcount`. -/
  | hostSettleDuePending
  /-- Host owner thread reconciles `NodeSlot.deviceCompletionDeadlineTick` (`publish_device_completion_deadline`). -/
  | hostOwnerReconcileDeadline
  /-- Sibling 9p device publishes a deadline (`service_ninep_io`). -/
  | hostNinepWriteDeadline (ninepDeadline : Nat)
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  | ceilingNotRaised
  | zeroStep
  | allVcpusHalted
  | batchActive
  | completionIrqPending
  | advancePastCeiling
  | deviceIoFrozenOrPastDeadline
  | currentIcountAlreadyPublished
  | invalidVcpu
  | vcpuAlreadyHalted
  | notAllVcpusHalted
  | idleEdgeAlreadyHandled
  | noPendingCompletionIrq
  | emptyBatch
  | noUnsubmittedBatchFrame
  | noSynchronousWaitEligible
  | noWakeDoorbellPending
  | synchronousWaitStillPending
  | inboundRingEmpty
  | bufferedCompletedEmpty
  | workerBusy
  | outboundRingEmpty
  | workerNotAwaitingAdmit
  | workerNotReadyToFinish
  | noDuePendingRequest
  | workerOwnsDeadlineSlot
  | tighterNinepDeadline
  | preYieldPollDeferred
  deriving DecidableEq, Repr, BEq

/-! ## Guards, transitions, and step machine -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .hostPublishCeiling newCeiling =>
    s.slot.maxAdvanceIcount < newCeiling
  | .guestStep delta =>
    0 < delta ∧
      s.plugin.allHalted = false ∧
      s.unsubmittedBatch = [] ∧
      s.plugin.pendingCompletionIrq = false ∧
      s.guestIcount + delta ≤ s.slot.maxAdvanceIcount ∧
      (s.slot.deviceIoActive = true →
        0 < s.effectiveDeviceCompletionDeadlineTick rules ∧
        s.guestIcount + delta ≤ s.effectiveDeviceCompletionDeadlineTick rules)
  | .pluginPublishCurrentIcount =>
    s.slot.currentIcount < s.guestIcount
  | .vcpuHalt v =>
    v < s.plugin.vcpuCount ∧
      s.plugin.haltedVcpus.contains v = false ∧
      s.unsubmittedBatch = [] ∧
      s.plugin.pendingCompletionIrq = false
  | .rrOnVcpuIdle =>
    s.plugin.allHalted = true ∧
      s.unsubmittedBatch = [] ∧
      s.plugin.pendingCompletionIrq = false ∧
      (s.plugin.dispatchableVcpus ≠ [] ∨ s.plugin.allHaltedIdleHandled = false)
  | .rrDispatchCompletionIrq =>
    s.plugin.pendingCompletionIrq = true ∧
      s.unsubmittedBatch = []
  | .beginBlockSubmitBatch specs =>
    specs ≠ [] ∧
      s.unsubmittedBatch = [] ∧
      s.plugin.pendingCompletionIrq = false
  | .pluginSubmitBlock =>
    s.unsubmittedBatch ≠ []
  | .pluginOnBlockWaitInitial reqId =>
    s.synchronousWaitEligible.contains reqId = true
  | .pluginOnBlockWaitWake _ =>
    s.unsubmittedBatch = [] ∧
      s.synchronousWaitEligible = [] ∧
      s.wakeDoorbellPending = true
  | .pluginPollBlockDirect =>
    match s.inboundRing with
    | f :: _ =>
      s.unsubmittedBatch = [] ∧
        (rules.deferPreYieldBlockPoll = false ∨
          s.plugin.blockInitialWaitPending.contains f.reqId = false)
    | [] => False
  | .pluginPollBlockOutOfOrderDemux =>
    s.inboundRing ≠ [] ∧
      s.unsubmittedBatch = []
  | .pluginPollBlockBuffered =>
    match s.plugin.bufferedCompleted with
    | f :: _ =>
      s.unsubmittedBatch = [] ∧
        (rules.deferPreYieldBlockPoll = false ∨
          s.plugin.blockInitialWaitPending.contains f.reqId = false)
    | [] => False
  | .pluginPollPreYieldAndSubmitFollowup _ _ =>
    match s.inboundRing with
    | f :: _ =>
      s.plugin.blockInitialWaitPending.contains f.reqId = true ∧
        rules.deferPreYieldBlockPoll = false
    | [] => False
  | .hostDispatchBlockWorker =>
    s.blockWorker = .idle ∧
      s.outboundRing ≠ []
  | .workerAdmitAndSettle =>
    match s.blockWorker, s.outboundRing with
    | .inFlight reqId none, f :: _ => f.reqId = reqId
    | _, _ => False
  | .workerFinishPass =>
    match s.blockWorker with
    | .inFlight _ (some _) => True
    | _ => False
  | .hostSettleDuePending =>
    s.blockWorker = .idle ∧
      s.outboundRing = [] ∧
      s.coordinator.pending.any (fun r => decide (r.deliveryIcount ≤ s.slot.currentIcount)) = true
  | .hostOwnerReconcileDeadline =>
    rules.guardSlotOwnerWhileWorkerInFlight = false ∨ s.blockWorker = .idle
  | .hostNinepWriteDeadline ninepDeadline =>
    (ninepDeadline = 0 ∨ ∀ r ∈ s.coordinator.pending, r.deliveryIcount ≤ ninepDeadline) ∧
      (rules.guardSlotOwnerWhileWorkerInFlight = false ∨ s.blockWorker = .idle)

/-- Production guard predicate using default rules. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .hostPublishCeiling newCeiling =>
    if s.slot.maxAdvanceIcount < newCeiling then .ok () else .error .ceilingNotRaised
  | .guestStep delta =>
    if delta == 0 then .error .zeroStep
    else if s.plugin.allHalted then .error .allVcpusHalted
    else if !s.unsubmittedBatch.isEmpty then .error .batchActive
    else if s.plugin.pendingCompletionIrq then .error .completionIrqPending
    else if s.slot.maxAdvanceIcount < s.guestIcount + delta then .error .advancePastCeiling
    else if s.slot.deviceIoActive then
      let eff := s.effectiveDeviceCompletionDeadlineTick rules
      if eff == 0 || eff < s.guestIcount + delta then .error .deviceIoFrozenOrPastDeadline
      else .ok ()
    else .ok ()
  | .pluginPublishCurrentIcount =>
    if s.slot.currentIcount < s.guestIcount then .ok () else .error .currentIcountAlreadyPublished
  | .vcpuHalt v =>
    if !(v < s.plugin.vcpuCount) then .error .invalidVcpu
    else if s.plugin.haltedVcpus.contains v then .error .vcpuAlreadyHalted
    else if !s.unsubmittedBatch.isEmpty then .error .batchActive
    else if s.plugin.pendingCompletionIrq then .error .completionIrqPending
    else .ok ()
  | .rrOnVcpuIdle =>
    if !s.plugin.allHalted then .error .notAllVcpusHalted
    else if !s.unsubmittedBatch.isEmpty then .error .batchActive
    else if s.plugin.pendingCompletionIrq then .error .completionIrqPending
    else if s.plugin.dispatchableVcpus.isEmpty && s.plugin.allHaltedIdleHandled then
      .error .idleEdgeAlreadyHandled
    else .ok ()
  | .rrDispatchCompletionIrq =>
    if !s.plugin.pendingCompletionIrq then .error .noPendingCompletionIrq
    else if !s.unsubmittedBatch.isEmpty then .error .batchActive
    else .ok ()
  | .beginBlockSubmitBatch specs =>
    if specs.isEmpty then .error .emptyBatch
    else if !s.unsubmittedBatch.isEmpty then .error .batchActive
    else if s.plugin.pendingCompletionIrq then .error .completionIrqPending
    else .ok ()
  | .pluginSubmitBlock =>
    if s.unsubmittedBatch.isEmpty then .error .noUnsubmittedBatchFrame else .ok ()
  | .pluginOnBlockWaitInitial reqId =>
    if s.synchronousWaitEligible.contains reqId then .ok () else .error .noSynchronousWaitEligible
  | .pluginOnBlockWaitWake _ =>
    if !s.unsubmittedBatch.isEmpty then .error .batchActive
    else if !s.synchronousWaitEligible.isEmpty then .error .synchronousWaitStillPending
    else if !s.wakeDoorbellPending then .error .noWakeDoorbellPending
    else .ok ()
  | .pluginPollBlockDirect =>
    match s.inboundRing with
    | [] => .error .inboundRingEmpty
    | f :: _ =>
      if !s.unsubmittedBatch.isEmpty then .error .batchActive
      else if rules.deferPreYieldBlockPoll && s.plugin.blockInitialWaitPending.contains f.reqId then
        .error .preYieldPollDeferred
      else .ok ()
  | .pluginPollBlockOutOfOrderDemux =>
    if s.inboundRing.isEmpty then .error .inboundRingEmpty
    else if !s.unsubmittedBatch.isEmpty then .error .batchActive
    else .ok ()
  | .pluginPollBlockBuffered =>
    match s.plugin.bufferedCompleted with
    | [] => .error .bufferedCompletedEmpty
    | f :: _ =>
      if !s.unsubmittedBatch.isEmpty then .error .batchActive
      else if rules.deferPreYieldBlockPoll && s.plugin.blockInitialWaitPending.contains f.reqId then
        .error .preYieldPollDeferred
      else .ok ()
  | .pluginPollPreYieldAndSubmitFollowup _ _ =>
    match s.inboundRing with
    | [] => .error .inboundRingEmpty
    | f :: _ =>
      if !s.plugin.blockInitialWaitPending.contains f.reqId then .error .noSynchronousWaitEligible
      else if rules.deferPreYieldBlockPoll then .error .preYieldPollDeferred
      else .ok ()
  | .hostDispatchBlockWorker =>
    if s.blockWorker != .idle then .error .workerBusy
    else if s.outboundRing.isEmpty then .error .outboundRingEmpty
    else .ok ()
  | .workerAdmitAndSettle =>
    match s.blockWorker, s.outboundRing with
    | .inFlight reqId none, f :: _ =>
      if f.reqId == reqId then .ok () else .error .workerNotAwaitingAdmit
    | _, _ => .error .workerNotAwaitingAdmit
  | .workerFinishPass =>
    match s.blockWorker with
    | .inFlight _ (some _) => .ok ()
    | _ => .error .workerNotReadyToFinish
  | .hostSettleDuePending =>
    if s.blockWorker != .idle then .error .workerBusy
    else if !s.outboundRing.isEmpty then .error .outboundRingEmpty
    else if s.coordinator.pending.any (fun r => decide (r.deliveryIcount ≤ s.slot.currentIcount)) then
      .ok ()
    else .error .noDuePendingRequest
  | .hostOwnerReconcileDeadline =>
    if rules.guardSlotOwnerWhileWorkerInFlight && s.blockWorker != .idle then
      .error .workerOwnsDeadlineSlot
    else .ok ()
  | .hostNinepWriteDeadline ninepDeadline =>
    if ninepDeadline != 0 &&
        !(s.coordinator.pending.all (fun r => decide (r.deliveryIcount ≤ ninepDeadline))) then
      .error .tighterNinepDeadline
    else if rules.guardSlotOwnerWhileWorkerInFlight && s.blockWorker != .idle then
      .error .workerOwnsDeadlineSlot
    else .ok ()

/-- Soundness of `checkWith`: every accepted event satisfies `AllowedWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | hostPublishCeiling newCeiling =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | guestStep delta =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hd : delta = 0
    · simp [hd] at h
    · have hd0 : (delta == 0) = false := by cases delta with | zero => contradiction | succ _ => rfl
      simp only [hd0, Bool.false_eq_true, ↓reduceIte] at h
      cases hal : s.plugin.allHalted with
      | true => simp [hal] at h
      | false =>
        simp only [hal, Bool.false_eq_true, ↓reduceIte] at h
        cases hub : s.unsubmittedBatch with
        | cons _ _ => simp [hub] at h
        | nil =>
          simp only [hub, List.isEmpty_nil, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
          cases hirq : s.plugin.pendingCompletionIrq with
          | true => simp [hirq] at h
          | false =>
            simp only [hirq, Bool.false_eq_true, ↓reduceIte] at h
            by_cases hceil : s.slot.maxAdvanceIcount < s.guestIcount + delta
            · simp [hceil] at h
            · simp only [hceil, ↓reduceIte] at h
              refine ⟨by omega, rfl, rfl, rfl, by omega, ?_⟩
              intro hact
              simp only [hact, ↓reduceIte] at h
              generalize s.effectiveDeviceCompletionDeadlineTick rules = eff at h ⊢
              by_cases heff : eff = 0
              · simp [heff] at h
              · have heff0 : (eff == 0) = false := by
                  cases eff with | zero => contradiction | succ _ => rfl
                by_cases hlt : eff < s.guestIcount + delta
                · simp [heff0, hlt] at h
                · exact ⟨by omega, by omega⟩
  | pluginPublishCurrentIcount =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | vcpuHalt v =>
    dsimp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hv
      have hv' : v < s.plugin.vcpuCount := by simp at hv; exact hv
      cases hc : s.plugin.haltedVcpus.contains v with
      | true => rw [hc] at h; cases h
      | false =>
        rw [hc] at h
        cases hub : s.unsubmittedBatch with
        | cons _ _ => rw [hub] at h; cases h
        | nil =>
          rw [hub] at h
          cases hirq : s.plugin.pendingCompletionIrq with
          | true => rw [hirq] at h; cases h
          | false => exact ⟨hv', rfl, rfl, rfl⟩
  | rrOnVcpuIdle =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hal : s.plugin.allHalted with
    | false => simp [hal] at h
    | true =>
      simp only [hal, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hub : s.unsubmittedBatch with
      | cons _ _ => simp [hub] at h
      | nil =>
        simp only [hub, List.isEmpty_nil, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        cases hirq : s.plugin.pendingCompletionIrq with
        | true => simp [hirq] at h
        | false =>
          simp only [hirq, Bool.false_eq_true, ↓reduceIte] at h
          refine ⟨rfl, rfl, rfl, ?_⟩
          cases hdisp : s.plugin.dispatchableVcpus with
          | cons d ds => exact .inl (by simp)
          | nil =>
            cases hh : s.plugin.allHaltedIdleHandled with
            | true => simp [hdisp, hh] at h
            | false => exact .inr rfl
  | rrDispatchCompletionIrq =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hirq : s.plugin.pendingCompletionIrq with
    | false => simp [hirq] at h
    | true =>
      simp only [hirq, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hub : s.unsubmittedBatch with
      | cons _ _ => simp [hub] at h
      | nil => exact ⟨rfl, rfl⟩
  | beginBlockSubmitBatch specs =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases specs with
    | nil => simp at h
    | cons p rest =>
      simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at h
      cases hub : s.unsubmittedBatch with
      | cons _ _ => simp [hub] at h
      | nil =>
        simp only [hub, List.isEmpty_nil, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        cases hirq : s.plugin.pendingCompletionIrq with
        | true => simp [hirq] at h
        | false => exact ⟨by simp, rfl, rfl⟩
  | pluginSubmitBlock =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hub : s.unsubmittedBatch with
    | nil => simp [hub] at h
    | cons _ _ => simp
  | pluginOnBlockWaitInitial reqId =>
    dsimp only [checkWith, AllowedWith] at h ⊢
    cases hc : s.synchronousWaitEligible.contains reqId with
    | false => rw [hc] at h; cases h
    | true => rfl
  | pluginOnBlockWaitWake _ =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hub : s.unsubmittedBatch with
    | cons _ _ => simp [hub] at h
    | nil =>
      simp only [hub, List.isEmpty_nil, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hsw : s.synchronousWaitEligible with
      | cons _ _ => simp [hsw] at h
      | nil =>
        simp only [hsw, List.isEmpty_nil, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        cases hwb : s.wakeDoorbellPending with
        | false => simp [hwb] at h
        | true => exact ⟨rfl, rfl, rfl⟩
  | pluginPollBlockDirect =>
    dsimp only [checkWith, AllowedWith] at h ⊢
    cases hinb : s.inboundRing with
    | nil => rw [hinb] at h; cases h
    | cons f rest =>
      rw [hinb] at h
      dsimp only at h ⊢
      cases hub : s.unsubmittedBatch with
      | cons _ _ => rw [hub] at h; cases h
      | nil =>
        rw [hub] at h
        refine ⟨rfl, ?_⟩
        cases hd : rules.deferPreYieldBlockPoll with
        | false => exact .inl rfl
        | true =>
          cases hc : s.plugin.blockInitialWaitPending.contains f.reqId with
          | false => exact .inr rfl
          | true => rw [hd, hc] at h; cases h
  | pluginPollBlockOutOfOrderDemux =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hinb : s.inboundRing with
    | nil => simp [hinb] at h
    | cons _ _ =>
      simp only [hinb, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at h
      cases hub : s.unsubmittedBatch with
      | cons _ _ => simp [hub] at h
      | nil => exact ⟨by simp, rfl⟩
  | pluginPollBlockBuffered =>
    dsimp only [checkWith, AllowedWith] at h ⊢
    cases hbuf : s.plugin.bufferedCompleted with
    | nil => rw [hbuf] at h; cases h
    | cons f rest =>
      rw [hbuf] at h
      dsimp only at h ⊢
      cases hub : s.unsubmittedBatch with
      | cons _ _ => rw [hub] at h; cases h
      | nil =>
        rw [hub] at h
        refine ⟨rfl, ?_⟩
        cases hd : rules.deferPreYieldBlockPoll with
        | false => exact .inl rfl
        | true =>
          cases hc : s.plugin.blockInitialWaitPending.contains f.reqId with
          | false => exact .inr rfl
          | true => rw [hd, hc] at h; cases h
  | pluginPollPreYieldAndSubmitFollowup _ _ =>
    dsimp only [checkWith, AllowedWith] at h ⊢
    cases hinb : s.inboundRing with
    | nil => rw [hinb] at h; cases h
    | cons f rest =>
      rw [hinb] at h
      dsimp only at h ⊢
      cases hc : s.plugin.blockInitialWaitPending.contains f.reqId with
      | false => rw [hc] at h; cases h
      | true =>
        rw [hc] at h
        cases hd : rules.deferPreYieldBlockPoll with
        | true => rw [hd] at h; cases h
        | false => exact ⟨rfl, rfl⟩
  | hostDispatchBlockWorker =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hw : s.blockWorker with
    | inFlight _ _ => simp [hw] at h
    | idle =>
      simp only [hw, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at h
      cases hout : s.outboundRing with
      | nil => simp [hout] at h
      | cons _ _ => exact ⟨rfl, by simp⟩
  | workerAdmitAndSettle =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hw : s.blockWorker with
    | idle => simp [hw] at h
    | inFlight reqId pin =>
      cases pin with
      | some _ => simp [hw] at h
      | none =>
        cases hout : s.outboundRing with
        | nil => simp [hw, hout] at h
        | cons f rest =>
          simp only [hw, hout] at h ⊢
          by_cases heq : f.reqId = reqId
          · exact heq
          · have hne : (f.reqId == reqId) = false := beq_false_of_ne heq
            simp [hne] at h
  | workerFinishPass =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hw : s.blockWorker with
    | idle => simp [hw] at h
    | inFlight _ pin =>
      cases pin with
      | none => simp [hw] at h
      | some _ => trivial
  | hostSettleDuePending =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hw : s.blockWorker with
    | inFlight _ _ => simp [hw] at h
    | idle =>
      simp only [hw, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at h
      cases hout : s.outboundRing with
      | cons _ _ => simp [hout] at h
      | nil =>
        simp only [hout, List.isEmpty_nil, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        split at h
        · exact ⟨rfl, rfl, by assumption⟩
        · cases h
  | hostOwnerReconcileDeadline =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hg : rules.guardSlotOwnerWhileWorkerInFlight with
    | false => exact .inl rfl
    | true =>
      cases hw : s.blockWorker with
      | idle => exact .inr rfl
      | inFlight _ _ => simp [hg, hw] at h
  | hostNinepWriteDeadline ninepDeadline =>
    simp only [checkWith, AllowedWith] at h ⊢
    have hninep : ninepDeadline = 0 ∨ ∀ r ∈ s.coordinator.pending, r.deliveryIcount ≤ ninepDeadline := by
      by_cases hz : ninepDeadline = 0
      · exact .inl hz
      · right
        have hnz : (ninepDeadline != 0) = true := bne_iff_ne.mpr hz
        cases hall : s.coordinator.pending.all (fun r => decide (r.deliveryIcount ≤ ninepDeadline)) with
        | false => simp [hnz, hall] at h
        | true =>
          intro r hr
          exact of_decide_eq_true (List.all_eq_true.mp hall r hr)
    refine ⟨hninep, ?_⟩
    cases hg : rules.guardSlotOwnerWhileWorkerInFlight with
    | false => exact .inl rfl
    | true =>
      cases hw : s.blockWorker with
      | idle => exact .inr rfl
      | inFlight _ _ =>
        have hcond : (ninepDeadline != 0 &&
            !(s.coordinator.pending.all (fun r => decide (r.deliveryIcount ≤ ninepDeadline)))) = false := by
          rcases hninep with rfl | hall
          · rfl
          · have hallt : s.coordinator.pending.all
                (fun r => decide (r.deliveryIcount ≤ ninepDeadline)) = true :=
              List.all_eq_true.mpr (fun r hr => decide_eq_true (hall r hr))
            simp [hallt]
        simp [hcond, hg, hw] at h

/-- Applies the common completion bookkeeping after consuming one response frame
from either `inboundRing` (`poll_block_direct`) or `bufferedCompleted`
(`complete_buffered_response`). -/
private def finishConsumedResponse (rules : Rules) (s : State) (f : InboundFrame)
    (nextInbound nextBuffered : List InboundFrame) (nextCompletedPending : Nat) : State :=
  let nextActive :=
    hasPendingBlockQueues s.unsubmittedBatch s.outboundRing s.coordinator.pending
      nextInbound nextBuffered
  let nextIrq := s.plugin.pendingCompletionIrq || f.raisesWakeIrq
  let nextIrqTick :=
    if f.raisesWakeIrq then
      minOpt s.plugin.pendingCompletionIrqTick (some f.deliveryIcount)
    else
      s.plugin.pendingCompletionIrqTick
  let nextDispatchable :=
    if rules.markDispatchableOnCompletion then s.plugin.haltedVcpus
    else s.plugin.dispatchableVcpus
  let nextIdleHandled :=
    if rules.markDispatchableOnCompletion && rules.clearIdleHandledOnDispatchable then
      false
    else
      s.plugin.allHaltedIdleHandled
  let wasPreYield := s.plugin.blockInitialWaitPending.contains f.reqId
  { s with
    slot := { s.slot with deviceIoActive := nextActive }
    synchronousWaitEligible := s.synchronousWaitEligible.filter (· != f.reqId)
    inboundRing := nextInbound
    preYieldCompletionObserved := s.preYieldCompletionObserved || wasPreYield
    plugin :=
      { s.plugin with
        blockCompletedPending := nextCompletedPending
        bufferedCompleted := nextBuffered
        blockInitialWaitPending := s.plugin.blockInitialWaitPending.filter (· != f.reqId)
        dispatchableVcpus := nextDispatchable
        allHaltedIdleHandled := nextIdleHandled
        pendingCompletionIrq := nextIrq
        pendingCompletionIrqTick := nextIrqTick } }

/-- Total transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .hostPublishCeiling newCeiling =>
    { s with
      slot := { s.slot with maxAdvanceIcount := newCeiling }
      plugin := { s.plugin with allHaltedIdleHandled := false } }
  | .guestStep delta =>
    { s with guestIcount := s.guestIcount + delta }
  | .pluginPublishCurrentIcount =>
    { s with slot := { s.slot with currentIcount := s.guestIcount } }
  | .vcpuHalt v =>
    { s with
      slot := { s.slot with currentIcount := s.guestIcount }
      plugin :=
        { s.plugin with
          haltedVcpus := v :: s.plugin.haltedVcpus
          dispatchableVcpus := s.plugin.dispatchableVcpus.filter (· != v)
          allHaltedIdleHandled := false } }
  | .rrOnVcpuIdle =>
    if s.plugin.allHaltedIdleHandled then
      -- Stale one-shot edge: RR clears dispatchable flags and exits early.
      { s with
        plugin := { s.plugin with dispatchableVcpus := [] } }
    else
      let eff := s.effectiveDeviceCompletionDeadlineTick rules
      let nextGuest :=
        if s.slot.deviceIoActive && eff != 0 && s.guestIcount < eff &&
            eff ≤ s.slot.maxAdvanceIcount then
          eff
        else
          s.guestIcount
      { s with
        guestIcount := nextGuest
        slot := { s.slot with currentIcount := nextGuest }
        plugin :=
          { s.plugin with
            dispatchableVcpus := []
            allHaltedIdleHandled := true } }
  | .rrDispatchCompletionIrq =>
    { s with
      plugin :=
        { s.plugin with
          haltedVcpus := []
          dispatchableVcpus := []
          allHaltedIdleHandled := false
          pendingCompletionIrq := false
          pendingCompletionIrqTick := none } }
  | .beginBlockSubmitBatch specs =>
    let frames := makeBatchFrames s.nextReqId s.guestIcount specs
    { s with
      slot := { s.slot with deviceIoActive := true }
      unsubmittedBatch := frames
      nextReqId := s.nextReqId + specs.length }
  | .pluginSubmitBlock =>
    match s.unsubmittedBatch with
    | [] => s
    | f :: rest =>
      let nextInitialWait :=
        if rules.deferInitialBlockWait then
          f.reqId :: s.plugin.blockInitialWaitPending
        else
          s.plugin.blockInitialWaitPending
      { s with
        slot := { s.slot with deviceIoActive := true }
        unsubmittedBatch := rest
        synchronousWaitEligible := f.reqId :: s.synchronousWaitEligible
        outboundRing := s.outboundRing ++ [f]
        submittedReqIds := s.submittedReqIds ++ [f.reqId]
        plugin := { s.plugin with blockInitialWaitPending := nextInitialWait } }
  | .pluginOnBlockWaitInitial reqId =>
    let nextEligible := s.synchronousWaitEligible.filter (· != reqId)
    if s.plugin.blockInitialWaitPending.contains reqId then
      { s with
        synchronousWaitEligible := nextEligible
        plugin :=
          { s.plugin with
            blockInitialWaitPending := s.plugin.blockInitialWaitPending.filter (· != reqId) } }
    else if s.plugin.allHaltedAndParked && s.slot.deviceIoActive then
      let eff := s.effectiveDeviceCompletionDeadlineTick rules
      let nextGuest :=
        if eff != 0 && s.guestIcount < eff && eff ≤ s.slot.maxAdvanceIcount then
          eff
        else
          s.guestIcount
      { s with
        guestIcount := nextGuest
        slot := { s.slot with currentIcount := nextGuest }
        synchronousWaitEligible := nextEligible }
    else
      { s with synchronousWaitEligible := nextEligible }
  | .pluginOnBlockWaitWake _ =>
    if s.plugin.allHaltedAndParked && s.slot.deviceIoActive then
      let eff := s.effectiveDeviceCompletionDeadlineTick rules
      let nextGuest :=
        if eff != 0 && s.guestIcount < eff && eff ≤ s.slot.maxAdvanceIcount then
          eff
        else
          s.guestIcount
      { s with
        guestIcount := nextGuest
        slot := { s.slot with currentIcount := nextGuest }
        wakeDoorbellPending := false }
    else
      { s with wakeDoorbellPending := false }
  | .pluginPollBlockDirect =>
    match s.inboundRing with
    | [] => s
    | f :: rest =>
      finishConsumedResponse rules s f rest s.plugin.bufferedCompleted s.plugin.blockCompletedPending
  | .pluginPollBlockOutOfOrderDemux =>
    match s.inboundRing with
    | [] => s
    | f :: rest =>
      { s with
        inboundRing := rest
        plugin :=
          { s.plugin with
            blockCompletedPending := s.plugin.blockCompletedPending + 1
            bufferedCompleted := s.plugin.bufferedCompleted ++ [f] } }
  | .pluginPollBlockBuffered =>
    match s.plugin.bufferedCompleted with
    | [] => s
    | f :: rest =>
      finishConsumedResponse rules s f s.inboundRing rest (s.plugin.blockCompletedPending - 1)
  | .pluginPollPreYieldAndSubmitFollowup followupLatency followupIrq =>
    match s.inboundRing with
    | [] => s
    | f :: rest =>
      let completed :=
        finishConsumedResponse rules s f rest s.plugin.bufferedCompleted s.plugin.blockCompletedPending
      let followup : OutboundFrame :=
        { reqId := completed.nextReqId
          requestIcount := completed.guestIcount
          latency := followupLatency
          raisesWakeIrq := followupIrq }
      let nextInitialWait :=
        if rules.deferInitialBlockWait then
          followup.reqId :: completed.plugin.blockInitialWaitPending
        else
          completed.plugin.blockInitialWaitPending
      { completed with
        slot := { completed.slot with deviceIoActive := true }
        synchronousWaitEligible := followup.reqId :: completed.synchronousWaitEligible
        outboundRing := completed.outboundRing ++ [followup]
        submittedReqIds := completed.submittedReqIds ++ [followup.reqId]
        nextReqId := completed.nextReqId + 1
        plugin := { completed.plugin with blockInitialWaitPending := nextInitialWait } }
  | .hostDispatchBlockWorker =>
    match s.outboundRing with
    | [] => s
    | f :: _ =>
      { s with blockWorker := .inFlight f.reqId none }
  | .workerAdmitAndSettle =>
    match s.outboundRing with
    | [] => s
    | f :: rest =>
      let snapshotIcount := s.slot.currentIcount
      let serviceIcount :=
        if rules.clampServiceIcountToRequest then max snapshotIcount f.requestIcount
        else snapshotIcount
      let admitted : PendingCoordReq :=
        { reqId := f.reqId
          requestIcount := f.requestIcount
          latency := f.latency
          deliveryIcount := f.requestIcount + f.latency
          raisesWakeIrq := f.raisesWakeIrq }
      let admitEntries : List CoordTraceEntry :=
        [ { reqId := f.reqId, phase := .admit, requestIcount := f.requestIcount,
            serviceIcount := serviceIcount, latency := f.latency },
          { reqId := f.reqId, phase := .queue, requestIcount := f.requestIcount,
            serviceIcount := serviceIcount, latency := f.latency } ]
      let allPending := s.coordinator.pending ++ [admitted]
      let due := allPending.filter (fun r => decide (r.deliveryIcount ≤ serviceIcount))
      let remaining := allPending.filter (fun r => decide (serviceIcount < r.deliveryIcount))
      let settleEntries := settleTraceEntries due serviceIcount
      let deliveredFrames := due.map (fun r => InboundFrame.mk r.reqId r.deliveryIcount r.raisesWakeIrq)
      let newDeadlineOpt := minList (remaining.map (·.deliveryIcount))
      let newDeadline := newDeadlineOpt.getD 0
      { s with
        slot := { s.slot with deviceCompletionDeadlineTick := newDeadline }
        outboundRing := rest
        inboundRing := s.inboundRing ++ deliveredFrames
        blockWorker := .inFlight f.reqId (some newDeadline)
        wakeDoorbellPending :=
          s.wakeDoorbellPending || (newDeadline != 0) || !deliveredFrames.isEmpty
        coordinator :=
          { pending := remaining
            trace := s.coordinator.trace ++ admitEntries ++ settleEntries } }
  | .workerFinishPass =>
    match s.blockWorker with
    | .inFlight _ (some d) =>
      { s with
        blockWorker := .idle
        ownerCachedDeadline := if d == 0 then none else some d }
    | _ => s
  | .hostSettleDuePending =>
    let serviceIcount := s.slot.currentIcount
    let due := s.coordinator.pending.filter (fun r => decide (r.deliveryIcount ≤ serviceIcount))
    let remaining := s.coordinator.pending.filter (fun r => decide (serviceIcount < r.deliveryIcount))
    let settleEntries := settleTraceEntries due serviceIcount
    let deliveredFrames := due.map (fun r => InboundFrame.mk r.reqId r.deliveryIcount r.raisesWakeIrq)
    let newDeadlineOpt := minList (remaining.map (·.deliveryIcount))
    let newDeadline := newDeadlineOpt.getD 0
    { s with
      slot := { s.slot with deviceCompletionDeadlineTick := newDeadline }
      inboundRing := s.inboundRing ++ deliveredFrames
      ownerCachedDeadline := newDeadlineOpt
      wakeDoorbellPending := true
      coordinator :=
        { pending := remaining
          trace := s.coordinator.trace ++ settleEntries } }
  | .hostOwnerReconcileDeadline =>
    match s.blockWorker with
    | .idle =>
      let deadlineOpt := minList (s.coordinator.pending.map (·.deliveryIcount))
      { s with
        slot := { s.slot with deviceCompletionDeadlineTick := deadlineOpt.getD 0 }
        ownerCachedDeadline := deadlineOpt }
    | .inFlight _ _ =>
      let cached := s.ownerCachedDeadline.getD 0
      let clobber :=
        s.slot.deviceCompletionDeadlineTick != 0 &&
          (cached == 0 || cached > s.slot.deviceCompletionDeadlineTick)
      { s with
        slot := { s.slot with deviceCompletionDeadlineTick := cached }
        clobberObserved := s.clobberObserved || clobber }
  | .hostNinepWriteDeadline ninepDeadline =>
    match s.blockWorker with
    | .idle =>
      let blockDeadline := (minList (s.coordinator.pending.map (·.deliveryIcount))).getD 0
      { s with
        slot :=
          { s.slot with
            deviceCompletionDeadlineTick := minNonZero blockDeadline ninepDeadline } }
    | .inFlight _ _ =>
      let clobber :=
        s.slot.deviceCompletionDeadlineTick != 0 &&
          (ninepDeadline == 0 || ninepDeadline > s.slot.deviceCompletionDeadlineTick)
      { s with
        slot := { s.slot with deviceCompletionDeadlineTick := ninepDeadline }
        clobberObserved := s.clobberObserved || clobber }

/-- Production transition function using default rules. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production coupled block-I/O rendezvous step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Inductive invariant -/

/-- Every zero-latency `.admit` entry in `trace` has matching `.resolve` and
`.deliver` entries appearing later in `trace` (with `.resolve` before `.deliver`). -/
def ZeroLatencyAdmitsSettled (trace : List CoordTraceEntry) : Prop :=
  ∀ i (hi : i < trace.length),
    trace[i].phase = .admit →
    trace[i].latency = 0 →
    ∃ k1 k2, ∃ (hk1 : k1 < trace.length) (hk2 : k2 < trace.length),
      i < k1 ∧ k1 < k2 ∧
      trace[k1].reqId = trace[i].reqId ∧ trace[k1].phase = .resolve ∧
      trace[k2].reqId = trace[i].reqId ∧ trace[k2].phase = .deliver

/-- Every zero-latency `.admit` entry at index `i` resolves and delivers
strictly before any subsequent `.admit` entry at index `j > i`. -/
def ZeroLatencyBeforeNextAdmit (trace : List CoordTraceEntry) : Prop :=
  ∀ i j (hi : i < trace.length) (hj : j < trace.length),
    i < j →
    trace[i].phase = .admit →
    trace[i].latency = 0 →
    trace[j].phase = .admit →
    ∃ k1 k2, ∃ (hk1 : k1 < trace.length) (hk2 : k2 < trace.length),
      i < k1 ∧ k1 < k2 ∧ k2 < j ∧
      trace[k1].reqId = trace[i].reqId ∧ trace[k1].phase = .resolve ∧
      trace[k2].reqId = trace[i].reqId ∧ trace[k2].phase = .deliver

private theorem zeroLatency_append_no_admit {t suf : List CoordTraceEntry}
    (hsettled : ZeroLatencyAdmitsSettled t)
    (hbefore : ZeroLatencyBeforeNextAdmit t)
    (hnoadmit : ∀ e ∈ suf, e.phase ≠ .admit) :
    ZeroLatencyAdmitsSettled (t ++ suf) ∧ ZeroLatencyBeforeNextAdmit (t ++ suf) := by
  have hlen : t.length ≤ (t ++ suf).length := by simp
  constructor
  · intro i hi hph hlat
    have hilt : i < t.length := by
      by_cases hlt : i < t.length
      · exact hlt
      · exfalso
        have hmem : (t ++ suf)[i] ∈ suf := by
          rw [List.getElem_append_right (Nat.le_of_not_lt hlt)]
          exact List.getElem_mem _
        exact hnoadmit _ hmem hph
    rw [List.getElem_append_left hilt] at hph hlat
    obtain ⟨k1, k2, hk1, hk2, h1, h2, hrid1, hph1, hrid2, hph2⟩ := hsettled i hilt hph hlat
    refine ⟨k1, k2, Nat.lt_of_lt_of_le hk1 hlen, Nat.lt_of_lt_of_le hk2 hlen, h1, h2, ?_, ?_, ?_, ?_⟩
    · simpa [List.getElem_append_left hk1, List.getElem_append_left hilt] using hrid1
    · simpa [List.getElem_append_left hk1] using hph1
    · simpa [List.getElem_append_left hk2, List.getElem_append_left hilt] using hrid2
    · simpa [List.getElem_append_left hk2] using hph2
  · intro i j hi hj hij hphi hlati hphj
    have hjlt : j < t.length := by
      by_cases hlt : j < t.length
      · exact hlt
      · exfalso
        have hmem : (t ++ suf)[j] ∈ suf := by
          rw [List.getElem_append_right (Nat.le_of_not_lt hlt)]
          exact List.getElem_mem _
        exact hnoadmit _ hmem hphj
    have hilt : i < t.length := Nat.lt_trans hij hjlt
    rw [List.getElem_append_left hilt] at hphi hlati
    rw [List.getElem_append_left hjlt] at hphj
    obtain ⟨k1, k2, hk1, hk2, h1, h2, h3, hrid1, hph1, hrid2, hph2⟩ :=
      hbefore i j hilt hjlt hij hphi hlati hphj
    refine ⟨k1, k2, Nat.lt_of_lt_of_le hk1 hlen, Nat.lt_of_lt_of_le hk2 hlen, h1, h2, h3,
      ?_, ?_, ?_, ?_⟩
    · simpa [List.getElem_append_left hk1, List.getElem_append_left hilt] using hrid1
    · simpa [List.getElem_append_left hk1] using hph1
    · simpa [List.getElem_append_left hk2, List.getElem_append_left hilt] using hrid2
    · simpa [List.getElem_append_left hk2] using hph2

private theorem zeroLatency_append_admit_settle {t : List CoordTraceEntry}
    {f : OutboundFrame} {svc : Nat} {due : List PendingCoordReq}
    (hsettled : ZeroLatencyAdmitsSettled t)
    (hbefore : ZeroLatencyBeforeNextAdmit t)
    (hzeroInDue : f.latency = 0 →
      PendingCoordReq.mk f.reqId f.requestIcount f.latency (f.requestIcount + f.latency)
        f.raisesWakeIrq ∈ due) :
    let admitEntries : List CoordTraceEntry :=
      [ { reqId := f.reqId, phase := .admit, requestIcount := f.requestIcount,
          serviceIcount := svc, latency := f.latency },
        { reqId := f.reqId, phase := .queue, requestIcount := f.requestIcount,
          serviceIcount := svc, latency := f.latency } ]
    let full := t ++ admitEntries ++ settleTraceEntries due svc
    ZeroLatencyAdmitsSettled full ∧ ZeroLatencyBeforeNextAdmit full := by
  intro admitEntries full
  have hlenT : t.length ≤ full.length := by simp [full]
  have hlenFull : full.length = t.length + 2 + (settleTraceEntries due svc).length := by
    simp [full, admitEntries]
    omega
  have hnotAdmitAfter : ∀ idx (hidx : idx < full.length), t.length < idx → full[idx].phase ≠ .admit := by
    intro idx hidx hgt
    by_cases hq : idx = t.length + 1
    · subst hq
      have hltAdm : t.length + 1 < (t ++ admitEntries).length := by simp [admitEntries]
      have hget : full[t.length + 1]'hidx =
          { reqId := f.reqId, phase := .queue, requestIcount := f.requestIcount,
            serviceIcount := svc, latency := f.latency } := by
        simp only [full]
        rw [List.getElem_append_left hltAdm]
        rw [List.getElem_append_right (by omega)]
        simp [admitEntries]
      rw [hget]
      intro h; cases h
    · have hge2 : (t ++ admitEntries).length ≤ idx := by simp [admitEntries]; omega
      have hmem : full[idx]'hidx ∈ settleTraceEntries due svc := by
        simp only [full]
        rw [List.getElem_append_right hge2]
        exact List.getElem_mem _
      exact settleTraceEntries_no_admit due svc _ hmem
  constructor
  · intro i hi hph hlat
    by_cases hilt : i < t.length
    · have hget : full[i] = t[i] := by
        simp [full, List.append_assoc, List.getElem_append_left hilt]
      rw [hget] at hph hlat
      obtain ⟨k1, k2, hk1, hk2, h1, h2, hrid1, hph1, hrid2, hph2⟩ := hsettled i hilt hph hlat
      refine ⟨k1, k2, Nat.lt_of_lt_of_le hk1 hlenT, Nat.lt_of_lt_of_le hk2 hlenT, h1, h2, ?_, ?_, ?_, ?_⟩
      · have hk1' : full[k1]'(Nat.lt_of_lt_of_le hk1 hlenT) = t[k1] := by
          simp [full, List.append_assoc, List.getElem_append_left hk1]
        rw [hk1', hget]; exact hrid1
      · have hk1' : full[k1]'(Nat.lt_of_lt_of_le hk1 hlenT) = t[k1] := by
          simp [full, List.append_assoc, List.getElem_append_left hk1]
        rw [hk1']; exact hph1
      · have hk2' : full[k2]'(Nat.lt_of_lt_of_le hk2 hlenT) = t[k2] := by
          simp [full, List.append_assoc, List.getElem_append_left hk2]
        rw [hk2', hget]; exact hrid2
      · have hk2' : full[k2]'(Nat.lt_of_lt_of_le hk2 hlenT) = t[k2] := by
          simp [full, List.append_assoc, List.getElem_append_left hk2]
        rw [hk2']; exact hph2
    · have hieq : i = t.length := by
        by_cases heq : i = t.length
        · exact heq
        · exact absurd hph (hnotAdmitAfter i hi (by omega))
      have hgetI : full[i] =
          { reqId := f.reqId, phase := .admit, requestIcount := f.requestIcount,
            serviceIcount := svc, latency := f.latency } := by
        subst hieq
        simp [full, admitEntries, List.append_assoc]
      rw [hgetI] at hlat
      have hmem := hzeroInDue hlat
      obtain ⟨a, b, ha, hb, hab, hrid1, hph1, hrid2, hph2⟩ :=
        settleTraceEntries_has_resolve_deliver due svc hmem
      have hk1lt : t.length + 2 + a < full.length := by omega
      have hk2lt : t.length + 2 + b < full.length := by omega
      have hgetK1 : full[t.length + 2 + a]'hk1lt = (settleTraceEntries due svc)[a]'ha := by
        have hlenLeft : (t ++ admitEntries).length = t.length + 2 := by simp [admitEntries]
        simp only [full]
        rw [List.getElem_append_right (by omega)]
        congr 1
        omega
      have hgetK2 : full[t.length + 2 + b]'hk2lt = (settleTraceEntries due svc)[b]'hb := by
        have hlenLeft : (t ++ admitEntries).length = t.length + 2 := by simp [admitEntries]
        simp only [full]
        rw [List.getElem_append_right (by omega)]
        congr 1
        omega
      refine ⟨t.length + 2 + a, t.length + 2 + b, hk1lt, hk2lt, by omega, by omega, ?_, ?_, ?_, ?_⟩
      · rw [hgetK1, hgetI]; exact hrid1
      · rw [hgetK1]; exact hph1
      · rw [hgetK2, hgetI]; exact hrid2
      · rw [hgetK2]; exact hph2
  · intro i j hi hj hij hphi hlati hphj
    have hjle : j ≤ t.length := by
      by_cases hle : j ≤ t.length
      · exact hle
      · exact absurd hphj (hnotAdmitAfter j hj (Nat.lt_of_not_ge hle))
    have hilt : i < t.length := by omega
    have hgetI : full[i] = t[i] := by
      simp [full, List.append_assoc, List.getElem_append_left hilt]
    rw [hgetI] at hphi hlati
    by_cases hjlt : j < t.length
    · have hgetJ : full[j] = t[j] := by
        simp [full, List.append_assoc, List.getElem_append_left hjlt]
      rw [hgetJ] at hphj
      obtain ⟨k1, k2, hk1, hk2, h1, h2, h3, hrid1, hph1, hrid2, hph2⟩ :=
        hbefore i j hilt hjlt hij hphi hlati hphj
      refine ⟨k1, k2, Nat.lt_of_lt_of_le hk1 hlenT, Nat.lt_of_lt_of_le hk2 hlenT,
        h1, h2, h3, ?_, ?_, ?_, ?_⟩
      · have hk1' : full[k1]'(Nat.lt_of_lt_of_le hk1 hlenT) = t[k1] := by
          simp [full, List.append_assoc, List.getElem_append_left hk1]
        rw [hk1', hgetI]; exact hrid1
      · have hk1' : full[k1]'(Nat.lt_of_lt_of_le hk1 hlenT) = t[k1] := by
          simp [full, List.append_assoc, List.getElem_append_left hk1]
        rw [hk1']; exact hph1
      · have hk2' : full[k2]'(Nat.lt_of_lt_of_le hk2 hlenT) = t[k2] := by
          simp [full, List.append_assoc, List.getElem_append_left hk2]
        rw [hk2', hgetI]; exact hrid2
      · have hk2' : full[k2]'(Nat.lt_of_lt_of_le hk2 hlenT) = t[k2] := by
          simp [full, List.append_assoc, List.getElem_append_left hk2]
        rw [hk2']; exact hph2
    · have hjeq : j = t.length := by omega
      obtain ⟨k1, k2, hk1, hk2, h1, h2, hrid1, hph1, hrid2, hph2⟩ :=
        hsettled i hilt hphi hlati
      refine ⟨k1, k2, Nat.lt_of_lt_of_le hk1 hlenT, Nat.lt_of_lt_of_le hk2 hlenT,
        h1, h2, by omega, ?_, ?_, ?_, ?_⟩
      · have hk1' : full[k1]'(Nat.lt_of_lt_of_le hk1 hlenT) = t[k1] := by
          simp [full, List.append_assoc, List.getElem_append_left hk1]
        rw [hk1', hgetI]; exact hrid1
      · have hk1' : full[k1]'(Nat.lt_of_lt_of_le hk1 hlenT) = t[k1] := by
          simp [full, List.append_assoc, List.getElem_append_left hk1]
        rw [hk1']; exact hph1
      · have hk2' : full[k2]'(Nat.lt_of_lt_of_le hk2 hlenT) = t[k2] := by
          simp [full, List.append_assoc, List.getElem_append_left hk2]
        rw [hk2', hgetI]; exact hrid2
      · have hk2' : full[k2]'(Nat.lt_of_lt_of_le hk2 hlenT) = t[k2] := by
          simp [full, List.append_assoc, List.getElem_append_left hk2]
        rw [hk2']; exact hph2

/-- Inductive invariant of the production coupled block-I/O rendezvous. -/
structure Inv (s : State) : Prop where
  /-- Published `NodeSlot.current_icount` never exceeds live `guestIcount`. -/
  slotIcountLeGuest : s.slot.currentIcount ≤ s.guestIcount
  /-- Live `guestIcount` never exceeds `NodeSlot.max_advance_icount`. -/
  guestLeCeiling : s.guestIcount ≤ s.slot.maxAdvanceIcount
  /-- Every modeled VM has at least one vCPU. -/
  vcpuCountPos : 0 < s.plugin.vcpuCount
  /-- `blockCompletedPending` tracks the exact number of buffered out-of-order responses. -/
  completedPendingMatchesBuffered :
    s.plugin.blockCompletedPending = s.plugin.bufferedCompleted.length
  /-- Every request eligible for its synchronous post-submit wait coincides with
  `blockInitialWaitPending`, preventing mid-batch idle advances and pre-yield completions. -/
  syncWaitEqInitialWait :
    s.synchronousWaitEligible = s.plugin.blockInitialWaitPending
  /-- `pendingCompletionIrq` agrees with `pendingCompletionIrqTick`. -/
  irqTickConsistency :
    s.plugin.pendingCompletionIrq = s.plugin.pendingCompletionIrqTick.isSome
  /-- Whenever a completion IRQ is pending while all vCPUs are halted, halted
  vCPUs remain marked dispatchable so sibling coroutines cannot jump past it. -/
  irqImpliesDispatchableWhenHalted :
    s.plugin.pendingCompletionIrq = true → s.plugin.allHalted = true →
      s.plugin.dispatchableVcpus ≠ []
  /-- No premature virtual-time advance: `guestIcount` never passes any pending
  deadline across batch frames, rings, coordinator, buffered completions, or
  un-dispatched completion IRQs. -/
  noPrematureAdvance :
    ∀ d ∈ s.allPendingDeadlines, s.guestIcount ≤ d
  /-- Causality: every coordinator trace entry uses `serviceIcount ≥ requestIcount`. -/
  traceServiceGeRequest :
    ∀ e ∈ s.coordinator.trace, e.requestIcount ≤ e.serviceIcount
  /-- Every zero-latency `.admit` entry in the trace is immediately settled. -/
  zeroLatencySettled : ZeroLatencyAdmitsSettled s.coordinator.trace
  /-- Every zero-latency `.admit` resolves and delivers before any later `.admit`. -/
  zeroLatencyBeforeNextAdmit : ZeroLatencyBeforeNextAdmit s.coordinator.trace
  /-- Every pending unsettled coordinator request has positive latency and exact
  `deliveryIcount = requestIcount + latency > 0`. -/
  pendingWellFormed :
    ∀ r ∈ s.coordinator.pending,
      0 < r.latency ∧ r.deliveryIcount = r.requestIcount + r.latency ∧ 0 < r.deliveryIcount
  /-- `NodeSlot.device_io_active` accurately mirrors whether any queue holds block I/O. -/
  deviceIoActiveExact :
    s.slot.deviceIoActive =
      hasPendingBlockQueues s.unsubmittedBatch s.outboundRing s.coordinator.pending
        s.inboundRing s.plugin.bufferedCompleted
  /-- No stale worker-deadline clobber ever occurs. -/
  noClobber : s.clobberObserved = false
  /-- Whenever coordinator requests are pending, `NodeSlot.device_completion_deadline_tick`
  equals their exact minimum `deliveryIcount`. -/
  slotDeadlineMatchesPending :
    s.coordinator.pending ≠ [] →
      s.slot.deviceCompletionDeadlineTick =
        (minList (s.coordinator.pending.map (·.deliveryIcount))).getD 0
  /-- Whenever `blockWorker` has pinned a deadline `some d`, `NodeSlot` holds `d`
  matching the coordinator's pending minimum. -/
  workerPinnedMatchesSlot :
    ∀ reqId d, s.blockWorker = .inFlight reqId (some d) →
      s.slot.deviceCompletionDeadlineTick = d ∧
      d = (minList (s.coordinator.pending.map (·.deliveryIcount))).getD 0
  /-- Whenever `blockWorker` is dispatched awaiting admission, its `reqId` is
  at the head of `outboundRing`. -/
  workerAwaitingHead :
    ∀ reqId, s.blockWorker = .inFlight reqId none →
      ∃ f rest, s.outboundRing = f :: rest ∧ f.reqId = reqId
  /-- Marking halted vCPUs dispatchable clears `allHaltedIdleHandled`. -/
  dispatchableClearsIdleEdge :
    s.plugin.dispatchableVcpus ≠ [] → s.plugin.allHaltedIdleHandled = false
  /-- Idle-wake liveness: whenever all vCPUs are halted with no IRQ, no queued
  batch/ring/buffered work, and strictly future pending requests within the
  published ceiling, either the RR idle edge is open or a host wake doorbell is pending. -/
  idleWakeLiveness :
    s.plugin.allHalted = true →
    s.plugin.pendingCompletionIrq = false →
    s.unsubmittedBatch = [] →
    s.outboundRing = [] →
    s.inboundRing = [] →
    s.plugin.bufferedCompleted = [] →
    s.coordinator.pending ≠ [] →
    (∀ r ∈ s.coordinator.pending, s.guestIcount < r.deliveryIcount) →
    s.slot.deviceCompletionDeadlineTick ≤ s.slot.maxAdvanceIcount →
    s.plugin.allHaltedIdleHandled = false ∨ s.wakeDoorbellPending = true
  /-- No `block_poll` ever completes while `reqId ∈ blockInitialWaitPending`. -/
  noPreYieldCompletion : s.preYieldCompletionObserved = false
  /-- Outbound ring submissions always occur in strictly ascending `reqId` order. -/
  submittedIdsStrictMono : List.Pairwise (· < ·) s.submittedReqIds
  /-- Every submitted request ID is strictly below `nextReqId`. -/
  submittedLtNext : ∀ id ∈ s.submittedReqIds, id < s.nextReqId
  /-- Every already-submitted request ID precedes every unsubmitted batch frame. -/
  submittedLtBatch : ∀ id ∈ s.submittedReqIds, ∀ f ∈ s.unsubmittedBatch, id < f.reqId
  /-- Unsubmitted batch frames are ordered in strictly ascending `reqId` order. -/
  unsubmittedStrictMono : List.Pairwise (· < ·) (s.unsubmittedBatch.map (·.reqId))
  /-- Every unsubmitted batch frame has `reqId < nextReqId`. -/
  unsubmittedLtNext : ∀ f ∈ s.unsubmittedBatch, f.reqId < s.nextReqId

/-! ## Invariant preservation proofs -/

/-- The initial state for any `vcpuCount` satisfies `Inv`. -/
theorem Inv.initWith (vcpuCount : Nat) : Inv (State.initWith vcpuCount) where
  slotIcountLeGuest := Nat.le_refl 0
  guestLeCeiling := Nat.le_refl 0
  vcpuCountPos := by dsimp [State.initWith]; omega
  completedPendingMatchesBuffered := rfl
  syncWaitEqInitialWait := rfl
  irqTickConsistency := rfl
  irqImpliesDispatchableWhenHalted := by intro h; simp [State.initWith] at h
  noPrematureAdvance := by intro d hd; simp [State.initWith, State.allPendingDeadlines] at hd
  traceServiceGeRequest := by intro e he; simp [State.initWith] at he
  zeroLatencySettled := by intro i hi; simp [State.initWith] at hi
  zeroLatencyBeforeNextAdmit := by intro i j hi; simp [State.initWith] at hi
  pendingWellFormed := by intro r hr; simp [State.initWith] at hr
  deviceIoActiveExact := rfl
  noClobber := rfl
  slotDeadlineMatchesPending := by intro h; simp [State.initWith] at h
  workerPinnedMatchesSlot := by intro reqId d h; simp [State.initWith] at h
  workerAwaitingHead := by intro reqId h; simp [State.initWith] at h
  dispatchableClearsIdleEdge := by intro h; simp [State.initWith] at h
  idleWakeLiveness := by intro _ _ _ _ _ _ h; simp [State.initWith] at h
  noPreYieldCompletion := rfl
  submittedIdsStrictMono := .nil
  submittedLtNext := by intro id hid; simp [State.initWith] at hid
  submittedLtBatch := by intro id hid; simp [State.initWith] at hid
  unsubmittedStrictMono := .nil
  unsubmittedLtNext := by intro f hf; simp [State.initWith] at hf

/-- The default initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init := Inv.initWith 1

/-- Under `Inv`, a positive effective deadline implies `outboundRing`,
`inboundRing`, and `bufferedCompleted` are all empty and `eff = slot.deviceCompletionDeadlineTick`. -/
private theorem eff_pos_implies_rings_empty {s : State} (hinv : Inv s)
    (heff : 0 < s.effectiveDeviceCompletionDeadlineTick {}) :
    s.outboundRing = [] ∧
      s.inboundRing = [] ∧
      s.plugin.bufferedCompleted = [] ∧
      s.effectiveDeviceCompletionDeadlineTick {} = s.slot.deviceCompletionDeadlineTick := by
  unfold State.effectiveDeviceCompletionDeadlineTick at heff ⊢
  cases hout : s.outboundRing with
  | cons _ _ => simp [hout] at heff
  | nil =>
    cases hinb : s.inboundRing with
    | cons _ _ => simp [hout, hinb] at heff
    | nil =>
      cases hbuf : s.plugin.bufferedCompleted with
      | cons _ _ =>
        have hcp : s.plugin.blockCompletedPending ≠ 0 := by
          rw [hinv.completedPendingMatchesBuffered, hbuf]; simp
        have hcpb : (s.plugin.blockCompletedPending != 0) = true := bne_iff_ne.mpr hcp
        simp [hout, hinb, hcpb] at heff
      | nil =>
        have hcp : s.plugin.blockCompletedPending = 0 := by
          rw [hinv.completedPendingMatchesBuffered, hbuf]; rfl
        simp [hcp]

/-- Under `Inv`, advancing `guestIcount` up to `eff` when `unsubmittedBatch = []`
and `pendingCompletionIrq = false` preserves `noPrematureAdvance`. -/
private theorem advance_up_to_eff_preserves_deadlines {s : State} (hinv : Inv s)
    (hub : s.unsubmittedBatch = [])
    (hirq : s.plugin.pendingCompletionIrq = false)
    (heff : 0 < s.effectiveDeviceCompletionDeadlineTick {})
    {t : Nat} (hle : t ≤ s.effectiveDeviceCompletionDeadlineTick {}) :
    ∀ d ∈ s.allPendingDeadlines, t ≤ d := by
  obtain ⟨hout, hinb, hbuf, heffEq⟩ := eff_pos_implies_rings_empty hinv heff
  have hirqNone : s.plugin.pendingCompletionIrqTick = none := by
    have hcons := hinv.irqTickConsistency
    rw [hirq] at hcons
    cases ht : s.plugin.pendingCompletionIrqTick with
    | none => rfl
    | some _ => simp [ht] at hcons
  intro d hd
  simp only [State.allPendingDeadlines, hub, hout, hinb, hbuf, hirqNone,
    List.map_nil, List.nil_append, List.append_nil] at hd
  have hne : s.coordinator.pending ≠ [] := by
    intro h; rw [h] at hd; cases hd
  have hslot := hinv.slotDeadlineMatchesPending hne
  have hminle : (minList (s.coordinator.pending.map (·.deliveryIcount))).getD 0 ≤ d :=
    minList_getD_le hd
  omega

/-- Helper preserving `Inv` across `finishConsumedResponse` for direct and buffered polls. -/
private theorem inv_finishConsumedResponse {s : State} (hinv : Inv s)
    (f : InboundFrame)
    (nextInbound nextBuffered : List InboundFrame) (nextCompletedPending : Nat)
    (_hub : s.unsubmittedBatch = [])
    (hnotPreYield : s.plugin.blockInitialWaitPending.contains f.reqId = false)
    (hnextLen : nextCompletedPending = nextBuffered.length)
    (hfLe : s.guestIcount ≤ f.deliveryIcount)
    (hnextInbLe : ∀ x ∈ nextInbound, s.guestIcount ≤ x.deliveryIcount)
    (hnextBufLe : ∀ x ∈ nextBuffered, s.guestIcount ≤ x.deliveryIcount) :
    Inv (finishConsumedResponse {} s f nextInbound nextBuffered nextCompletedPending) := by
  dsimp only [finishConsumedResponse]
  refine
    { slotIcountLeGuest := hinv.slotIcountLeGuest
      guestLeCeiling := hinv.guestLeCeiling
      vcpuCountPos := hinv.vcpuCountPos
      completedPendingMatchesBuffered := hnextLen
      syncWaitEqInitialWait := by
        dsimp only
        rw [hinv.syncWaitEqInitialWait]
      irqTickConsistency := by
        cases hfw : f.raisesWakeIrq with
        | false => simp [hinv.irqTickConsistency]
        | true =>
          simp only [Bool.or_true, ↓reduceIte]
          obtain ⟨m, hm⟩ := minOpt_some_isSome f.deliveryIcount s.plugin.pendingCompletionIrqTick
          cases ht : s.plugin.pendingCompletionIrqTick with
          | none => rfl
          | some _ => rfl
      irqImpliesDispatchableWhenHalted := by
        intro _ hall
        exact allHalted_implies_haltedVcpus_ne_nil hinv.vcpuCountPos hall
      noPrematureAdvance := by
        intro d hd
        change s.guestIcount ≤ d
        rw [mem_allPendingDeadlines_iff] at hd
        rcases hd with ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | hirq
        · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_unsub hx)
        · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_outb hx)
        · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_pend hx)
        · exact hnextInbLe x hx
        · exact hnextBufLe x hx
        · cases hfw : f.raisesWakeIrq with
          | false =>
            simp only [hfw, Bool.false_eq_true, ↓reduceIte] at hirq
            exact hinv.noPrematureAdvance d (mem_allPendingDeadlines_irq hirq)
          | true =>
            simp only [hfw, ↓reduceIte] at hirq
            cases ht : s.plugin.pendingCompletionIrqTick with
            | none =>
              simp only [ht, minOpt, Option.some.injEq] at hirq
              omega
            | some t0 =>
              simp only [ht, minOpt, Option.some.injEq] at hirq
              have ht0 : s.guestIcount ≤ t0 := hinv.noPrematureAdvance t0 (mem_allPendingDeadlines_irq ht)
              omega
      traceServiceGeRequest := hinv.traceServiceGeRequest
      zeroLatencySettled := hinv.zeroLatencySettled
      zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
      pendingWellFormed := hinv.pendingWellFormed
      deviceIoActiveExact := rfl
      noClobber := hinv.noClobber
      slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
      workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
      workerAwaitingHead := hinv.workerAwaitingHead
      dispatchableClearsIdleEdge := by intro _; rfl
      idleWakeLiveness := by intro _ _ _ _ _ _ _ _ _; exact .inl rfl
      noPreYieldCompletion := by
        dsimp only
        rw [hinv.noPreYieldCompletion, hnotPreYield]
        rfl
      submittedIdsStrictMono := hinv.submittedIdsStrictMono
      submittedLtNext := hinv.submittedLtNext
      submittedLtBatch := hinv.submittedLtBatch
      unsubmittedStrictMono := hinv.unsubmittedStrictMono
      unsubmittedLtNext := hinv.unsubmittedLtNext }

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | hostPublishCeiling newCeiling =>
    have hlt : s.slot.maxAdvanceIcount < newCeiling := hallow
    exact
      { slotIcountLeGuest := hinv.slotIcountLeGuest
        guestLeCeiling := by dsimp [applyWith]; have := hinv.guestLeCeiling; omega
        vcpuCountPos := hinv.vcpuCountPos
        completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
        syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
        irqTickConsistency := hinv.irqTickConsistency
        irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
        noPrematureAdvance := hinv.noPrematureAdvance
        traceServiceGeRequest := hinv.traceServiceGeRequest
        zeroLatencySettled := hinv.zeroLatencySettled
        zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
        pendingWellFormed := hinv.pendingWellFormed
        deviceIoActiveExact := hinv.deviceIoActiveExact
        noClobber := hinv.noClobber
        slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
        workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
        workerAwaitingHead := hinv.workerAwaitingHead
        dispatchableClearsIdleEdge := fun _ => rfl
        idleWakeLiveness := fun _ _ _ _ _ _ _ _ _ => .inl rfl
        noPreYieldCompletion := hinv.noPreYieldCompletion
        submittedIdsStrictMono := hinv.submittedIdsStrictMono
        submittedLtNext := hinv.submittedLtNext
        submittedLtBatch := hinv.submittedLtBatch
        unsubmittedStrictMono := hinv.unsubmittedStrictMono
        unsubmittedLtNext := hinv.unsubmittedLtNext }
  | guestStep delta =>
    rcases hallow with ⟨_, hnotHalted, hub, hirq, hceil, hact⟩
    refine
      { slotIcountLeGuest := by dsimp [applyWith]; have := hinv.slotIcountLeGuest; omega
        guestLeCeiling := hceil
        vcpuCountPos := hinv.vcpuCountPos
        completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
        syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
        irqTickConsistency := hinv.irqTickConsistency
        irqImpliesDispatchableWhenHalted := by
          intro h; dsimp [applyWith] at h; rw [hirq] at h; cases h
        noPrematureAdvance := by
          cases hdev : s.slot.deviceIoActive with
          | true =>
            obtain ⟨heffPos, hleEff⟩ := hact hdev
            exact advance_up_to_eff_preserves_deadlines hinv hub hirq heffPos hleEff
          | false =>
            have hqueues := hinv.deviceIoActiveExact
            rw [hdev] at hqueues
            simp only [hasPendingBlockQueues, Bool.false_eq, Bool.or_eq_false_iff,
              Bool.not_eq_false'] at hqueues
            rcases hqueues with ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩
            have hirqNone : s.plugin.pendingCompletionIrqTick = none := by
              have hcons := hinv.irqTickConsistency
              rw [hirq] at hcons
              cases ht : s.plugin.pendingCompletionIrqTick with
              | none => rfl
              | some _ => simp [ht] at hcons
            intro d hd
            simp [applyWith, State.allPendingDeadlines, List.isEmpty_iff.mp h1,
              List.isEmpty_iff.mp h2, List.isEmpty_iff.mp h3, List.isEmpty_iff.mp h4,
              List.isEmpty_iff.mp h5, hirqNone] at hd
        traceServiceGeRequest := hinv.traceServiceGeRequest
        zeroLatencySettled := hinv.zeroLatencySettled
        zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
        pendingWellFormed := hinv.pendingWellFormed
        deviceIoActiveExact := hinv.deviceIoActiveExact
        noClobber := hinv.noClobber
        slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
        workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
        workerAwaitingHead := hinv.workerAwaitingHead
        dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
        idleWakeLiveness := by
          intro hall; dsimp [applyWith] at hall; rw [hnotHalted] at hall; cases hall
        noPreYieldCompletion := hinv.noPreYieldCompletion
        submittedIdsStrictMono := hinv.submittedIdsStrictMono
        submittedLtNext := hinv.submittedLtNext
        submittedLtBatch := hinv.submittedLtBatch
        unsubmittedStrictMono := hinv.unsubmittedStrictMono
        unsubmittedLtNext := hinv.unsubmittedLtNext }
  | pluginPublishCurrentIcount =>
    exact
      { slotIcountLeGuest := Nat.le_refl s.guestIcount
        guestLeCeiling := hinv.guestLeCeiling
        vcpuCountPos := hinv.vcpuCountPos
        completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
        syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
        irqTickConsistency := hinv.irqTickConsistency
        irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
        noPrematureAdvance := hinv.noPrematureAdvance
        traceServiceGeRequest := hinv.traceServiceGeRequest
        zeroLatencySettled := hinv.zeroLatencySettled
        zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
        pendingWellFormed := hinv.pendingWellFormed
        deviceIoActiveExact := hinv.deviceIoActiveExact
        noClobber := hinv.noClobber
        slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
        workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
        workerAwaitingHead := hinv.workerAwaitingHead
        dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
        idleWakeLiveness := hinv.idleWakeLiveness
        noPreYieldCompletion := hinv.noPreYieldCompletion
        submittedIdsStrictMono := hinv.submittedIdsStrictMono
        submittedLtNext := hinv.submittedLtNext
        submittedLtBatch := hinv.submittedLtBatch
        unsubmittedStrictMono := hinv.unsubmittedStrictMono
        unsubmittedLtNext := hinv.unsubmittedLtNext }
  | vcpuHalt v =>
    rcases hallow with ⟨_, _, _, hirq⟩
    exact
      { slotIcountLeGuest := Nat.le_refl s.guestIcount
        guestLeCeiling := hinv.guestLeCeiling
        vcpuCountPos := hinv.vcpuCountPos
        completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
        syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
        irqTickConsistency := hinv.irqTickConsistency
        irqImpliesDispatchableWhenHalted := by
          intro h; dsimp [applyWith] at h; rw [hirq] at h; cases h
        noPrematureAdvance := hinv.noPrematureAdvance
        traceServiceGeRequest := hinv.traceServiceGeRequest
        zeroLatencySettled := hinv.zeroLatencySettled
        zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
        pendingWellFormed := hinv.pendingWellFormed
        deviceIoActiveExact := hinv.deviceIoActiveExact
        noClobber := hinv.noClobber
        slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
        workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
        workerAwaitingHead := hinv.workerAwaitingHead
        dispatchableClearsIdleEdge := fun _ => rfl
        idleWakeLiveness := fun _ _ _ _ _ _ _ _ _ => .inl rfl
        noPreYieldCompletion := hinv.noPreYieldCompletion
        submittedIdsStrictMono := hinv.submittedIdsStrictMono
        submittedLtNext := hinv.submittedLtNext
        submittedLtBatch := hinv.submittedLtBatch
        unsubmittedStrictMono := hinv.unsubmittedStrictMono
        unsubmittedLtNext := hinv.unsubmittedLtNext }
  | rrOnVcpuIdle =>
    rcases hallow with ⟨hall, hub, hirq, hdispOrEdge⟩
    cases hh : s.plugin.allHaltedIdleHandled with
    | true =>
      have hdispNil : s.plugin.dispatchableVcpus = [] := by
        cases hd : s.plugin.dispatchableVcpus with
        | nil => rfl
        | cons _ _ =>
          have hfalse := hinv.dispatchableClearsIdleEdge (by simp [hd])
          rw [hh] at hfalse
          cases hfalse
      rcases hdispOrEdge with hne | hfalse
      · exact absurd hdispNil hne
      · rw [hh] at hfalse; cases hfalse
    | false =>
      dsimp only [applyWith]
      simp only [hh, Bool.false_eq_true, ↓reduceIte]
      let eff := s.effectiveDeviceCompletionDeadlineTick {}
      cases hadv : (s.slot.deviceIoActive && eff != 0 && s.guestIcount < eff &&
          eff ≤ s.slot.maxAdvanceIcount) with
      | true =>
        simp only [↓reduceIte]
        have hparts : s.slot.deviceIoActive = true ∧ 0 < eff ∧ s.guestIcount < eff ∧
            eff ≤ s.slot.maxAdvanceIcount := by
          simp only [Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq] at hadv
          exact ⟨hadv.1.1.1, by omega, hadv.1.2, hadv.2⟩
        refine
          { slotIcountLeGuest := Nat.le_refl eff
            guestLeCeiling := hparts.2.2.2
            vcpuCountPos := hinv.vcpuCountPos
            completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
            syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
            irqTickConsistency := hinv.irqTickConsistency
            irqImpliesDispatchableWhenHalted := by intro h; rw [hirq] at h; cases h
            noPrematureAdvance :=
              advance_up_to_eff_preserves_deadlines hinv hub hirq hparts.2.1 (Nat.le_refl eff)
            traceServiceGeRequest := hinv.traceServiceGeRequest
            zeroLatencySettled := hinv.zeroLatencySettled
            zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
            pendingWellFormed := hinv.pendingWellFormed
            deviceIoActiveExact := hinv.deviceIoActiveExact
            noClobber := hinv.noClobber
            slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
            workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
            workerAwaitingHead := hinv.workerAwaitingHead
            dispatchableClearsIdleEdge := by intro h; exact absurd rfl h
            idleWakeLiveness := by
              intro _ _ _ _ _ _ hpend hstrict _
              dsimp only at hpend hstrict
              obtain ⟨_, _, _, heffEq⟩ := eff_pos_implies_rings_empty hinv hparts.2.1
              have hslot := hinv.slotDeadlineMatchesPending hpend
              have hmem := minList_getD_mem (xs := s.coordinator.pending.map (·.deliveryIcount))
                (by intro hm; exact hpend (List.map_eq_nil_iff.mp hm))
              obtain ⟨r0, hr0, hr0eq⟩ := List.mem_map.mp hmem
              have hlt : eff < r0.deliveryIcount := hstrict r0 hr0
              change s.effectiveDeviceCompletionDeadlineTick {} = s.slot.deviceCompletionDeadlineTick at heffEq
              dsimp only [eff] at hlt
              omega
            noPreYieldCompletion := hinv.noPreYieldCompletion
            submittedIdsStrictMono := hinv.submittedIdsStrictMono
            submittedLtNext := hinv.submittedLtNext
            submittedLtBatch := hinv.submittedLtBatch
            unsubmittedStrictMono := hinv.unsubmittedStrictMono
            unsubmittedLtNext := hinv.unsubmittedLtNext }
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        refine
          { slotIcountLeGuest := Nat.le_refl s.guestIcount
            guestLeCeiling := hinv.guestLeCeiling
            vcpuCountPos := hinv.vcpuCountPos
            completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
            syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
            irqTickConsistency := hinv.irqTickConsistency
            irqImpliesDispatchableWhenHalted := by intro h; rw [hirq] at h; cases h
            noPrematureAdvance := hinv.noPrematureAdvance
            traceServiceGeRequest := hinv.traceServiceGeRequest
            zeroLatencySettled := hinv.zeroLatencySettled
            zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
            pendingWellFormed := hinv.pendingWellFormed
            deviceIoActiveExact := hinv.deviceIoActiveExact
            noClobber := hinv.noClobber
            slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
            workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
            workerAwaitingHead := hinv.workerAwaitingHead
            dispatchableClearsIdleEdge := by intro h; exact absurd rfl h
            idleWakeLiveness := by
              intro _ _ _ hout hinb hbuf hpend hstrict hslotLeCeil
              dsimp only at hout hinb hbuf hpend hstrict hslotLeCeil
              exfalso
              have hact : s.slot.deviceIoActive = true := by
                rw [hinv.deviceIoActiveExact]
                cases hp : s.coordinator.pending with
                | nil => exact absurd hp hpend
                | cons _ _ => simp [hasPendingBlockQueues]
              have hcp : s.plugin.blockCompletedPending = 0 := by
                rw [hinv.completedPendingMatchesBuffered, hbuf]; rfl
              have heffEq : eff = s.slot.deviceCompletionDeadlineTick := by
                dsimp only [eff, State.effectiveDeviceCompletionDeadlineTick]
                rw [hout, hinb, hcp]; rfl
              have hslot := hinv.slotDeadlineMatchesPending hpend
              have hmem := minList_getD_mem (xs := s.coordinator.pending.map (·.deliveryIcount))
                (by intro hm; exact hpend (List.map_eq_nil_iff.mp hm))
              obtain ⟨r0, hr0, hr0eq⟩ := List.mem_map.mp hmem
              have hlt : s.guestIcount < eff := by
                have := hstrict r0 hr0
                omega
              have heffPos : eff ≠ 0 := by omega
              have hadvTrue : (s.slot.deviceIoActive && eff != 0 && s.guestIcount < eff &&
                  eff ≤ s.slot.maxAdvanceIcount) = true := by
                simp only [Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq]
                exact ⟨⟨⟨hact, heffPos⟩, hlt⟩, by omega⟩
              rw [hadvTrue] at hadv
              cases hadv
            noPreYieldCompletion := hinv.noPreYieldCompletion
            submittedIdsStrictMono := hinv.submittedIdsStrictMono
            submittedLtNext := hinv.submittedLtNext
            submittedLtBatch := hinv.submittedLtBatch
            unsubmittedStrictMono := hinv.unsubmittedStrictMono
            unsubmittedLtNext := hinv.unsubmittedLtNext }
  | rrDispatchCompletionIrq =>
    exact
      { slotIcountLeGuest := hinv.slotIcountLeGuest
        guestLeCeiling := hinv.guestLeCeiling
        vcpuCountPos := hinv.vcpuCountPos
        completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
        syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
        irqTickConsistency := rfl
        irqImpliesDispatchableWhenHalted := by intro h; cases h
        noPrematureAdvance := by
          intro d hd
          change s.guestIcount ≤ d
          rw [mem_allPendingDeadlines_iff] at hd
          rcases hd with ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | hirq
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_unsub hx)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_outb hx)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_pend hx)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_inb hx)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_buf hx)
          · cases hirq
        traceServiceGeRequest := hinv.traceServiceGeRequest
        zeroLatencySettled := hinv.zeroLatencySettled
        zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
        pendingWellFormed := hinv.pendingWellFormed
        deviceIoActiveExact := hinv.deviceIoActiveExact
        noClobber := hinv.noClobber
        slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
        workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
        workerAwaitingHead := hinv.workerAwaitingHead
        dispatchableClearsIdleEdge := fun _ => rfl
        idleWakeLiveness := fun _ _ _ _ _ _ _ _ _ => .inl rfl
        noPreYieldCompletion := hinv.noPreYieldCompletion
        submittedIdsStrictMono := hinv.submittedIdsStrictMono
        submittedLtNext := hinv.submittedLtNext
        submittedLtBatch := hinv.submittedLtBatch
        unsubmittedStrictMono := hinv.unsubmittedStrictMono
        unsubmittedLtNext := hinv.unsubmittedLtNext }
  | beginBlockSubmitBatch specs =>
    rcases hallow with ⟨hne, hub, _⟩
    have hframesNe : makeBatchFrames s.nextReqId s.guestIcount specs ≠ [] :=
      makeBatchFrames_ne_nil s.nextReqId s.guestIcount hne
    refine
      { slotIcountLeGuest := hinv.slotIcountLeGuest
        guestLeCeiling := hinv.guestLeCeiling
        vcpuCountPos := hinv.vcpuCountPos
        completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
        syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
        irqTickConsistency := hinv.irqTickConsistency
        irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
        noPrematureAdvance := by
          intro d hd
          change s.guestIcount ≤ d
          rw [mem_allPendingDeadlines_iff] at hd
          rcases hd with ⟨f, hf, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | hirq
          · have hreq := makeBatchFrames_requestIcount s.nextReqId s.guestIcount specs f hf
            omega
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_outb hx)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_pend hx)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_inb hx)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_buf hx)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_irq hirq)
        traceServiceGeRequest := hinv.traceServiceGeRequest
        zeroLatencySettled := hinv.zeroLatencySettled
        zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
        pendingWellFormed := hinv.pendingWellFormed
        deviceIoActiveExact := by
          dsimp only [applyWith, hasPendingBlockQueues]
          cases hf : makeBatchFrames s.nextReqId s.guestIcount specs with
          | nil => exact absurd hf hframesNe
          | cons _ _ => rfl
        noClobber := hinv.noClobber
        slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
        workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
        workerAwaitingHead := hinv.workerAwaitingHead
        dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
        idleWakeLiveness := by
          intro _ _ hnil; dsimp [applyWith] at hnil; exact absurd hnil hframesNe
        noPreYieldCompletion := hinv.noPreYieldCompletion
        submittedIdsStrictMono := hinv.submittedIdsStrictMono
        submittedLtNext := by
          intro id hid
          have := hinv.submittedLtNext id hid
          dsimp [applyWith]; omega
        submittedLtBatch := by
          intro id hid f hf
          have h1 := hinv.submittedLtNext id hid
          have h2 := makeBatchFrames_reqId_bounds s.nextReqId s.guestIcount specs f hf
          omega
        unsubmittedStrictMono := makeBatchFrames_pairwise_lt s.nextReqId s.guestIcount specs
        unsubmittedLtNext := by
          intro f hf
          exact (makeBatchFrames_reqId_bounds s.nextReqId s.guestIcount specs f hf).2 }
  | pluginSubmitBlock =>
    cases hub : s.unsubmittedBatch with
    | nil => exact absurd hub hallow
    | cons f rest =>
      dsimp only [applyWith]
      rw [hub]
      dsimp only [↓reduceIte]
      refine
        { slotIcountLeGuest := hinv.slotIcountLeGuest
          guestLeCeiling := hinv.guestLeCeiling
          vcpuCountPos := hinv.vcpuCountPos
          completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
          syncWaitEqInitialWait := by
            change f.reqId :: s.synchronousWaitEligible = f.reqId :: s.plugin.blockInitialWaitPending
            rw [hinv.syncWaitEqInitialWait]
          irqTickConsistency := hinv.irqTickConsistency
          irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
          noPrematureAdvance := by
            intro d hd
            change s.guestIcount ≤ d
            rw [mem_allPendingDeadlines_iff] at hd
            rcases hd with ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | hirq
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_unsub (by rw [hub]; exact List.mem_cons_of_mem f hx))
            · simp only [List.mem_append, List.mem_singleton] at hx
              rcases hx with hxOld | rfl
              · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_outb hxOld)
              · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_unsub (by rw [hub]; exact List.mem_cons_self))
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_pend hx)
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_inb hx)
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_buf hx)
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_irq hirq)
          traceServiceGeRequest := hinv.traceServiceGeRequest
          zeroLatencySettled := hinv.zeroLatencySettled
          zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
          pendingWellFormed := hinv.pendingWellFormed
          deviceIoActiveExact := by
            dsimp only [hasPendingBlockQueues]
            cases s.outboundRing <;> simp
          noClobber := hinv.noClobber
          slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
          workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
          workerAwaitingHead := by
            intro reqId hw
            obtain ⟨hd, tl, hout, hreq⟩ := hinv.workerAwaitingHead reqId hw
            exact ⟨hd, tl ++ [f], by simp [hout], hreq⟩
          dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
          idleWakeLiveness := by
            intro _ _ _ hout; cases s.outboundRing <;> simp at hout
          noPreYieldCompletion := hinv.noPreYieldCompletion
          submittedIdsStrictMono := by
            refine List.pairwise_append.mpr ⟨hinv.submittedIdsStrictMono, by simp, ?_⟩
            intro id hid y hy
            simp only [List.mem_singleton] at hy
            subst hy
            exact hinv.submittedLtBatch id hid f (by rw [hub]; exact List.mem_cons_self)
          submittedLtNext := by
            intro id hid
            simp only [List.mem_append, List.mem_singleton] at hid
            rcases hid with hold | rfl
            · exact hinv.submittedLtNext id hold
            · exact hinv.unsubmittedLtNext f (by rw [hub]; exact List.mem_cons_self)
          submittedLtBatch := by
            intro id hid g hg
            simp only [List.mem_append, List.mem_singleton] at hid
            rcases hid with hold | rfl
            · exact hinv.submittedLtBatch id hold g (by rw [hub]; exact List.mem_cons_of_mem f hg)
            · have hpw := hinv.unsubmittedStrictMono
              rw [hub, List.map_cons, List.pairwise_cons] at hpw
              exact hpw.1 g.reqId (List.mem_map.mpr ⟨g, hg, rfl⟩)
          unsubmittedStrictMono := by
            have hpw := hinv.unsubmittedStrictMono
            rw [hub, List.map_cons, List.pairwise_cons] at hpw
            exact hpw.2
          unsubmittedLtNext := by
            intro g hg
            exact hinv.unsubmittedLtNext g (by rw [hub]; exact List.mem_cons_of_mem f hg) }
  | pluginOnBlockWaitInitial reqId =>
    have hinit : s.plugin.blockInitialWaitPending.contains reqId = true := by
      rw [← hinv.syncWaitEqInitialWait]; exact hallow
    dsimp only [applyWith]
    simp only [hinit, ↓reduceIte]
    exact
      { slotIcountLeGuest := hinv.slotIcountLeGuest
        guestLeCeiling := hinv.guestLeCeiling
        vcpuCountPos := hinv.vcpuCountPos
        completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
        syncWaitEqInitialWait := by
          dsimp only
          rw [hinv.syncWaitEqInitialWait]
        irqTickConsistency := hinv.irqTickConsistency
        irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
        noPrematureAdvance := hinv.noPrematureAdvance
        traceServiceGeRequest := hinv.traceServiceGeRequest
        zeroLatencySettled := hinv.zeroLatencySettled
        zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
        pendingWellFormed := hinv.pendingWellFormed
        deviceIoActiveExact := hinv.deviceIoActiveExact
        noClobber := hinv.noClobber
        slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
        workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
        workerAwaitingHead := hinv.workerAwaitingHead
        dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
        idleWakeLiveness := hinv.idleWakeLiveness
        noPreYieldCompletion := hinv.noPreYieldCompletion
        submittedIdsStrictMono := hinv.submittedIdsStrictMono
        submittedLtNext := hinv.submittedLtNext
        submittedLtBatch := hinv.submittedLtBatch
        unsubmittedStrictMono := hinv.unsubmittedStrictMono
        unsubmittedLtNext := hinv.unsubmittedLtNext }
  | pluginOnBlockWaitWake _ =>
    rcases hallow with ⟨hub, _, _⟩
    dsimp only [applyWith]
    cases hpark : (s.plugin.allHaltedAndParked && s.slot.deviceIoActive) with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      refine
        { slotIcountLeGuest := hinv.slotIcountLeGuest
          guestLeCeiling := hinv.guestLeCeiling
          vcpuCountPos := hinv.vcpuCountPos
          completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
          syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
          irqTickConsistency := hinv.irqTickConsistency
          irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
          noPrematureAdvance := hinv.noPrematureAdvance
          traceServiceGeRequest := hinv.traceServiceGeRequest
          zeroLatencySettled := hinv.zeroLatencySettled
          zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
          pendingWellFormed := hinv.pendingWellFormed
          deviceIoActiveExact := hinv.deviceIoActiveExact
          noClobber := hinv.noClobber
          slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
          workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
          workerAwaitingHead := hinv.workerAwaitingHead
          dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
          idleWakeLiveness := by
            intro hall _ _ _ _ _ hpend _ _
            have hact : s.slot.deviceIoActive = true := by
              rw [hinv.deviceIoActiveExact]
              cases hp : s.coordinator.pending with
              | nil => exact absurd hp hpend
              | cons _ _ => simp [hasPendingBlockQueues]
            have hdispNe : s.plugin.dispatchableVcpus ≠ [] := by
              intro hnil
              have hpTrue : (s.plugin.allHaltedAndParked && s.slot.deviceIoActive) = true := by
                simp [PluginState.allHaltedAndParked, hall, hnil, hact]
              rw [hpTrue] at hpark; cases hpark
            exact .inl (hinv.dispatchableClearsIdleEdge hdispNe)
          noPreYieldCompletion := hinv.noPreYieldCompletion
          submittedIdsStrictMono := hinv.submittedIdsStrictMono
          submittedLtNext := hinv.submittedLtNext
          submittedLtBatch := hinv.submittedLtBatch
          unsubmittedStrictMono := hinv.unsubmittedStrictMono
          unsubmittedLtNext := hinv.unsubmittedLtNext }
    | true =>
      simp only [↓reduceIte]
      have hparkParts : s.plugin.allHalted = true ∧ s.plugin.dispatchableVcpus = [] ∧
          s.slot.deviceIoActive = true := by
        simp only [Bool.and_eq_true, PluginState.allHaltedAndParked, List.isEmpty_iff] at hpark
        exact ⟨hpark.1.1, hpark.1.2, hpark.2⟩
      have hirqFalse : s.plugin.pendingCompletionIrq = false := by
        cases hirq : s.plugin.pendingCompletionIrq with
        | false => rfl
        | true =>
          exact absurd hparkParts.2.1 (hinv.irqImpliesDispatchableWhenHalted hirq hparkParts.1)
      let eff := s.effectiveDeviceCompletionDeadlineTick {}
      cases hadv : (eff != 0 && s.guestIcount < eff && eff ≤ s.slot.maxAdvanceIcount) with
      | true =>
        simp only [↓reduceIte]
        have hparts : 0 < eff ∧ s.guestIcount < eff ∧ eff ≤ s.slot.maxAdvanceIcount := by
          simp only [Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq] at hadv
          exact ⟨by omega, hadv.1.2, hadv.2⟩
        refine
          { slotIcountLeGuest := Nat.le_refl eff
            guestLeCeiling := hparts.2.2
            vcpuCountPos := hinv.vcpuCountPos
            completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
            syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
            irqTickConsistency := hinv.irqTickConsistency
            irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
            noPrematureAdvance :=
              advance_up_to_eff_preserves_deadlines hinv hub hirqFalse hparts.1 (Nat.le_refl eff)
            traceServiceGeRequest := hinv.traceServiceGeRequest
            zeroLatencySettled := hinv.zeroLatencySettled
            zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
            pendingWellFormed := hinv.pendingWellFormed
            deviceIoActiveExact := hinv.deviceIoActiveExact
            noClobber := hinv.noClobber
            slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
            workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
            workerAwaitingHead := hinv.workerAwaitingHead
            dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
            idleWakeLiveness := by
              intro _ _ _ _ _ _ hpend hstrict _
              dsimp only at hpend hstrict
              obtain ⟨_, _, _, heffEq⟩ := eff_pos_implies_rings_empty hinv hparts.1
              have hslot := hinv.slotDeadlineMatchesPending hpend
              have hmem := minList_getD_mem (xs := s.coordinator.pending.map (·.deliveryIcount))
                (by intro hm; exact hpend (List.map_eq_nil_iff.mp hm))
              obtain ⟨r0, hr0, hr0eq⟩ := List.mem_map.mp hmem
              have hlt : eff < r0.deliveryIcount := hstrict r0 hr0
              change s.effectiveDeviceCompletionDeadlineTick {} = s.slot.deviceCompletionDeadlineTick at heffEq
              dsimp only [eff] at hlt
              omega
            noPreYieldCompletion := hinv.noPreYieldCompletion
            submittedIdsStrictMono := hinv.submittedIdsStrictMono
            submittedLtNext := hinv.submittedLtNext
            submittedLtBatch := hinv.submittedLtBatch
            unsubmittedStrictMono := hinv.unsubmittedStrictMono
            unsubmittedLtNext := hinv.unsubmittedLtNext }
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        refine
          { slotIcountLeGuest := Nat.le_refl s.guestIcount
            guestLeCeiling := hinv.guestLeCeiling
            vcpuCountPos := hinv.vcpuCountPos
            completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
            syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
            irqTickConsistency := hinv.irqTickConsistency
            irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
            noPrematureAdvance := hinv.noPrematureAdvance
            traceServiceGeRequest := hinv.traceServiceGeRequest
            zeroLatencySettled := hinv.zeroLatencySettled
            zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
            pendingWellFormed := hinv.pendingWellFormed
            deviceIoActiveExact := hinv.deviceIoActiveExact
            noClobber := hinv.noClobber
            slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
            workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
            workerAwaitingHead := hinv.workerAwaitingHead
            dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
            idleWakeLiveness := by
              intro _ _ _ hout hinb hbuf hpend hstrict hslotLeCeil
              dsimp only at hout hinb hbuf hpend hstrict hslotLeCeil
              exfalso
              have hcp : s.plugin.blockCompletedPending = 0 := by
                rw [hinv.completedPendingMatchesBuffered, hbuf]; rfl
              have heffEq : eff = s.slot.deviceCompletionDeadlineTick := by
                dsimp only [eff, State.effectiveDeviceCompletionDeadlineTick]
                rw [hout, hinb, hcp]; rfl
              have hslot := hinv.slotDeadlineMatchesPending hpend
              have hmem := minList_getD_mem (xs := s.coordinator.pending.map (·.deliveryIcount))
                (by intro hm; exact hpend (List.map_eq_nil_iff.mp hm))
              obtain ⟨r0, hr0, hr0eq⟩ := List.mem_map.mp hmem
              have hlt : s.guestIcount < eff := by
                have := hstrict r0 hr0
                omega
              have heffPos : eff ≠ 0 := by omega
              have hadvTrue : (eff != 0 && s.guestIcount < eff &&
                  eff ≤ s.slot.maxAdvanceIcount) = true := by
                simp only [Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq]
                exact ⟨⟨heffPos, hlt⟩, by omega⟩
              rw [hadvTrue] at hadv
              cases hadv
            noPreYieldCompletion := hinv.noPreYieldCompletion
            submittedIdsStrictMono := hinv.submittedIdsStrictMono
            submittedLtNext := hinv.submittedLtNext
            submittedLtBatch := hinv.submittedLtBatch
            unsubmittedStrictMono := hinv.unsubmittedStrictMono
            unsubmittedLtNext := hinv.unsubmittedLtNext }
  | pluginPollBlockDirect =>
    cases hinb : s.inboundRing with
    | nil => simp [AllowedWith, hinb] at hallow
    | cons f rest =>
      simp only [AllowedWith, hinb] at hallow
      rcases hallow with ⟨hub, hdefer⟩
      have hnotPreYield : s.plugin.blockInitialWaitPending.contains f.reqId = false := by
        rcases hdefer with hfalse | hok
        · cases hfalse
        · exact hok
      dsimp only [applyWith]
      rw [hinb]
      refine inv_finishConsumedResponse hinv f rest s.plugin.bufferedCompleted
        s.plugin.blockCompletedPending hub hnotPreYield hinv.completedPendingMatchesBuffered ?_ ?_ ?_
      · exact hinv.noPrematureAdvance f.deliveryIcount (by
          simp only [State.allPendingDeadlines, hinb, List.mem_append, List.mem_map, List.mem_cons]
          exact .inl (.inl (.inr ⟨f, .inl rfl, rfl⟩)))
      · intro x hx
        exact hinv.noPrematureAdvance x.deliveryIcount (by
          simp only [State.allPendingDeadlines, hinb, List.mem_append, List.mem_map, List.mem_cons]
          exact .inl (.inl (.inr ⟨x, .inr hx, rfl⟩)))
      · intro x hx
        exact hinv.noPrematureAdvance x.deliveryIcount (by
          simp only [State.allPendingDeadlines, List.mem_append, List.mem_map]
          exact .inl (.inr ⟨x, hx, rfl⟩))
  | pluginPollBlockOutOfOrderDemux =>
    rcases hallow with ⟨hinbNe, hub⟩
    cases hinb : s.inboundRing with
    | nil => exact absurd hinb hinbNe
    | cons f rest =>
      dsimp only [applyWith]
      rw [hinb]
      refine
        { slotIcountLeGuest := hinv.slotIcountLeGuest
          guestLeCeiling := hinv.guestLeCeiling
          vcpuCountPos := hinv.vcpuCountPos
          completedPendingMatchesBuffered := by
            have := hinv.completedPendingMatchesBuffered
            simp [this]
          syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
          irqTickConsistency := hinv.irqTickConsistency
          irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
          noPrematureAdvance := by
            intro d hd
            change s.guestIcount ≤ d
            rw [mem_allPendingDeadlines_iff] at hd
            rcases hd with ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | hirq
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_unsub hx)
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_outb hx)
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_pend hx)
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_inb (by rw [hinb]; exact List.mem_cons_of_mem f hx))
            · simp only [List.mem_append, List.mem_singleton] at hx
              rcases hx with hxOld | rfl
              · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_buf hxOld)
              · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_inb (by rw [hinb]; exact List.mem_cons_self))
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_irq hirq)
          traceServiceGeRequest := hinv.traceServiceGeRequest
          zeroLatencySettled := hinv.zeroLatencySettled
          zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
          pendingWellFormed := hinv.pendingWellFormed
          deviceIoActiveExact := by
            have hact := hinv.deviceIoActiveExact
            rw [hinb] at hact
            simp only [hasPendingBlockQueues, List.isEmpty_cons, Bool.not_false,
              Bool.or_true, Bool.true_or] at hact ⊢
            cases s.plugin.bufferedCompleted <;> simp [hact]
          noClobber := hinv.noClobber
          slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
          workerPinnedMatchesSlot := hinv.workerPinnedMatchesSlot
          workerAwaitingHead := hinv.workerAwaitingHead
          dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
          idleWakeLiveness := by
            intro _ _ _ _ _ hbuf; cases s.plugin.bufferedCompleted <;> simp at hbuf
          noPreYieldCompletion := hinv.noPreYieldCompletion
          submittedIdsStrictMono := hinv.submittedIdsStrictMono
          submittedLtNext := hinv.submittedLtNext
          submittedLtBatch := hinv.submittedLtBatch
          unsubmittedStrictMono := hinv.unsubmittedStrictMono
          unsubmittedLtNext := hinv.unsubmittedLtNext }
  | pluginPollBlockBuffered =>
    cases hbuf : s.plugin.bufferedCompleted with
    | nil => simp [AllowedWith, hbuf] at hallow
    | cons f rest =>
      simp only [AllowedWith, hbuf] at hallow
      rcases hallow with ⟨hub, hdefer⟩
      have hnotPreYield : s.plugin.blockInitialWaitPending.contains f.reqId = false := by
        rcases hdefer with hfalse | hok
        · cases hfalse
        · exact hok
      dsimp only [applyWith]
      rw [hbuf]
      refine inv_finishConsumedResponse hinv f s.inboundRing rest
        (s.plugin.blockCompletedPending - 1) hub hnotPreYield ?_ ?_ ?_ ?_
      · have := hinv.completedPendingMatchesBuffered
        rw [hbuf] at this
        simp [this]
      · exact hinv.noPrematureAdvance f.deliveryIcount (by
          simp only [State.allPendingDeadlines, hbuf, List.mem_append, List.mem_map, List.mem_cons]
          exact .inl (.inr ⟨f, .inl rfl, rfl⟩))
      · intro x hx
        exact hinv.noPrematureAdvance x.deliveryIcount (by
          simp only [State.allPendingDeadlines, List.mem_append, List.mem_map]
          exact .inl (.inl (.inr ⟨x, hx, rfl⟩)))
      · intro x hx
        exact hinv.noPrematureAdvance x.deliveryIcount (by
          simp only [State.allPendingDeadlines, hbuf, List.mem_append, List.mem_map, List.mem_cons]
          exact .inl (.inr ⟨x, .inr hx, rfl⟩))
  | pluginPollPreYieldAndSubmitFollowup _ _ =>
    cases hinb : s.inboundRing with
    | nil => simp [AllowedWith, hinb] at hallow
    | cons _ _ =>
      simp only [AllowedWith, hinb] at hallow
      cases hallow.2
  | hostDispatchBlockWorker =>
    rcases hallow with ⟨_, houtNe⟩
    cases hout : s.outboundRing with
    | nil => exact absurd hout houtNe
    | cons f rest =>
      have heq : applyWith {} s .hostDispatchBlockWorker =
          { s with blockWorker := .inFlight f.reqId none } := by
        simp [applyWith, hout]
      rw [heq]
      exact
        { slotIcountLeGuest := hinv.slotIcountLeGuest
          guestLeCeiling := hinv.guestLeCeiling
          vcpuCountPos := hinv.vcpuCountPos
          completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
          syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
          irqTickConsistency := hinv.irqTickConsistency
          irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
          noPrematureAdvance := hinv.noPrematureAdvance
          traceServiceGeRequest := hinv.traceServiceGeRequest
          zeroLatencySettled := hinv.zeroLatencySettled
          zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
          pendingWellFormed := hinv.pendingWellFormed
          deviceIoActiveExact := hinv.deviceIoActiveExact
          noClobber := hinv.noClobber
          slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
          workerPinnedMatchesSlot := by intro _ _ h; cases h
          workerAwaitingHead := by
            intro reqId h
            cases h
            exact ⟨f, rest, hout, rfl⟩
          dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
          idleWakeLiveness := hinv.idleWakeLiveness
          noPreYieldCompletion := hinv.noPreYieldCompletion
          submittedIdsStrictMono := hinv.submittedIdsStrictMono
          submittedLtNext := hinv.submittedLtNext
          submittedLtBatch := hinv.submittedLtBatch
          unsubmittedStrictMono := hinv.unsubmittedStrictMono
          unsubmittedLtNext := hinv.unsubmittedLtNext }
  | workerAdmitAndSettle =>
    cases hw : s.blockWorker with
    | idle => simp [AllowedWith, hw] at hallow
    | inFlight reqId pin =>
      cases pin with
      | some _ => simp [AllowedWith, hw] at hallow
      | none =>
        cases hout : s.outboundRing with
        | nil => simp [AllowedWith, hw, hout] at hallow
        | cons f rest =>
          let svc := max s.slot.currentIcount f.requestIcount
          let admitted : PendingCoordReq :=
            { reqId := f.reqId, requestIcount := f.requestIcount, latency := f.latency,
              deliveryIcount := f.requestIcount + f.latency, raisesWakeIrq := f.raisesWakeIrq }
          let allPending := s.coordinator.pending ++ [admitted]
          let due := allPending.filter (fun r => decide (r.deliveryIcount ≤ svc))
          let remaining := allPending.filter (fun r => decide (svc < r.deliveryIcount))
          let newDeadline := (minList (remaining.map (·.deliveryIcount))).getD 0
          let admitEntries : List CoordTraceEntry :=
            [ { reqId := f.reqId, phase := .admit, requestIcount := f.requestIcount,
                serviceIcount := svc, latency := f.latency },
              { reqId := f.reqId, phase := .queue, requestIcount := f.requestIcount,
                serviceIcount := svc, latency := f.latency } ]
          let deliveredFrames := due.map (fun r => InboundFrame.mk r.reqId r.deliveryIcount r.raisesWakeIrq)
          have hstepEq : applyWith {} s .workerAdmitAndSettle =
              { s with
                slot := { s.slot with deviceCompletionDeadlineTick := newDeadline }
                outboundRing := rest
                inboundRing := s.inboundRing ++ deliveredFrames
                blockWorker := .inFlight f.reqId (some newDeadline)
                wakeDoorbellPending :=
                  s.wakeDoorbellPending || (newDeadline != 0) || !deliveredFrames.isEmpty
                coordinator :=
                  { pending := remaining
                    trace := s.coordinator.trace ++ admitEntries ++ settleTraceEntries due svc } } := by
            simp [applyWith, hout, svc, admitted, allPending, due, remaining, newDeadline,
              admitEntries, deliveredFrames]
          rw [hstepEq]
          have hAllPendWf : ∀ r ∈ allPending, r.deliveryIcount = r.requestIcount + r.latency := by
            intro r hr
            simp only [allPending, List.mem_append, List.mem_singleton] at hr
            rcases hr with hold | rfl
            · exact (hinv.pendingWellFormed r hold).2.1
            · rfl
          have hAllPendLe : ∀ r ∈ allPending, s.guestIcount ≤ r.deliveryIcount := by
            intro r hr
            simp only [allPending, List.mem_append, List.mem_singleton] at hr
            rcases hr with hold | rfl
            · exact hinv.noPrematureAdvance r.deliveryIcount (mem_allPendingDeadlines_pend hold)
            · exact hinv.noPrematureAdvance (f.requestIcount + f.latency)
                (mem_allPendingDeadlines_outb (by rw [hout]; exact List.mem_cons_self))
          have hZeroPair :=
            zeroLatency_append_admit_settle (f := f) (svc := svc) (due := due)
              hinv.zeroLatencySettled hinv.zeroLatencyBeforeNextAdmit (by
                intro hlat
                simp only [due, allPending, List.mem_filter, List.mem_append, List.mem_singleton,
                  decide_eq_true_eq]
                refine ⟨.inr (by simp [admitted]), ?_⟩
                simp only [hlat, Nat.add_zero]
                exact Nat.le_max_right _ _)
          have hRemWf : ∀ r ∈ remaining,
              0 < r.latency ∧ r.deliveryIcount = r.requestIcount + r.latency ∧ 0 < r.deliveryIcount := by
            intro r hr
            simp only [remaining, List.mem_filter, decide_eq_true_eq] at hr
            rcases hr with ⟨hrAll, hlt⟩
            simp only [allPending, List.mem_append, List.mem_singleton] at hrAll
            rcases hrAll with hold | rfl
            · exact hinv.pendingWellFormed r hold
            · have hsvcGe : f.requestIcount ≤ svc := Nat.le_max_right _ _
              dsimp only [admitted] at hlt ⊢
              exact ⟨by omega, rfl, by omega⟩
          refine
            { slotIcountLeGuest := hinv.slotIcountLeGuest
              guestLeCeiling := hinv.guestLeCeiling
              vcpuCountPos := hinv.vcpuCountPos
              completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
              syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
              irqTickConsistency := hinv.irqTickConsistency
              irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
              noPrematureAdvance := by
                intro d hd
                change s.guestIcount ≤ d
                rw [mem_allPendingDeadlines_iff] at hd
                rcases hd with ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | hirq
                · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_unsub hx)
                · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_outb (by rw [hout]; exact List.mem_cons_of_mem f hx))
                · simp only [remaining, List.mem_filter] at hx
                  exact hAllPendLe x hx.1
                · simp only [deliveredFrames, List.mem_append, List.mem_map] at hx
                  rcases hx with hold | ⟨r, hr, rfl⟩
                  · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_inb hold)
                  · simp only [due, List.mem_filter] at hr
                    exact hAllPendLe r hr.1
                · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_buf hx)
                · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_irq hirq)
              traceServiceGeRequest := by
                intro e he
                simp only [admitEntries, List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at he
                rcases he with (hold | (rfl | rfl)) | hset
                · exact hinv.traceServiceGeRequest e hold
                · exact Nat.le_max_right _ _
                · exact Nat.le_max_right _ _
                · refine settleTraceEntries_service_ge due svc ?_ e hset
                  intro r hr
                  simp only [due, List.mem_filter, decide_eq_true_eq] at hr
                  have hwf := hAllPendWf r hr.1
                  omega
              zeroLatencySettled := hZeroPair.1
              zeroLatencyBeforeNextAdmit := hZeroPair.2
              pendingWellFormed := hRemWf
              deviceIoActiveExact := by
                have hact : s.slot.deviceIoActive = true := by
                  rw [hinv.deviceIoActiveExact, hout]
                  simp [hasPendingBlockQueues]
                change s.slot.deviceIoActive =
                  hasPendingBlockQueues s.unsubmittedBatch rest remaining
                    (s.inboundRing ++ deliveredFrames) s.plugin.bufferedCompleted
                rw [hact]
                have hdueOrRem : remaining ≠ [] ∨ due ≠ [] := by
                  by_cases hle : admitted.deliveryIcount ≤ svc
                  · right
                    intro hnil
                    have hm : admitted ∈ due := by
                      simp [due, allPending, hle]
                    rw [hnil] at hm; cases hm
                  · left
                    intro hnil
                    have hm : admitted ∈ remaining := by
                      simp only [remaining, allPending, List.mem_filter, List.mem_append,
                        List.mem_singleton, decide_eq_true_eq]
                      exact ⟨.inr trivial, by omega⟩
                    rw [hnil] at hm; cases hm
                rcases hdueOrRem with hrem | hdue
                · cases hr : remaining with
                  | nil => exact absurd hr hrem
                  | cons _ _ => simp [hasPendingBlockQueues]
                · cases hd : due with
                  | nil => exact absurd hd hdue
                  | cons _ _ =>
                    cases s.inboundRing <;> simp [hasPendingBlockQueues, deliveredFrames, hd]
              noClobber := hinv.noClobber
              slotDeadlineMatchesPending := fun _ => rfl
              workerPinnedMatchesSlot := by
                intro r d h
                cases h
                exact ⟨rfl, rfl⟩
              workerAwaitingHead := by intro _ h; cases h
              dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
              idleWakeLiveness := by
                intro _ _ _ _ _ _ hremNe _ _
                right
                have hpos : 0 < newDeadline := by
                  refine minList_getD_pos
                    (by intro hm; exact hremNe (List.map_eq_nil_iff.mp hm)) ?_
                  intro x hx
                  obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
                  exact (hRemWf r hr).2.2
                have hnz : (newDeadline != 0) = true := bne_iff_ne.mpr (by omega)
                change (s.wakeDoorbellPending || (newDeadline != 0) || !deliveredFrames.isEmpty) = true
                simp [hnz]
              noPreYieldCompletion := hinv.noPreYieldCompletion
              submittedIdsStrictMono := hinv.submittedIdsStrictMono
              submittedLtNext := hinv.submittedLtNext
              submittedLtBatch := hinv.submittedLtBatch
              unsubmittedStrictMono := hinv.unsubmittedStrictMono
              unsubmittedLtNext := hinv.unsubmittedLtNext }
  | workerFinishPass =>
    cases hw : s.blockWorker with
    | idle => simp [AllowedWith, hw] at hallow
    | inFlight reqId pin =>
      cases pin with
      | none => simp [AllowedWith, hw] at hallow
      | some d =>
        dsimp only [applyWith]
        rw [hw]
        exact
          { slotIcountLeGuest := hinv.slotIcountLeGuest
            guestLeCeiling := hinv.guestLeCeiling
            vcpuCountPos := hinv.vcpuCountPos
            completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
            syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
            irqTickConsistency := hinv.irqTickConsistency
            irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
            noPrematureAdvance := hinv.noPrematureAdvance
            traceServiceGeRequest := hinv.traceServiceGeRequest
            zeroLatencySettled := hinv.zeroLatencySettled
            zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
            pendingWellFormed := hinv.pendingWellFormed
            deviceIoActiveExact := hinv.deviceIoActiveExact
            noClobber := hinv.noClobber
            slotDeadlineMatchesPending := hinv.slotDeadlineMatchesPending
            workerPinnedMatchesSlot := by intro _ _ h; cases h
            workerAwaitingHead := by intro _ h; cases h
            dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
            idleWakeLiveness := hinv.idleWakeLiveness
            noPreYieldCompletion := hinv.noPreYieldCompletion
            submittedIdsStrictMono := hinv.submittedIdsStrictMono
            submittedLtNext := hinv.submittedLtNext
            submittedLtBatch := hinv.submittedLtBatch
            unsubmittedStrictMono := hinv.unsubmittedStrictMono
            unsubmittedLtNext := hinv.unsubmittedLtNext }
  | hostSettleDuePending =>
    rcases hallow with ⟨hw, hout, hany⟩
    let svc := s.slot.currentIcount
    let due := s.coordinator.pending.filter (fun r => decide (r.deliveryIcount ≤ svc))
    let remaining := s.coordinator.pending.filter (fun r => decide (svc < r.deliveryIcount))
    let deliveredFrames := due.map (fun r => InboundFrame.mk r.reqId r.deliveryIcount r.raisesWakeIrq)
    let newDeadlineOpt := minList (remaining.map (·.deliveryIcount))
    have hstepEq : applyWith {} s .hostSettleDuePending =
        { s with
          slot := { s.slot with deviceCompletionDeadlineTick := newDeadlineOpt.getD 0 }
          inboundRing := s.inboundRing ++ deliveredFrames
          ownerCachedDeadline := newDeadlineOpt
          wakeDoorbellPending := true
          coordinator :=
            { pending := remaining
              trace := s.coordinator.trace ++ settleTraceEntries due svc } } := rfl
    rw [hstepEq]
    have hdueNe : due ≠ [] := by
      obtain ⟨r, hr, hle⟩ := List.any_eq_true.mp hany
      intro hnil
      have hm : r ∈ due := List.mem_filter.mpr ⟨hr, hle⟩
      rw [hnil] at hm; cases hm
    have hZeroPair :=
      zeroLatency_append_no_admit hinv.zeroLatencySettled hinv.zeroLatencyBeforeNextAdmit
        (settleTraceEntries_no_admit due svc)
    refine
      { slotIcountLeGuest := hinv.slotIcountLeGuest
        guestLeCeiling := hinv.guestLeCeiling
        vcpuCountPos := hinv.vcpuCountPos
        completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
        syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
        irqTickConsistency := hinv.irqTickConsistency
        irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
        noPrematureAdvance := by
          intro d hd
          change s.guestIcount ≤ d
          rw [mem_allPendingDeadlines_iff] at hd
          rcases hd with ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | ⟨x, hx, rfl⟩ | hirq
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_unsub hx)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_outb hx)
          · simp only [remaining, List.mem_filter] at hx
            exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_pend hx.1)
          · simp only [deliveredFrames, List.mem_append, List.mem_map] at hx
            rcases hx with hold | ⟨r, hr, rfl⟩
            · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_inb hold)
            · simp only [due, List.mem_filter] at hr
              exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_pend hr.1)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_buf hx)
          · exact hinv.noPrematureAdvance _ (mem_allPendingDeadlines_irq hirq)
        traceServiceGeRequest := by
          intro e he
          simp only [List.mem_append] at he
          rcases he with hold | hset
          · exact hinv.traceServiceGeRequest e hold
          · refine settleTraceEntries_service_ge due svc ?_ e hset
            intro r hr
            simp only [due, List.mem_filter, decide_eq_true_eq] at hr
            have hwf := hinv.pendingWellFormed r hr.1
            omega
        zeroLatencySettled := hZeroPair.1
        zeroLatencyBeforeNextAdmit := hZeroPair.2
        pendingWellFormed := by
          intro r hr
          simp only [remaining, List.mem_filter] at hr
          exact hinv.pendingWellFormed r hr.1
        deviceIoActiveExact := by
          obtain ⟨r, hr, _⟩ := List.any_eq_true.mp hany
          have hpendNe : s.coordinator.pending ≠ [] := by intro h; rw [h] at hr; cases hr
          have hact : s.slot.deviceIoActive = true := by
            rw [hinv.deviceIoActiveExact]
            cases hp : s.coordinator.pending with
            | nil => exact absurd hp hpendNe
            | cons _ _ => simp [hasPendingBlockQueues]
          change s.slot.deviceIoActive =
            hasPendingBlockQueues s.unsubmittedBatch s.outboundRing remaining
              (s.inboundRing ++ deliveredFrames) s.plugin.bufferedCompleted
          rw [hact]
          cases hd : due with
          | nil => exact absurd hd hdueNe
          | cons _ _ =>
            cases s.inboundRing <;> simp [hasPendingBlockQueues, deliveredFrames, hd]
        noClobber := hinv.noClobber
        slotDeadlineMatchesPending := fun _ => rfl
        workerPinnedMatchesSlot := by intro _ _ h; rw [hw] at h; cases h
        workerAwaitingHead := by intro _ h; rw [hw] at h; cases h
        dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
        idleWakeLiveness := fun _ _ _ _ _ _ _ _ _ => .inr rfl
        noPreYieldCompletion := hinv.noPreYieldCompletion
        submittedIdsStrictMono := hinv.submittedIdsStrictMono
        submittedLtNext := hinv.submittedLtNext
        submittedLtBatch := hinv.submittedLtBatch
        unsubmittedStrictMono := hinv.unsubmittedStrictMono
        unsubmittedLtNext := hinv.unsubmittedLtNext }
  | hostOwnerReconcileDeadline =>
    have hw : s.blockWorker = .idle := by
      rcases hallow with hfalse | hidle
      · cases hfalse
      · exact hidle
    let deadlineOpt := minList (s.coordinator.pending.map (·.deliveryIcount))
    have hstepEq : applyWith {} s .hostOwnerReconcileDeadline =
        { s with
          slot := { s.slot with deviceCompletionDeadlineTick := deadlineOpt.getD 0 }
          ownerCachedDeadline := deadlineOpt } := by
      simp [applyWith, hw, deadlineOpt]
    rw [hstepEq]
    exact
      { slotIcountLeGuest := hinv.slotIcountLeGuest
        guestLeCeiling := hinv.guestLeCeiling
        vcpuCountPos := hinv.vcpuCountPos
        completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
        syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
        irqTickConsistency := hinv.irqTickConsistency
        irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
        noPrematureAdvance := hinv.noPrematureAdvance
        traceServiceGeRequest := hinv.traceServiceGeRequest
        zeroLatencySettled := hinv.zeroLatencySettled
        zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
        pendingWellFormed := hinv.pendingWellFormed
        deviceIoActiveExact := hinv.deviceIoActiveExact
        noClobber := hinv.noClobber
        slotDeadlineMatchesPending := fun _ => rfl
        workerPinnedMatchesSlot := by intro _ _ h; rw [hw] at h; cases h
        workerAwaitingHead := by intro _ h; rw [hw] at h; cases h
        dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
        idleWakeLiveness := by
          intro hall hirq hub hout hinb hbuf hpend hstrict hle
          dsimp only [deadlineOpt] at hpend hle
          have hslot := hinv.slotDeadlineMatchesPending hpend
          exact hinv.idleWakeLiveness hall hirq hub hout hinb hbuf hpend hstrict (by omega)
        noPreYieldCompletion := hinv.noPreYieldCompletion
        submittedIdsStrictMono := hinv.submittedIdsStrictMono
        submittedLtNext := hinv.submittedLtNext
        submittedLtBatch := hinv.submittedLtBatch
        unsubmittedStrictMono := hinv.unsubmittedStrictMono
        unsubmittedLtNext := hinv.unsubmittedLtNext }
  | hostNinepWriteDeadline ninepDeadline =>
    rcases hallow with ⟨hninep, hguard⟩
    have hw : s.blockWorker = .idle := by
      rcases hguard with hfalse | hidle
      · cases hfalse
      · exact hidle
    let blockDeadline := (minList (s.coordinator.pending.map (·.deliveryIcount))).getD 0
    have hstepEq : applyWith {} s (.hostNinepWriteDeadline ninepDeadline) =
        { s with
          slot := { s.slot with deviceCompletionDeadlineTick := minNonZero blockDeadline ninepDeadline } } := by
      simp [applyWith, hw, blockDeadline]
    rw [hstepEq]
    have hSlotEq : s.coordinator.pending ≠ [] →
        minNonZero blockDeadline ninepDeadline = blockDeadline := by
      intro hpend
      have hpos : 0 < blockDeadline := by
        refine minList_getD_pos (by intro hm; exact hpend (List.map_eq_nil_iff.mp hm)) ?_
        intro x hx
        obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hx
        exact (hinv.pendingWellFormed r hr).2.2
      refine minNonZero_eq_left_of_le hpos ?_
      rcases hninep with rfl | hall
      · exact .inl rfl
      · right
        have hmem := minList_getD_mem (xs := s.coordinator.pending.map (·.deliveryIcount))
          (by intro hm; exact hpend (List.map_eq_nil_iff.mp hm))
        obtain ⟨r, hr, hreq⟩ := List.mem_map.mp hmem
        have hle := hall r hr
        change blockDeadline ≤ ninepDeadline
        omega
    exact
      { slotIcountLeGuest := hinv.slotIcountLeGuest
        guestLeCeiling := hinv.guestLeCeiling
        vcpuCountPos := hinv.vcpuCountPos
        completedPendingMatchesBuffered := hinv.completedPendingMatchesBuffered
        syncWaitEqInitialWait := hinv.syncWaitEqInitialWait
        irqTickConsistency := hinv.irqTickConsistency
        irqImpliesDispatchableWhenHalted := hinv.irqImpliesDispatchableWhenHalted
        noPrematureAdvance := hinv.noPrematureAdvance
        traceServiceGeRequest := hinv.traceServiceGeRequest
        zeroLatencySettled := hinv.zeroLatencySettled
        zeroLatencyBeforeNextAdmit := hinv.zeroLatencyBeforeNextAdmit
        pendingWellFormed := hinv.pendingWellFormed
        deviceIoActiveExact := hinv.deviceIoActiveExact
        noClobber := hinv.noClobber
        slotDeadlineMatchesPending := hSlotEq
        workerPinnedMatchesSlot := by intro _ _ h; rw [hw] at h; cases h
        workerAwaitingHead := by intro _ h; rw [hw] at h; cases h
        dispatchableClearsIdleEdge := hinv.dispatchableClearsIdleEdge
        idleWakeLiveness := by
          intro hall hirq hub hout hinb hbuf hpend hstrict hle
          dsimp only at hpend hle
          have hslot := hinv.slotDeadlineMatchesPending hpend
          have heq := hSlotEq hpend
          exact hinv.idleWakeLiveness hall hirq hub hout hinb hbuf hpend hstrict (by omega)
        noPreYieldCompletion := hinv.noPreYieldCompletion
        submittedIdsStrictMono := hinv.submittedIdsStrictMono
        submittedLtNext := hinv.submittedLtNext
        submittedLtBatch := hinv.submittedLtBatch
        unsubmittedStrictMono := hinv.unsubmittedStrictMono
        unsubmittedLtNext := hinv.unsubmittedLtNext }

/-- Every state reachable from `State.initWith n` satisfies `Inv`. -/
theorem Inv.reachWith {n : Nat} {s : State} (r : Star BlockRendezvous.step (State.initWith n) s) :
    Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.initWith n)

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star BlockRendezvous.step State.init s) : Inv s :=
  Inv.reachWith r

/-! ## Safety, causality, no-clobber, and progress theorems -/

/-- **Causality (1)**: every admitted, queued, resolved, or delivered block
request in the coordinator trace uses `serviceIcount ≥ requestIcount`, even
when `NodeSlot.currentIcount` lagged behind `requestIcount`. -/
theorem causality_serviceIcount_ge_requestIcount {n : Nat} {s : State}
    (r : Star step (State.initWith n) s) :
    ∀ e ∈ s.coordinator.trace, e.requestIcount ≤ e.serviceIcount :=
  (Inv.reachWith r).traceServiceGeRequest

/-- **Causality (2)**: every zero-latency block request (`latency = 0`) settles
its `resolve` and `deliver` phases strictly before any subsequent request's
`admit` phase (including at the same `requestIcount`). -/
theorem causality_zeroLatency_settled_before_next_admit {n : Nat} {s : State}
    (r : Star step (State.initWith n) s) :
    ZeroLatencyBeforeNextAdmit s.coordinator.trace :=
  (Inv.reachWith r).zeroLatencyBeforeNextAdmit

/-- **No premature virtual-time advance (1)**: `guestIcount` never advances
past any pending deadline across batch submissions, outbound frames, admitted
requests, inbound frames, buffered completions, or un-dispatched IRQs. -/
theorem no_premature_virtual_time_advance {n : Nat} {s : State}
    (r : Star step (State.initWith n) s) :
    ∀ d ∈ s.allPendingDeadlines, s.guestIcount ≤ d :=
  (Inv.reachWith r).noPrematureAdvance

/-- **No premature virtual-time advance (2)**: `guestIcount ≤ min(pendingDeadlines)`. -/
theorem no_premature_advance_min_deadline {n : Nat} {s : State}
    (r : Star step (State.initWith n) s) {d : Nat}
    (hmin : s.minPendingDeadline = some d) :
    s.guestIcount ≤ d :=
  le_minList hmin (no_premature_virtual_time_advance r)

/-- **Effective deadline freeze**: `effectiveDeviceCompletionDeadlineTick`
returns `0` whenever `outboundRing`, `inboundRing`, or `blockCompletedPending`
is non-empty. -/
theorem effective_deadline_frozen_while_rings_or_buffered_active (s : State)
    (h : s.outboundRing ≠ [] ∨ s.inboundRing ≠ [] ∨ s.plugin.blockCompletedPending ≠ 0) :
    s.effectiveDeviceCompletionDeadlineTick {} = 0 := by
  unfold State.effectiveDeviceCompletionDeadlineTick
  rcases h with hout | hinb | hcp
  · cases ho : s.outboundRing with
    | nil => exact absurd ho hout
    | cons _ _ => rfl
  · cases ho : s.outboundRing with
    | cons _ _ => rfl
    | nil =>
      cases hi : s.inboundRing with
      | nil => exact absurd hi hinb
      | cons _ _ => rfl
  · cases ho : s.outboundRing with
    | cons _ _ => rfl
    | nil =>
      cases hi : s.inboundRing with
      | cons _ _ => rfl
      | nil =>
        have hnz : (s.plugin.blockCompletedPending != 0) = true := bne_iff_ne.mpr hcp
        simp [hnz]

/-- **No stale worker-deadline clobber (1)**: no reachable state ever observes
a stale owner or sibling 9p clobber, and while `blockWorker` has pinned `d`,
`NodeSlot.deviceCompletionDeadlineTick` remains `d`. -/
theorem no_stale_worker_deadline_clobber {n : Nat} {s : State}
    (r : Star step (State.initWith n) s) :
    s.clobberObserved = false ∧
      ∀ reqId d, s.blockWorker = .inFlight reqId (some d) →
        s.slot.deviceCompletionDeadlineTick = d := by
  have hinv := Inv.reachWith r
  exact ⟨hinv.noClobber, fun reqId d hw => (hinv.workerPinnedMatchesSlot reqId d hw).1⟩

/-- **No stale worker-deadline clobber (2)**: while `blockWorker` is `inFlight`,
neither `hostOwnerReconcileDeadline` nor `hostNinepWriteDeadline` is permitted. -/
theorem worker_inFlight_forbids_owner_and_ninep_writes (s : State) (reqId : Nat)
    (pin : Option Nat) (hw : s.blockWorker = .inFlight reqId pin) (ninepDeadline : Nat) :
    ¬ Allowed s .hostOwnerReconcileDeadline ∧
      ¬ Allowed s (.hostNinepWriteDeadline ninepDeadline) := by
  constructor
  · intro h
    simp only [Allowed, AllowedWith, hw] at h
    rcases h with h1 | h2
    · cases h1
    · cases h2
  · intro h
    simp only [Allowed, AllowedWith, hw] at h
    rcases h.2 with h1 | h2
    · cases h1
    · cases h2

/-- **Dispatchable clears idle edge**: whenever halted vCPUs are marked
dispatchable, `allHaltedIdleHandled` is `false`. -/
theorem dispatchable_clears_idle_edge {n : Nat} {s : State}
    (r : Star step (State.initWith n) s) (hdisp : s.plugin.dispatchableVcpus ≠ []) :
    s.plugin.allHaltedIdleHandled = false :=
  (Inv.reachWith r).dispatchableClearsIdleEdge hdisp

/-- **No pre-yield `block_poll` completion**: no reachable state ever completes a
request while `reqId ∈ plugin.blockInitialWaitPending`, and every poll event
for such a request is forbidden until `pluginOnBlockWaitInitial` runs. -/
theorem no_preYield_blockPoll_completion {n : Nat} {s : State}
    (r : Star step (State.initWith n) s) :
    s.preYieldCompletionObserved = false ∧
      (∀ f rest, s.inboundRing = f :: rest →
        s.plugin.blockInitialWaitPending.contains f.reqId = true →
        ¬ Allowed s .pluginPollBlockDirect ∧
        ∀ lat irq, ¬ Allowed s (.pluginPollPreYieldAndSubmitFollowup lat irq)) ∧
      (∀ f rest, s.plugin.bufferedCompleted = f :: rest →
        s.plugin.blockInitialWaitPending.contains f.reqId = true →
        ¬ Allowed s .pluginPollBlockBuffered) := by
  have hinv := Inv.reachWith r
  refine ⟨hinv.noPreYieldCompletion, ?_, ?_⟩
  · intro f rest hinb hpend
    constructor
    · intro h
      simp only [Allowed, AllowedWith, hinb, hpend] at h
      rcases h.2 with h1 | h2
      · cases h1
      · cases h2
    · intro lat irq h
      simp only [Allowed, AllowedWith, hinb] at h
      cases h.2
  · intro f rest hbuf hpend h
    simp only [Allowed, AllowedWith, hbuf, hpend] at h
    rcases h.2 with h1 | h2
    · cases h1
    · cases h2

/-- **Deterministic batch submission order**: outbound ring submissions always
occur in strictly ascending `reqId` order, ruling out host-latency-dependent
reordering of multi-chunk follow-up chunks ahead of sibling batch requests. -/
theorem batch_submission_order_strictly_monotonic {n : Nat} {s : State}
    (r : Star step (State.initWith n) s) :
    List.Pairwise (· < ·) s.submittedReqIds :=
  (Inv.reachWith r).submittedIdsStrictMono

/-- Predicate capturing active block I/O work or an un-dispatched completion IRQ. -/
def HasActiveBlockWork (s : State) : Prop :=
  s.unsubmittedBatch ≠ [] ∨
    s.outboundRing ≠ [] ∨
    s.blockWorker ≠ .idle ∨
    s.coordinator.pending ≠ [] ∨
    s.inboundRing ≠ [] ∨
    s.plugin.bufferedCompleted ≠ [] ∨
    s.plugin.pendingCompletionIrq = true

/-- Internal protocol progress events (excluding external batch creation,
scheduler ceiling raises, and no-op owner/9p reconciliations). -/
def IsInternalProgressEvent : Event → Bool
  | .guestStep _ => true
  | .pluginPublishCurrentIcount => true
  | .rrOnVcpuIdle => true
  | .rrDispatchCompletionIrq => true
  | .pluginSubmitBlock => true
  | .pluginOnBlockWaitInitial _ => true
  | .pluginOnBlockWaitWake _ => true
  | .pluginPollBlockDirect => true
  | .pluginPollBlockBuffered => true
  | .hostDispatchBlockWorker => true
  | .workerAdmitAndSettle => true
  | .workerFinishPass => true
  | .hostSettleDuePending => true
  | _ => false

/-- **Progress / deadlock freedom**: from any reachable state with active block
I/O or a pending completion IRQ whose next deadline lies within the published
scheduler ceiling, there exists an enabled internal protocol progress step. -/
theorem progress_step_exists {n : Nat} {s : State}
    (r : Star step (State.initWith n) s)
    (hwork : HasActiveBlockWork s)
    (hceil : s.slot.deviceCompletionDeadlineTick ≤ s.slot.maxAdvanceIcount) :
    ∃ e, IsInternalProgressEvent e = true ∧ Allowed s e := by
  have hinv := Inv.reachWith r
  by_cases hub : s.unsubmittedBatch ≠ []
  · exact ⟨.pluginSubmitBlock, rfl, hub⟩
  · have hubNil : s.unsubmittedBatch = [] := Classical.byContradiction hub
    by_cases hirq : s.plugin.pendingCompletionIrq = true
    · exact ⟨.rrDispatchCompletionIrq, rfl, ⟨hirq, hubNil⟩⟩
    · have hirqFalse : s.plugin.pendingCompletionIrq = false := by
        cases h : s.plugin.pendingCompletionIrq with
        | false => rfl
        | true => exact absurd h hirq
      cases hsw : s.synchronousWaitEligible with
      | cons reqId _ =>
        exact ⟨.pluginOnBlockWaitInitial reqId, rfl, by simp [Allowed, AllowedWith, hsw]⟩
      | nil =>
        have hinitNil : s.plugin.blockInitialWaitPending = [] := by
          rw [← hinv.syncWaitEqInitialWait, hsw]
        cases hinb : s.inboundRing with
        | cons f rest =>
          exact ⟨.pluginPollBlockDirect, rfl, by simp [Allowed, AllowedWith, hinb, hubNil, hinitNil]⟩
        | nil =>
          cases hbuf : s.plugin.bufferedCompleted with
          | cons f rest =>
            exact ⟨.pluginPollBlockBuffered, rfl, by simp [Allowed, AllowedWith, hbuf, hubNil, hinitNil]⟩
          | nil =>
            cases hw : s.blockWorker with
            | inFlight reqId pin =>
              cases pin with
              | some d =>
                exact ⟨.workerFinishPass, rfl, by simp [Allowed, AllowedWith, hw]⟩
              | none =>
                obtain ⟨f, rest, hout, hreq⟩ := hinv.workerAwaitingHead reqId hw
                exact ⟨.workerAdmitAndSettle, rfl, by simp [Allowed, AllowedWith, hw, hout, hreq]⟩
            | idle =>
              by_cases hout : s.outboundRing ≠ []
              · exact ⟨.hostDispatchBlockWorker, rfl, ⟨hw, hout⟩⟩
              · have houtNil : s.outboundRing = [] := Classical.byContradiction hout
                have hpend : s.coordinator.pending ≠ [] := by
                  rcases hwork with h1 | h2 | h3 | h4 | h5 | h6 | h7
                  · exact absurd hubNil h1
                  · exact absurd houtNil h2
                  · exact absurd hw h3
                  · exact h4
                  · exact absurd hinb h5
                  · exact absurd hbuf h6
                  · exact absurd h7 hirq
                by_cases hpub : s.slot.currentIcount < s.guestIcount
                · exact ⟨.pluginPublishCurrentIcount, rfl, hpub⟩
                · have hcurEq : s.slot.currentIcount = s.guestIcount := by
                    have := hinv.slotIcountLeGuest; omega
                  by_cases hdue : s.coordinator.pending.any
                      (fun r => decide (r.deliveryIcount ≤ s.slot.currentIcount)) = true
                  · exact ⟨.hostSettleDuePending, rfl, ⟨hw, houtNil, hdue⟩⟩
                  · have hstrict : ∀ r ∈ s.coordinator.pending, s.guestIcount < r.deliveryIcount := by
                      intro r hr
                      by_cases hlt : s.guestIcount < r.deliveryIcount
                      · exact hlt
                      · exfalso
                        have hleCur : r.deliveryIcount ≤ s.slot.currentIcount := by omega
                        have hany : s.coordinator.pending.any
                            (fun x => decide (x.deliveryIcount ≤ s.slot.currentIcount)) = true :=
                          List.any_eq_true.mpr ⟨r, hr, decide_eq_true hleCur⟩
                        exact hdue hany
                    have hcp : s.plugin.blockCompletedPending = 0 := by
                      rw [hinv.completedPendingMatchesBuffered, hbuf]; rfl
                    have hslotEq := hinv.slotDeadlineMatchesPending hpend
                    have heffEq : s.effectiveDeviceCompletionDeadlineTick {} =
                        s.slot.deviceCompletionDeadlineTick := by
                      simp [State.effectiveDeviceCompletionDeadlineTick, houtNil, hinb, hcp]
                    have hmem := minList_getD_mem (xs := s.coordinator.pending.map (·.deliveryIcount))
                      (by intro hm; exact hpend (List.map_eq_nil_iff.mp hm))
                    obtain ⟨r0, hr0, hr0eq⟩ := List.mem_map.mp hmem
                    have hltSlot : s.guestIcount < s.slot.deviceCompletionDeadlineTick := by
                      have := hstrict r0 hr0; omega
                    cases hall : s.plugin.allHalted with
                    | false =>
                      let delta := s.slot.deviceCompletionDeadlineTick - s.guestIcount
                      refine ⟨.guestStep delta, rfl, ?_⟩
                      simp only [Allowed, AllowedWith, delta]
                      refine ⟨by omega, hall, hubNil, hirqFalse, by omega, ?_⟩
                      intro _
                      rw [heffEq]
                      exact ⟨by omega, by omega⟩
                    | true =>
                      have hlive := hinv.idleWakeLiveness hall hirqFalse hubNil houtNil hinb
                        hbuf hpend hstrict hceil
                      rcases hlive with hEdgeFalse | hDoorbell
                      · exact ⟨.rrOnVcpuIdle, rfl, ⟨hall, hubNil, hirqFalse, .inr hEdgeFalse⟩⟩
                      · exact ⟨.pluginOnBlockWaitWake 0, rfl, ⟨hubNil, hsw, hDoorbell⟩⟩

/-! ## Pipelined scenarios and negative bug counterexamples -/

/-- Executable Boolean trace validator: returns `true` iff every event in `events`
passes `checkWith rules` from `s`. -/
private def replayOk (rules : Rules) (s : State) : List Event → Bool
  | [] => true
  | e :: rest =>
    match checkWith rules s e with
    | .ok () => replayOk rules (applyWith rules s e) rest
    | .error _ => false

/-- Every trace validated by `replayOk` forms a valid `Star (stepWith rules)` run. -/
private theorem replayOk_reaches (rules : Rules) (s : State) (events : List Event)
    (hok : replayOk rules s events = true) :
    Star (stepWith rules) s (run (applyWith rules) s events) := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [replayOk] at hok
    cases h : checkWith rules s e with
    | error _ => rw [h] at hok; cases hok
    | ok _ =>
      rw [h] at hok
      exact Star.head ⟨e, checkWith_sound rules s e h, rfl⟩ (ih _ hok)

/-- **Positive scenario 1 (pipelined zero-latency `L = 0` with stale `NodeSlot` snapshot)**:
Two zero-latency requests submitted at `guestIcount = 2` while `slot.currentIcount = 1`
settle in strict `Admit(1), Queue(1), Resolve(1), Deliver(1), Admit(2), Queue(2), Resolve(2), Deliver(2)`
order with `serviceIcount = 2 ≥ 2`. -/
theorem scenario_pipelined_zero_latency_stale_snapshot :
    ∃ s, Star step State.init s ∧
      s.coordinator.trace.map (fun e => (e.reqId, e.phase, e.serviceIcount)) =
        [ (1, .admit, 2), (1, .queue, 2), (1, .resolve, 2), (1, .deliver, 2),
          (2, .admit, 2), (2, .queue, 2), (2, .resolve, 2), (2, .deliver, 2) ] := by
  let events : List Event :=
    [ .hostPublishCeiling 10,
      .guestStep 1,
      .pluginPublishCurrentIcount,
      .guestStep 1,
      .beginBlockSubmitBatch [(0, true), (0, true)],
      .pluginSubmitBlock,
      .pluginSubmitBlock,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .workerFinishPass,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .workerFinishPass ]
  exact ⟨run (applyWith {}) State.init events,
    replayOk_reaches {} State.init events rfl, rfl⟩

/-- Intermediate state after submitting two pipelined requests (`D1 = 3` with
`raisesWakeIrq = irq1`, `D2 = 6` with `raisesWakeIrq = true`) at `guestIcount = 1`
and halting vCPU 0. -/
private def pipelinedSubmittedState (irq1 : Bool) : State where
  guestIcount := 1
  slot :=
    { currentIcount := 1
      maxAdvanceIcount := 10
      deviceIoActive := true
      deviceCompletionDeadlineTick := 0 }
  unsubmittedBatch := []
  synchronousWaitEligible := []
  outboundRing := [⟨1, 1, 2, irq1⟩, ⟨2, 1, 5, true⟩]
  inboundRing := []
  blockWorker := .idle
  ownerCachedDeadline := none
  wakeDoorbellPending := false
  coordinator := { pending := [], trace := [] }
  plugin :=
    { vcpuCount := 1
      blockCompletedPending := 0
      bufferedCompleted := []
      blockInitialWaitPending := []
      haltedVcpus := [0]
      dispatchableVcpus := []
      allHaltedIdleHandled := false
      pendingCompletionIrq := false
      pendingCompletionIrqTick := none }
  nextReqId := 3
  clobberObserved := false
  submittedReqIds := [1, 2]
  preYieldCompletionObserved := false

/-- Intermediate state after both requests are admitted, RR advances to `D1 = 3`,
and the host delivers Request 1 (`D1 = 3`) onto `inboundRing` while updating
`NodeSlot.deviceCompletionDeadlineTick` to `D2 = 6`. -/
private def pipelinedSettledFirstState (irq1 : Bool) : State where
  guestIcount := 3
  slot :=
    { currentIcount := 3
      maxAdvanceIcount := 10
      deviceIoActive := true
      deviceCompletionDeadlineTick := 6 }
  unsubmittedBatch := []
  synchronousWaitEligible := []
  outboundRing := []
  inboundRing := [⟨1, 3, irq1⟩]
  blockWorker := .idle
  ownerCachedDeadline := some 6
  wakeDoorbellPending := true
  coordinator :=
    { pending := [⟨2, 1, 5, 6, true⟩]
      trace :=
        [ ⟨1, .admit, 1, 1, 2⟩, ⟨1, .queue, 1, 1, 2⟩,
          ⟨2, .admit, 1, 1, 5⟩, ⟨2, .queue, 1, 1, 5⟩,
          ⟨1, .resolve, 1, 3, 2⟩, ⟨1, .deliver, 1, 3, 2⟩ ] }
  plugin :=
    { vcpuCount := 1
      blockCompletedPending := 0
      bufferedCompleted := []
      blockInitialWaitPending := []
      haltedVcpus := [0]
      dispatchableVcpus := []
      allHaltedIdleHandled := true
      pendingCompletionIrq := false
      pendingCompletionIrqTick := none }
  nextReqId := 3
  clobberObserved := false
  submittedReqIds := [1, 2]
  preYieldCompletionObserved := false

private theorem reach_pipelinedSettledFirst (rules : Rules) (irq1 : Bool)
    (h1 : replayOk rules State.init
      [ .hostPublishCeiling 10, .guestStep 1, .pluginPublishCurrentIcount,
        .beginBlockSubmitBatch [(2, irq1), (5, true)],
        .pluginSubmitBlock, .pluginOnBlockWaitInitial 1,
        .pluginSubmitBlock, .pluginOnBlockWaitInitial 2,
        .vcpuHalt 0 ] = true)
    (heq1 : run (applyWith rules) State.init
      [ .hostPublishCeiling 10, .guestStep 1, .pluginPublishCurrentIcount,
        .beginBlockSubmitBatch [(2, irq1), (5, true)],
        .pluginSubmitBlock, .pluginOnBlockWaitInitial 1,
        .pluginSubmitBlock, .pluginOnBlockWaitInitial 2,
        .vcpuHalt 0 ] = pipelinedSubmittedState irq1)
    (h2 : replayOk rules (pipelinedSubmittedState irq1)
      [ .hostDispatchBlockWorker, .workerAdmitAndSettle, .workerFinishPass,
        .hostDispatchBlockWorker, .workerAdmitAndSettle, .workerFinishPass,
        .rrOnVcpuIdle, .hostSettleDuePending ] = true)
    (heq2 : run (applyWith rules) (pipelinedSubmittedState irq1)
      [ .hostDispatchBlockWorker, .workerAdmitAndSettle, .workerFinishPass,
        .hostDispatchBlockWorker, .workerAdmitAndSettle, .workerFinishPass,
        .rrOnVcpuIdle, .hostSettleDuePending ] = pipelinedSettledFirstState irq1) :
    Star (stepWith rules) State.init (pipelinedSettledFirstState irq1) := by
  have r1 := heq1 ▸ replayOk_reaches rules State.init _ h1
  have r2 := heq2 ▸ replayOk_reaches rules (pipelinedSubmittedState irq1) _ h2
  exact r1.trans r2

/-- **Positive scenario 2 (pipelined `D1 < D2` with out-of-order demux and multi-chunk transfer)**:
Request 1 (`D1 = 3`, `raisesWakeIrq = false`, intermediate chunk) and Request 2
(`D2 = 6`, `raisesWakeIrq = true`, final chunk) run with all vCPUs halted,
out-of-order demux of Request 1 into `bufferedCompleted`, and clean RR wake-edge
reset to advance to `D2 = 6` and wake the guest on Request 2's IRQ. -/
theorem scenario_pipelined_D1_lt_D2_multichunk :
    ∃ s, Star step State.init s ∧
      s.guestIcount = 6 ∧
      s.coordinator.pending = [] ∧
      s.inboundRing = [] ∧
      s.plugin.bufferedCompleted = [] ∧
      s.slot.deviceIoActive = false ∧
      s.plugin.haltedVcpus = [] := by
  have rPre : Star step State.init (pipelinedSettledFirstState false) :=
    reach_pipelinedSettledFirst {} false rfl rfl rfl rfl
  let tail : List Event :=
    [ .pluginPollBlockOutOfOrderDemux,
      .pluginPollBlockBuffered,
      .pluginOnBlockWaitWake 2,
      .rrOnVcpuIdle,
      .hostSettleDuePending,
      .pluginPollBlockDirect,
      .rrDispatchCompletionIrq ]
  have rTail := replayOk_reaches {} (pipelinedSettledFirstState false) tail rfl
  exact ⟨run (applyWith {}) (pipelinedSettledFirstState false) tail,
    rPre.trans rTail, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- **Positive scenario 3 (3 concurrent pipelined requests combining `L = 0` stale
snapshot, `D2 < D3`, and multi-chunk wake)**:
Three requests `[(L = 0, irq = false), (L = 2, irq = false), (L = 5, irq = true)]`
submitted at `guestIcount = 1` while `slot.currentIcount = 0` settle Request 1
immediately at `serviceIcount = 1` before Request 2 is admitted, then complete
both Request 2 (`D2 = 3`) and Request 3 (`D3 = 6`) cleanly. -/
theorem scenario_three_pipelined_requests_zero_latency_and_multichunk :
    ∃ s, Star step State.init s ∧
      s.coordinator.trace.map (fun e => (e.reqId, e.phase, e.serviceIcount)) =
        [ (1, .admit, 1), (1, .queue, 1), (1, .resolve, 1), (1, .deliver, 1),
          (2, .admit, 1), (2, .queue, 1),
          (3, .admit, 1), (3, .queue, 1) ] ∧
      s.slot.deviceCompletionDeadlineTick = 3 ∧
      s.inboundRing = [⟨1, 1, false⟩] := by
  let events1 : List Event :=
    [ .hostPublishCeiling 10,
      .guestStep 1,
      .beginBlockSubmitBatch [(0, false), (2, false), (5, true)],
      .pluginSubmitBlock,
      .pluginSubmitBlock,
      .pluginSubmitBlock,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .workerFinishPass ]
  let mid : State :=
    { guestIcount := 1
      slot :=
        { currentIcount := 0
          maxAdvanceIcount := 10
          deviceIoActive := true
          deviceCompletionDeadlineTick := 0 }
      unsubmittedBatch := []
      synchronousWaitEligible := [3, 2, 1]
      outboundRing := [⟨2, 1, 2, false⟩, ⟨3, 1, 5, true⟩]
      inboundRing := [⟨1, 1, false⟩]
      blockWorker := .idle
      ownerCachedDeadline := none
      wakeDoorbellPending := true
      coordinator :=
        { pending := []
          trace :=
            [ ⟨1, .admit, 1, 1, 0⟩, ⟨1, .queue, 1, 1, 0⟩,
              ⟨1, .resolve, 1, 1, 0⟩, ⟨1, .deliver, 1, 1, 0⟩ ] }
      plugin :=
        { vcpuCount := 1
          blockCompletedPending := 0
          bufferedCompleted := []
          blockInitialWaitPending := [3, 2, 1]
          haltedVcpus := []
          dispatchableVcpus := []
          allHaltedIdleHandled := false
          pendingCompletionIrq := false
          pendingCompletionIrqTick := none }
      nextReqId := 4
      clobberObserved := false
      submittedReqIds := [1, 2, 3]
      preYieldCompletionObserved := false }
  let events2 : List Event :=
    [ .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .workerFinishPass,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .workerFinishPass ]
  have r1 : Star step State.init mid := by
    have heq : run (applyWith {}) State.init events1 = mid := rfl
    exact heq ▸ replayOk_reaches {} State.init events1 rfl
  have r2 := replayOk_reaches {} mid events2 rfl
  exact ⟨run (applyWith {}) mid events2, r1.trans r2, rfl, rfl, rfl⟩

/-- **Negative counterexample 1 (`staleSnapshotRules`)**:
Without clamping `serviceIcount` up to `req.requestIcount`, a stale `NodeSlot`
snapshot (`slot.currentIcount = 1 < 2 = requestIcount`) skips zero-latency
`resolve`/`deliver` for Request 1 and admits Request 2 first, violating both
`serviceIcount ≥ requestIcount` and `ZeroLatencyBeforeNextAdmit`. -/
theorem staleSnapshot_violates_causality :
    ∃ s, Star (stepWith staleSnapshotRules) State.init s ∧
      (∃ e ∈ s.coordinator.trace, e.serviceIcount < e.requestIcount) ∧
      ¬ ZeroLatencyBeforeNextAdmit s.coordinator.trace := by
  let events : List Event :=
    [ .hostPublishCeiling 10,
      .guestStep 1,
      .pluginPublishCurrentIcount,
      .guestStep 1,
      .beginBlockSubmitBatch [(0, true), (0, true)],
      .pluginSubmitBlock,
      .pluginSubmitBlock,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .workerFinishPass,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .workerFinishPass ]
  refine ⟨run (applyWith staleSnapshotRules) State.init events,
    replayOk_reaches staleSnapshotRules State.init events rfl, ?_, ?_⟩
  · exact ⟨{ reqId := 1, phase := .admit, requestIcount := 2, serviceIcount := 1, latency := 0 },
      by decide, by decide⟩
  · intro hbefore
    have htrace : (run (applyWith staleSnapshotRules) State.init events).coordinator.trace =
        [ { reqId := 1, phase := .admit, requestIcount := 2, serviceIcount := 1, latency := 0 },
          { reqId := 1, phase := .queue, requestIcount := 2, serviceIcount := 1, latency := 0 },
          { reqId := 2, phase := .admit, requestIcount := 2, serviceIcount := 1, latency := 0 },
          { reqId := 2, phase := .queue, requestIcount := 2, serviceIcount := 1, latency := 0 } ] := rfl
    rw [htrace] at hbefore
    obtain ⟨k1, k2, _, _, h1, h2, h3, _, _, _, _⟩ :=
      hbefore 0 2 (by decide) (by decide) (by decide) rfl rfl rfl
    omega

/-- **Negative counterexample 2 (`ignoreInboundRingRules`)**:
Without checking `inboundRing` in `effectiveDeviceCompletionDeadlineTick`,
after the host pushes Request 1 (`D1 = 3`) onto `inboundRing` and updates
`NodeSlot.deviceCompletionDeadlineTick` to `D2 = 6`, the plugin advances
`guestIcount` to `6 > 3` while Request 1 is still unconsumed in `inboundRing`. -/
theorem ignoreInboundRing_advances_past_unconsumed_response :
    ∃ s, Star (stepWith ignoreInboundRingRules) State.init s ∧
      s.inboundRing ≠ [] ∧
      ∃ d ∈ s.allPendingDeadlines, d < s.guestIcount := by
  have rPre : Star (stepWith ignoreInboundRingRules) State.init (pipelinedSettledFirstState true) :=
    reach_pipelinedSettledFirst ignoreInboundRingRules true rfl rfl rfl rfl
  let tail : List Event := [.pluginOnBlockWaitWake 2]
  have rTail := replayOk_reaches ignoreInboundRingRules (pipelinedSettledFirstState true) tail rfl
  refine ⟨run (applyWith ignoreInboundRingRules) (pipelinedSettledFirstState true) tail,
    rPre.trans rTail, by decide, 3, by decide, by decide⟩

/-- **Negative counterexample 3 (`ignoreCompletedPendingRules`)**:
Without checking `blockCompletedPending` in `effectiveDeviceCompletionDeadlineTick`,
out-of-order demux of Request 1 (`D1 = 3`) into `bufferedCompleted` empties
`inboundRing`, allowing coroutine 2's `on_block_wait` to advance `guestIcount`
to `6 > 3` ahead of Request 1's buffered completion. -/
theorem ignoreCompletedPending_advances_past_buffered_response :
    ∃ s, Star (stepWith ignoreCompletedPendingRules) State.init s ∧
      s.inboundRing = [] ∧
      s.plugin.blockCompletedPending = 1 ∧
      ∃ d ∈ s.allPendingDeadlines, d < s.guestIcount := by
  have rPre : Star (stepWith ignoreCompletedPendingRules) State.init (pipelinedSettledFirstState true) :=
    reach_pipelinedSettledFirst ignoreCompletedPendingRules true rfl rfl rfl rfl
  let tail : List Event := [.pluginPollBlockOutOfOrderDemux, .pluginOnBlockWaitWake 2]
  have rTail := replayOk_reaches ignoreCompletedPendingRules (pipelinedSettledFirstState true) tail rfl
  refine ⟨run (applyWith ignoreCompletedPendingRules) (pipelinedSettledFirstState true) tail,
    rPre.trans rTail, rfl, rfl, 3, by decide, by decide⟩

/-- **Negative counterexample 4 (`noInitialWaitDeferRules`)**:
Without deferring the synchronous initial `on_block_wait` after `block_submit`,
Request 1 (`D1 = 10`) can be admitted by the host and arm an idle advance to
`10 > 4` before Request 2 (`D2 = 4`) in the same virtqueue batch is submitted. -/
theorem noInitialWaitDefer_advances_past_batch_request :
    ∃ s, Star (stepWith noInitialWaitDeferRules) State.init s ∧
      s.unsubmittedBatch ≠ [] ∧
      ∃ d ∈ s.allPendingDeadlines, d < s.guestIcount := by
  let events : List Event :=
    [ .hostPublishCeiling 20,
      .guestStep 1,
      .vcpuHalt 0,
      .beginBlockSubmitBatch [(9, true), (3, true)],
      .pluginSubmitBlock,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .workerFinishPass,
      .pluginOnBlockWaitInitial 1 ]
  refine ⟨run (applyWith noInitialWaitDeferRules) State.init events,
    replayOk_reaches noInitialWaitDeferRules State.init events rfl,
    by decide, 4, by decide, by decide⟩

/-- **Negative counterexample 5 (`noDispatchableOnCompleteRules`)**:
Without marking halted vCPUs dispatchable on `block_poll` completion, sibling
coroutine 2's `on_block_wait` advances `guestIcount` to `6 > 3` while
Request 1's completion IRQ at tick `3` is still un-dispatched. -/
theorem noDispatchableOnComplete_advances_past_pending_irq :
    ∃ s, Star (stepWith noDispatchableOnCompleteRules) State.init s ∧
      s.plugin.pendingCompletionIrq = true ∧
      ∃ d ∈ s.allPendingDeadlines, d < s.guestIcount := by
  have rPre : Star (stepWith noDispatchableOnCompleteRules) State.init (pipelinedSettledFirstState true) :=
    reach_pipelinedSettledFirst noDispatchableOnCompleteRules true rfl rfl rfl rfl
  let tail : List Event := [.pluginPollBlockDirect, .pluginOnBlockWaitWake 2]
  have rTail := replayOk_reaches noDispatchableOnCompleteRules (pipelinedSettledFirstState true) tail rfl
  refine ⟨run (applyWith noDispatchableOnCompleteRules) (pipelinedSettledFirstState true) tail,
    rPre.trans rTail, rfl, 3, by decide, by decide⟩

/-- **Negative counterexample 6 (`allowStaleWorkerClobberRules`, host owner thread)**:
When the host owner thread writes its stale pre-dispatch cached deadline (`10`)
while `blockWorker` is `inFlight` after tightening `NodeSlot` to `4` for a
newly arrived request, `clobberObserved` becomes `true` and the guest advances
to `10 > 4`. -/
theorem staleOwnerClobber_overwrites_worker_deadline :
    ∃ s, Star (stepWith allowStaleWorkerClobberRules) State.init s ∧
      s.clobberObserved = true ∧
      ∃ d ∈ s.allPendingDeadlines, d < s.guestIcount := by
  let events1 : List Event :=
    [ .hostPublishCeiling 20,
      .guestStep 1,
      .pluginPublishCurrentIcount,
      .beginBlockSubmitBatch [(9, true)],
      .pluginSubmitBlock,
      .pluginOnBlockWaitInitial 1,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .workerFinishPass ]
  let mid : State :=
    { guestIcount := 1
      slot :=
        { currentIcount := 1
          maxAdvanceIcount := 20
          deviceIoActive := true
          deviceCompletionDeadlineTick := 10 }
      unsubmittedBatch := []
      synchronousWaitEligible := []
      outboundRing := []
      inboundRing := []
      blockWorker := .idle
      ownerCachedDeadline := some 10
      wakeDoorbellPending := true
      coordinator :=
        { pending := [⟨1, 1, 9, 10, true⟩]
          trace := [⟨1, .admit, 1, 1, 9⟩, ⟨1, .queue, 1, 1, 9⟩] }
      plugin :=
        { vcpuCount := 1
          blockCompletedPending := 0
          bufferedCompleted := []
          blockInitialWaitPending := []
          haltedVcpus := []
          dispatchableVcpus := []
          allHaltedIdleHandled := false
          pendingCompletionIrq := false
          pendingCompletionIrqTick := none }
      nextReqId := 2
      clobberObserved := false
      submittedReqIds := [1]
      preYieldCompletionObserved := false }
  let events2 : List Event :=
    [ .beginBlockSubmitBatch [(3, true)],
      .pluginSubmitBlock,
      .pluginOnBlockWaitInitial 2,
      .vcpuHalt 0,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .hostOwnerReconcileDeadline,
      .rrOnVcpuIdle ]
  have r1 : Star (stepWith allowStaleWorkerClobberRules) State.init mid := by
    have heq : run (applyWith allowStaleWorkerClobberRules) State.init events1 = mid := rfl
    exact heq ▸ replayOk_reaches allowStaleWorkerClobberRules State.init events1 rfl
  have r2 := replayOk_reaches allowStaleWorkerClobberRules mid events2 rfl
  refine ⟨run (applyWith allowStaleWorkerClobberRules) mid events2,
    r1.trans r2, rfl, 4, by decide, by decide⟩

/-- **Negative counterexample 7 (`allowStaleWorkerClobberRules`, sibling 9p device)**:
When a sibling 9p device writes its looser deadline (`15`) directly into
`NodeSlot` while `blockWorker` is `inFlight` with pinned deadline `4`,
`clobberObserved` becomes `true` and `NodeSlot.deviceCompletionDeadlineTick`
is overwritten from `4` to `15`. -/
theorem siblingNinepClobber_overwrites_worker_deadline :
    ∃ s, Star (stepWith allowStaleWorkerClobberRules) State.init s ∧
      s.clobberObserved = true ∧
      s.slot.deviceCompletionDeadlineTick = 15 ∧
      ∃ d ∈ s.allPendingDeadlines, d < s.slot.deviceCompletionDeadlineTick := by
  let events : List Event :=
    [ .hostPublishCeiling 20,
      .guestStep 1,
      .pluginPublishCurrentIcount,
      .beginBlockSubmitBatch [(3, true)],
      .pluginSubmitBlock,
      .pluginOnBlockWaitInitial 1,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .hostNinepWriteDeadline 15 ]
  refine ⟨run (applyWith allowStaleWorkerClobberRules) State.init events,
    replayOk_reaches allowStaleWorkerClobberRules State.init events rfl,
    rfl, rfl, 4, by decide, by decide⟩

/-- **Negative counterexample 8 (`omitClearIdleHandledRules`)**:
Omitting `allHaltedIdleHandled := false` when marking halted vCPUs dispatchable
on an IRQ-less intermediate chunk completion (`raisesWakeIrq = false`) reaches a
deadlocked state where chunk 2 (`D2 = 6 ≤ 10 = maxAdvanceIcount`) is still
pending, `guestIcount = 3`, and **no** internal protocol progress step is enabled. -/
theorem omitClearIdleHandled_reaches_deadlock :
    ∃ s, Star (stepWith omitClearIdleHandledRules) State.init s ∧
      HasActiveBlockWork s ∧
      s.guestIcount = 3 ∧
      s.slot.deviceCompletionDeadlineTick = 6 ∧
      s.slot.deviceCompletionDeadlineTick ≤ s.slot.maxAdvanceIcount ∧
      ∀ e, IsInternalProgressEvent e = true → ¬ AllowedWith omitClearIdleHandledRules s e := by
  have rPre : Star (stepWith omitClearIdleHandledRules) State.init (pipelinedSettledFirstState false) :=
    reach_pipelinedSettledFirst omitClearIdleHandledRules false rfl rfl rfl rfl
  let tail : List Event :=
    [ .pluginPollBlockDirect,
      .pluginOnBlockWaitWake 2,
      .rrOnVcpuIdle ]
  have rTail := replayOk_reaches omitClearIdleHandledRules (pipelinedSettledFirstState false) tail rfl
  let finalState := run (applyWith omitClearIdleHandledRules) (pipelinedSettledFirstState false) tail
  refine ⟨finalState, rPre.trans rTail,
    .inr (.inr (.inr (.inl (by decide)))), rfl, rfl, by decide, ?_⟩
  intro e hprog hallow
  cases e with
  | guestStep delta =>
    have hal : finalState.plugin.allHalted = true := rfl
    have := hallow.2.1
    rw [hal] at this; cases this
  | pluginPublishCurrentIcount =>
    have hcur : ¬ (finalState.slot.currentIcount < finalState.guestIcount) := by decide
    exact hcur hallow
  | rrOnVcpuIdle =>
    have hdisp : finalState.plugin.dispatchableVcpus = [] := rfl
    have hedge : finalState.plugin.allHaltedIdleHandled = true := rfl
    rcases hallow.2.2.2 with h1 | h2
    · exact h1 hdisp
    · rw [hedge] at h2; cases h2
  | rrDispatchCompletionIrq =>
    have hirq : finalState.plugin.pendingCompletionIrq = false := rfl
    have := hallow.1
    rw [hirq] at this; cases this
  | pluginSubmitBlock =>
    have hub : finalState.unsubmittedBatch = [] := rfl
    exact hallow hub
  | pluginOnBlockWaitInitial reqId =>
    have hsw : finalState.synchronousWaitEligible = [] := rfl
    simp [AllowedWith, hsw] at hallow
  | pluginOnBlockWaitWake _ =>
    have hwb : finalState.wakeDoorbellPending = false := rfl
    have := hallow.2.2
    rw [hwb] at this; cases this
  | pluginPollBlockDirect =>
    have hinb : finalState.inboundRing = [] := rfl
    simp [AllowedWith, hinb] at hallow
  | pluginPollBlockBuffered =>
    have hbuf : finalState.plugin.bufferedCompleted = [] := rfl
    simp [AllowedWith, hbuf] at hallow
  | pluginPollPreYieldAndSubmitFollowup _ _ => cases hprog
  | hostDispatchBlockWorker =>
    have hout : finalState.outboundRing = [] := rfl
    exact hallow.2 hout
  | workerAdmitAndSettle =>
    have hw : finalState.blockWorker = .idle := rfl
    simp [AllowedWith, hw] at hallow
  | workerFinishPass =>
    have hw : finalState.blockWorker = .idle := rfl
    simp [AllowedWith, hw] at hallow
  | hostSettleDuePending =>
    have hdue : finalState.coordinator.pending.any
        (fun r => decide (r.deliveryIcount ≤ finalState.slot.currentIcount)) = false := rfl
    have := hallow.2.2
    rw [hdue] at this; cases this
  | hostPublishCeiling _ => cases hprog
  | vcpuHalt _ => cases hprog
  | beginBlockSubmitBatch _ => cases hprog
  | pluginPollBlockOutOfOrderDemux => cases hprog
  | hostOwnerReconcileDeadline => cases hprog
  | hostNinepWriteDeadline _ => cases hprog

/-- **Negative counterexample 9 (`allowPreYieldBlockPollRules`)**:
When `block_poll` is allowed to complete a zero-latency response while
`reqId ∈ plugin.blockInitialWaitPending` (before yielding through initial
`on_block_wait`), a multi-chunk coroutine (`reqId = 1`) completes synchronously
and submits its follow-up chunk (`reqId = 3`) onto `outboundRing` **ahead of**
sibling batch request `reqId = 2`, reordering `submittedReqIds` to `[1, 3, 2]`
and violating strict batch submission monotonicity. -/
theorem preYieldBlockPoll_reorders_multichunk_ahead_of_sibling :
    ∃ s, Star (stepWith allowPreYieldBlockPollRules) State.init s ∧
      s.preYieldCompletionObserved = true ∧
      s.submittedReqIds = [1, 3, 2] ∧
      ¬ List.Pairwise (· < ·) s.submittedReqIds := by
  let events : List Event :=
    [ .hostPublishCeiling 10,
      .guestStep 1,
      .beginBlockSubmitBatch [(0, false), (0, true)],
      .pluginSubmitBlock,
      .hostDispatchBlockWorker,
      .workerAdmitAndSettle,
      .workerFinishPass,
      .pluginPollPreYieldAndSubmitFollowup 0 true,
      .pluginSubmitBlock ]
  refine ⟨run (applyWith allowPreYieldBlockPollRules) State.init events,
    replayOk_reaches allowPreYieldBlockPollRules State.init events rfl,
    rfl, rfl, ?_⟩
  intro hpw
  have hsub : (run (applyWith allowPreYieldBlockPollRules) State.init events).submittedReqIds =
      [1, 3, 2] := rfl
  rw [hsub] at hpw
  have h32 : 3 < 2 := by
    simp only [List.pairwise_cons, List.mem_cons, List.not_mem_nil, or_false] at hpw
    exact hpw.2.1 2 rfl
  omega

end Crucible.Protocol.BlockRendezvous
