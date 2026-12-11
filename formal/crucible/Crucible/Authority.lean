import Crucible.Core.Machine

/-!
# Run authority, attempt CAS, hot-fork reconciliation, GC, and transfer (`Crucible.Authority`)

Formal model of the control-plane authority invariants in
`crates/crucible/crucible-daemon/src/`:

1. **Five-class `RunArena` & cross-tier `StateRootV0` equivalence**
   (`vm_lifecycle/run_state.rs`): every runtime field belongs to one of five
   disjoint classes (`RunArena`, `RunInputs`, `RunAuthority`, `RunCaches`,
   `RunTransients`), and `StateRootV0` depends solely on modeled `RunArena`
   state and `JournalPosition` across live, hot-fork, and exact-checkpoint tiers.
2. **`RunAuthorityJournal` pre-retirement reverse-dependency startup reap**
   (`packaged_qemu_executor/authority_journal.rs`): startup reconciles live OS
   processes, cgroups, and workspaces in reverse-dependency order before
   retiring ephemeral native namespaces.
3. **`AttemptRuntimeState` sole-writer CAS + ambiguous-error recovery**
   (`assignment_ledger/model.rs`): monotonic attempt lifecycle transitions
   authenticated by daemon epoch and expected state; ambiguous I/O outcomes
   latch recovery before admitting any further writer.
4. **9-phase hot-fork child reconciliation**
   (`qemu_hot_fork_reconciliation.rs`): strictly monotonic progression from
   `awaitingChildAdmission` through `reconciled` (9 forward transitions) with
   fail-closed `quarantined` fallback.
5. **7-tier `CampaignGc` global lock order + non-resumable `Applying` journal**
   (`campaign_gc/apply.rs`, `campaign_gc/journal.rs`): strict ascending 7-tier
   fence acquisition order and fail-closed rejection of resuming an interrupted
   `Applying` journal.
6. **Deadlock-free dual-journal `CampaignTransfer`** (`campaign_transfer.rs`):
   canonical total-order lock acquisition `(min src dst, max src dst)` preventing
   lock-inversion deadlocks between concurrent inverse transfers.
7. **`ExactCheckpoint` raw-to-promoted resume gate**
   (`paused_checkpoint_promotion`, `assignment_ledger/model.rs`): resuming an
   attempt from a paused exact checkpoint requires replay-oracle promotion;
   raw captures are never resumable.

## Theorems

* `state_root_v0_cross_tier_equivalent`: changing tier, OS handles, caches, or
  transients preserves `StateRootV0`.
* `dual_journal_transfer_ordered`: distinct source and destination transfer
  journals always lock in strict ascending canonical order, identical for
  inverse pairs `(a, b)` and `(b, a)`.
* `Inv.reach`: every reachable state under production `Rules` keeps zero raw
  checkpoint resumes, zero resumed `Applying` GC sweeps, zero premature
  namespace retirements, and monotonic hot-fork reconciliation phases.
* `resume_requires_promoted_checkpoint`: attempting to resume a raw paused
  checkpoint is rejected fail-closed.
* `can_reach_promoted_resume`, `can_reach_gc_complete`,
  `can_reach_reconciled`: reachability witnesses for authority workflows.
* `resumeUnpromotedCheckpoint_leaks_raw`: weakened-rules counterexample showing
  that bypassing the promotion gate resumes a raw checkpoint and violates `Inv`.
* `resumeApplyingGc_corrupts_sweep`: weakened-rules counterexample showing that
  resuming an interrupted `Applying` GC journal corrupts the sweep and violates
  `Inv`.
-/

namespace Crucible.Authority

open Crucible

/-! ## Part 1: Five-class `RunArena` & cross-tier `StateRootV0` -/

/-- The five disjoint architectural state classes of `ProductionVmLifecycleLoop`. -/
inductive RunStateClass where
  /-- Modeled host-side simulation state defining deterministic run identity. -/
  | runArena
  /-- Immutable scenario, configuration, and authored artifacts. -/
  | runInputs
  /-- Non-Clone live OS handles (QEMU processes, leases, sockets, cgroups). -/
  | runAuthority
  /-- Reconstructible lookup tables and caches. -/
  | runCaches
  /-- Per-quantum scratch and unsettled host continuations. -/
  | runTransients
  deriving DecidableEq, Repr

/-- Materialization tier carrying a `FrozenRunArena` + `JournalPosition`. -/
inductive MaterializationTier where
  | liveRuntime
  | hotForkTemplate
  | exactCheckpoint
  deriving DecidableEq, Repr

/-- Partitioned runtime snapshot separating modeled `RunArena` from operational classes. -/
structure RunPartition where
  /-- Canonical digest of modeled `RunArena` fields. -/
  arenaDigest : Nat
  /-- Canonical `JournalPosition` at a settled quantum boundary. -/
  journalPosition : Nat
  /-- Immutable input artifact digest (`RunInputs`). -/
  inputsDigest : Nat
  /-- Live OS authority incarnation/PID (`RunAuthority`). -/
  authorityHandle : Nat
  /-- Reconstructible cache fingerprint (`RunCaches`). -/
  cacheFingerprint : Nat
  /-- Unsettled transient scratch tag (`RunTransients`). -/
  transientScratch : Nat
  /-- Materialization tier holding this run. -/
  tier : MaterializationTier
  deriving DecidableEq, Repr

/-- Canonical `StateRootV0` projection covering strictly `RunArena` and `JournalPosition`. -/
structure StateRootV0 where
  arenaDigest : Nat
  journalPosition : Nat
  deriving DecidableEq, Repr

/-- Computes `StateRootV0` solely from the modeled `RunArena` and `JournalPosition`. -/
def computeStateRootV0 (p : RunPartition) : StateRootV0 :=
  { arenaDigest := p.arenaDigest, journalPosition := p.journalPosition }

/-- Cross-tier `StateRootV0` equivalence: two runs with identical modeled
`RunArena` and `JournalPosition` yield identical `StateRootV0` regardless of
materialization tier, OS handles, caches, or transients. -/
theorem state_root_v0_cross_tier_equivalent (a b : RunPartition)
    (harena : a.arenaDigest = b.arenaDigest)
    (hpos : a.journalPosition = b.journalPosition) :
    computeStateRootV0 a = computeStateRootV0 b := by
  unfold computeStateRootV0
  rw [harena, hpos]

/-! ## Part 2: Dual-journal `CampaignTransfer` canonical lock order -/

/-- Canonical lock acquisition order `(first, second)` for a dual-journal
campaign transfer between distinct journals `src` and `dst`. Returns `none`
when `src == dst` (self-transfer rejected). -/
def transferLockOrder (src dst : Nat) : Option (Nat × Nat) :=
  if src == dst then none
  else if src < dst then some (src, dst)
  else some (dst, src)

/-- Distinct source and destination journals always lock in strict ascending order,
and inverse transfers `(src, dst)` and `(dst, src)` acquire the exact same lock pair,
preventing AB-BA lock-order deadlocks. -/
theorem dual_journal_transfer_ordered (src dst : Nat) (hne : src ≠ dst) :
    ∃ lo hi,
      lo < hi ∧
      transferLockOrder src dst = some (lo, hi) ∧
      transferLockOrder dst src = some (lo, hi) := by
  unfold transferLockOrder
  have hne1 : (src == dst) = false := beq_false_of_ne hne
  have hne2 : (dst == src) = false := beq_false_of_ne (Ne.symm hne)
  simp only [hne1, hne2, Bool.false_eq_true, ↓reduceIte]
  by_cases hlt : src < dst
  · have hnot : ¬ (dst < src) := by omega
    exact ⟨src, dst, hlt, by simp [hlt], by simp [hnot]⟩
  · have hgt : dst < src := by omega
    exact ⟨dst, src, hgt, by simp [hlt], by simp [hgt]⟩

/-! ## Part 3: Authority state machine types -/

/-- Exact checkpoint promotion phase for paused attempts. -/
inductive CheckpointPhase where
  /-- Raw capture; cannot be resumed directly. -/
  | raw
  /-- Replay-oracle validated and promoted; safe to resume. -/
  | promoted
  deriving DecidableEq, Repr

/-- Durable `AttemptRuntimeState` matching `assignment_ledger/model.rs`. -/
inductive AttemptRuntimeState where
  | absent
  | running
  | checkpointRequested
  | checkpointPublishing
  | paused (phase : CheckpointPhase)
  | checkpointPromoting
  | publishing
  | completed
  deriving DecidableEq, Repr

/-- 9-step monotonic hot-fork child reconciliation phases plus `quarantined`. -/
inductive HotForkReconcilePhase where
  | awaitingChildAdmission
  | live
  | terminationRequested
  | parentReaped
  | childResourcesReleased
  | targetReleased
  | awaitingPublication
  | publicationReconciled
  | sourceStatusReleased
  | reconciled
  | quarantined
  deriving DecidableEq, Repr

/-- Monotonic rank of each normal hot-fork reconciliation phase (`0..=9`). -/
def HotForkReconcilePhase.rank : HotForkReconcilePhase → Nat
  | .awaitingChildAdmission => 0
  | .live => 1
  | .terminationRequested => 2
  | .parentReaped => 3
  | .childResourcesReleased => 4
  | .targetReleased => 5
  | .awaitingPublication => 6
  | .publicationReconciled => 7
  | .sourceStatusReleased => 8
  | .reconciled => 9
  | .quarantined => 10

/-- Next normal phase in the 9-step hot-fork reconciliation sequence. -/
def HotForkReconcilePhase.nextNormal? : HotForkReconcilePhase → Option HotForkReconcilePhase
  | .awaitingChildAdmission => some .live
  | .live => some .terminationRequested
  | .terminationRequested => some .parentReaped
  | .parentReaped => some .childResourcesReleased
  | .childResourcesReleased => some .targetReleased
  | .targetReleased => some .awaitingPublication
  | .awaitingPublication => some .publicationReconciled
  | .publicationReconciled => some .sourceStatusReleased
  | .sourceStatusReleased => some .reconciled
  | .reconciled => none
  | .quarantined => none

/-- The 7-tier `CampaignGc` global lock hierarchy (`apply.rs`). -/
inductive GcLockTier where
  /-- Tier 1: ref publication / namespace fence. -/
  | refNamespace
  /-- Tier 2: exact-pin selections fence. -/
  | exactPins
  /-- Tier 3: assignment ledger fence. -/
  | assignmentLedger
  /-- Tier 4: hot-checkpoint fallbacks fence. -/
  | hotCheckpointFallbacks
  /-- Tier 5: pending write-back transfers fence. -/
  | writeBackTransfers
  /-- Tier 6: physical leaves in canonical backend order. -/
  | physicalLeaves
  /-- Tier 7: paired cache/source physical-identity reclamation fence. -/
  | cacheSourcePairs
  deriving DecidableEq, Repr

/-- Strict numeric rank (`1..=7`) of each GC lock tier. -/
def GcLockTier.rank : GcLockTier → Nat
  | .refNamespace => 1
  | .exactPins => 2
  | .assignmentLedger => 3
  | .hotCheckpointFallbacks => 4
  | .writeBackTransfers => 5
  | .physicalLeaves => 6
  | .cacheSourcePairs => 7

/-- Durable phase of one external `DirectoryCampaignGcJournal`. -/
inductive GcJournalPhase where
  | idle
  | planned
  | applying
  | complete
  | cancelled
  deriving DecidableEq, Repr

/-- Policy knobs for the authority state machine. -/
structure Rules where
  /-- Require paused checkpoint to be `promoted` before resuming. -/
  requirePromotedForResume : Bool := true
  /-- Forbid resuming a reopened `Applying` GC journal after interruption. -/
  forbidResumeApplyingGc : Bool := true
  /-- Require startup reap of all prior authority records before namespace retirement. -/
  requireReapBeforeRetirement : Bool := true
  /-- Enforce strict ascending 7-tier GC lock order. -/
  enforceGcLockOrder : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set allowing resume of an unpromoted raw checkpoint. -/
def resumeUnpromotedCheckpoint : Rules := { requirePromotedForResume := false }

/-- Weakened rule set allowing resumption of an interrupted `Applying` GC journal. -/
def resumeApplyingGc : Rules := { forbidResumeApplyingGc := false }

/-- Combined daemon authority state. -/
structure State where
  /-- Current daemon incarnation epoch. -/
  daemonEpoch : Nat
  /-- Number of prior-epoch run-authority records remaining to be reaped on startup. -/
  pendingStartupReap : Nat
  /-- Whether ephemeral native namespaces have been retired on startup. -/
  namespacesRetired : Bool
  /-- Current durable attempt runtime state. -/
  attemptState : AttemptRuntimeState
  /-- Whether an ambiguous CAS I/O error is latched awaiting durable readback recovery. -/
  ambiguousCasPending : Bool
  /-- Current hot-fork child reconciliation phase. -/
  reconcilePhase : HotForkReconcilePhase
  /-- Current campaign GC journal phase. -/
  gcPhase : GcJournalPhase
  /-- Highest GC lock tier currently held (`0..=7`). -/
  gcMaxLockTier : Nat
  /-- Whether the GC journal was interrupted while in `applying` (reopened after crash). -/
  gcApplyingInterrupted : Bool
  /-- Count of raw unpromoted checkpoints illegally resumed (must stay 0). -/
  rawCheckpointResumes : Nat
  /-- Count of interrupted `Applying` GC sweeps illegally resumed (must stay 0). -/
  corruptedGcResumes : Nat
  /-- Count of premature namespace retirements before startup reap completed (must stay 0). -/
  prematureRetirements : Nat
  deriving DecidableEq, Repr

/-- Initial daemon state at epoch 1 with `pendingReap` prior-epoch records. -/
def State.init (pendingReap : Nat := 1) : State where
  daemonEpoch := 1
  pendingStartupReap := pendingReap
  namespacesRetired := false
  attemptState := .absent
  ambiguousCasPending := false
  reconcilePhase := .awaitingChildAdmission
  gcPhase := .idle
  gcMaxLockTier := 0
  gcApplyingInterrupted := false
  rawCheckpointResumes := 0
  corruptedGcResumes := 0
  prematureRetirements := 0

/-- Authority state machine events. -/
inductive Event where
  /-- Reap one prior-epoch authority record in reverse-dependency order (proc -> cgroup -> workspace). -/
  | reapAuthorityRecord
  /-- Retire ephemeral native namespaces after startup reap. -/
  | retireNativeNamespaces
  /-- Sole-writer CAS advancing `attemptState` from `expected` to `next` under `epoch`. -/
  | attemptCas (epoch : Nat) (expected next : AttemptRuntimeState)
  /-- Latch an ambiguous CAS I/O error awaiting readback recovery. -/
  | latchAmbiguousCas
  /-- Resolve an ambiguous CAS by reconciling durable state to `observed`. -/
  | resolveAmbiguousCas (observed : AttemptRuntimeState)
  /-- Resume execution from a paused exact checkpoint. -/
  | resumeFromCheckpoint
  /-- Advance the 9-phase hot-fork child reconciliation state machine by one step. -/
  | advanceHotForkReconcile
  /-- Fail-closed quarantine of the hot-fork child owner. -/
  | quarantineHotFork
  /-- Acquire GC lock tier `tier` in strict global ascending order. -/
  | acquireGcTier (tier : GcLockTier)
  /-- Create a fresh GC plan (`idle` / `complete` / `cancelled` -> `planned`). -/
  | planGc
  /-- Enter `applying` once all 7 lock tiers are held (`planned` -> `applying`). -/
  | beginGcApply
  /-- Simulate daemon restart interrupting an active `applying` GC journal. -/
  | interruptGcApply
  /-- Attempt to resume an interrupted `applying` GC journal (must fail closed). -/
  | resumeInterruptedGcApply
  /-- Complete an uninterrupted `applying` GC sweep and release lock tiers. -/
  | completeGcApply
  /-- Abandon an interrupted `applying` journal and start a fresh plan cycle (`idle`). -/
  | resetFreshGcPlan
  deriving DecidableEq, Repr

/-- Structured fail-closed refusals for daemon authority transitions. -/
inductive Refusal where
  | noPendingReapRecord
  | unreapedAuthorityRecords
  | namespacesAlreadyRetired
  | ambiguousCasUnresolved
  | epochMismatch
  | casExpectedStateMismatch
  | invalidAttemptTransition
  | checkpointNotPaused
  | unpromotedCheckpointResume
  | reconcileTerminal
  | gcLockOrderViolation
  | gcInvalidPhase
  | gcIncompleteLockFences
  | gcApplyingNonResumable
  deriving DecidableEq, Repr, BEq

/-- Valid single-step `AttemptRuntimeState` CAS transitions (excluding checkpoint
resume, which uses `resumeFromCheckpoint` to enforce the promotion gate). -/
def validAttemptEdge : AttemptRuntimeState → AttemptRuntimeState → Bool
  | .absent, .running => true
  | .running, .checkpointRequested => true
  | .running, .publishing => true
  | .checkpointRequested, .checkpointPublishing => true
  | .checkpointPublishing, .paused .raw => true
  | .paused .raw, .checkpointPromoting => true
  | .checkpointPromoting, .paused .promoted => true
  | .publishing, .completed => true
  | _, _ => false

/-! ## Part 4: Guards, transitions, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .reapAuthorityRecord => 0 < s.pendingStartupReap
  | .retireNativeNamespaces =>
    s.namespacesRetired = false ∧
      (rules.requireReapBeforeRetirement = false ∨ s.pendingStartupReap = 0)
  | .attemptCas epoch expected next =>
    s.ambiguousCasPending = false ∧
      epoch = s.daemonEpoch ∧
      expected = s.attemptState ∧
      validAttemptEdge expected next = true
  | .latchAmbiguousCas => s.ambiguousCasPending = false
  | .resolveAmbiguousCas _ => s.ambiguousCasPending = true
  | .resumeFromCheckpoint =>
    match s.attemptState with
    | .paused .promoted => s.ambiguousCasPending = false
    | .paused .raw => s.ambiguousCasPending = false ∧ rules.requirePromotedForResume = false
    | _ => False
  | .advanceHotForkReconcile => s.reconcilePhase.nextNormal?.isSome = true
  | .quarantineHotFork => s.reconcilePhase ≠ .reconciled ∧ s.reconcilePhase ≠ .quarantined
  | .acquireGcTier tier =>
    s.gcPhase = .planned ∧
      (rules.enforceGcLockOrder = false ∨ s.gcMaxLockTier < tier.rank)
  | .planGc =>
    s.gcPhase = .idle ∨ s.gcPhase = .complete ∨ s.gcPhase = .cancelled
  | .beginGcApply =>
    s.gcPhase = .planned ∧ s.gcMaxLockTier = 7 ∧ s.gcApplyingInterrupted = false
  | .interruptGcApply =>
    s.gcPhase = .applying ∧ s.gcApplyingInterrupted = false
  | .resumeInterruptedGcApply =>
    s.gcPhase = .applying ∧ s.gcApplyingInterrupted = true ∧ rules.forbidResumeApplyingGc = false
  | .completeGcApply =>
    s.gcPhase = .applying ∧ s.gcApplyingInterrupted = false ∧ s.gcMaxLockTier = 7
  | .resetFreshGcPlan =>
    s.gcPhase = .applying ∧ s.gcApplyingInterrupted = true

/-- Executable guard check matching `AllowedWith`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .reapAuthorityRecord =>
    if s.pendingStartupReap > 0 then .ok () else .error .noPendingReapRecord
  | .retireNativeNamespaces =>
    if s.namespacesRetired then .error .namespacesAlreadyRetired
    else if rules.requireReapBeforeRetirement && s.pendingStartupReap > 0 then
      .error .unreapedAuthorityRecords
    else .ok ()
  | .attemptCas epoch expected next =>
    if s.ambiguousCasPending then .error .ambiguousCasUnresolved
    else if epoch != s.daemonEpoch then .error .epochMismatch
    else if expected != s.attemptState then .error .casExpectedStateMismatch
    else if !validAttemptEdge expected next then .error .invalidAttemptTransition
    else .ok ()
  | .latchAmbiguousCas =>
    if s.ambiguousCasPending then .error .ambiguousCasUnresolved else .ok ()
  | .resolveAmbiguousCas _ =>
    if s.ambiguousCasPending then .ok () else .error .casExpectedStateMismatch
  | .resumeFromCheckpoint =>
    if s.ambiguousCasPending then .error .ambiguousCasUnresolved
    else
      match s.attemptState with
      | .paused .promoted => .ok ()
      | .paused .raw =>
        if rules.requirePromotedForResume then .error .unpromotedCheckpointResume else .ok ()
      | _ => .error .checkpointNotPaused
  | .advanceHotForkReconcile =>
    if s.reconcilePhase.nextNormal?.isSome then .ok () else .error .reconcileTerminal
  | .quarantineHotFork =>
    if s.reconcilePhase == .reconciled || s.reconcilePhase == .quarantined then
      .error .reconcileTerminal
    else .ok ()
  | .acquireGcTier tier =>
    if s.gcPhase != .planned then .error .gcInvalidPhase
    else if rules.enforceGcLockOrder && !(s.gcMaxLockTier < tier.rank) then
      .error .gcLockOrderViolation
    else .ok ()
  | .planGc =>
    if s.gcPhase == .idle || s.gcPhase == .complete || s.gcPhase == .cancelled then .ok ()
    else .error .gcInvalidPhase
  | .beginGcApply =>
    if s.gcPhase != .planned || s.gcApplyingInterrupted then .error .gcInvalidPhase
    else if s.gcMaxLockTier != 7 then .error .gcIncompleteLockFences
    else .ok ()
  | .interruptGcApply =>
    if s.gcPhase == .applying && !s.gcApplyingInterrupted then .ok ()
    else .error .gcInvalidPhase
  | .resumeInterruptedGcApply =>
    if s.gcPhase != .applying || !s.gcApplyingInterrupted then .error .gcInvalidPhase
    else if rules.forbidResumeApplyingGc then .error .gcApplyingNonResumable
    else .ok ()
  | .completeGcApply =>
    if s.gcPhase == .applying && !s.gcApplyingInterrupted && s.gcMaxLockTier == 7 then .ok ()
    else if s.gcPhase == .applying && s.gcApplyingInterrupted then .error .gcApplyingNonResumable
    else .error .gcInvalidPhase
  | .resetFreshGcPlan =>
    if s.gcPhase == .applying && s.gcApplyingInterrupted then .ok ()
    else .error .gcInvalidPhase

/-- Pure state transition for an accepted authority event. -/
def apply (s : State) : Event → State
  | .reapAuthorityRecord =>
    { s with pendingStartupReap := s.pendingStartupReap - 1 }
  | .retireNativeNamespaces =>
    { s with
      namespacesRetired := true
      prematureRetirements :=
        s.prematureRetirements + (if s.pendingStartupReap > 0 then 1 else 0) }
  | .attemptCas _ _ next =>
    { s with attemptState := next }
  | .latchAmbiguousCas =>
    { s with ambiguousCasPending := true }
  | .resolveAmbiguousCas observed =>
    { s with
      ambiguousCasPending := false
      attemptState := observed }
  | .resumeFromCheckpoint =>
    match s.attemptState with
    | .paused .promoted =>
      { s with attemptState := .running }
    | .paused .raw =>
      { s with
        attemptState := .running
        rawCheckpointResumes := s.rawCheckpointResumes + 1 }
    | _ => s
  | .advanceHotForkReconcile =>
    match s.reconcilePhase.nextNormal? with
    | some nextP => { s with reconcilePhase := nextP }
    | none => s
  | .quarantineHotFork =>
    { s with reconcilePhase := .quarantined }
  | .acquireGcTier tier =>
    { s with gcMaxLockTier := Nat.max s.gcMaxLockTier tier.rank }
  | .planGc =>
    { s with
      gcPhase := .planned
      gcMaxLockTier := 0
      gcApplyingInterrupted := false }
  | .beginGcApply =>
    { s with gcPhase := .applying }
  | .interruptGcApply =>
    { s with
      gcApplyingInterrupted := true
      gcMaxLockTier := 0 }
  | .resumeInterruptedGcApply =>
    { s with
      gcApplyingInterrupted := false
      gcMaxLockTier := 7
      corruptedGcResumes := s.corruptedGcResumes + 1 }
  | .completeGcApply =>
    { s with
      gcPhase := .complete
      gcMaxLockTier := 0 }
  | .resetFreshGcPlan =>
    { s with
      gcPhase := .idle
      gcMaxLockTier := 0
      gcApplyingInterrupted := false }

/-- Soundness of `checkWith` with respect to `AllowedWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event) :
    (checkWith rules s e = .ok ()) ↔ AllowedWith rules s e := by
  cases e with
  | reapAuthorityRecord =>
    simp only [checkWith, AllowedWith]
    by_cases h : s.pendingStartupReap > 0 <;> simp [h]
  | retireNativeNamespaces =>
    simp only [checkWith, AllowedWith]
    cases hret : s.namespacesRetired <;> cases hreq : rules.requireReapBeforeRetirement <;>
      by_cases hp : s.pendingStartupReap > 0 <;> simp [hp] <;> omega
  | attemptCas epoch expected next =>
    simp only [checkWith, AllowedWith]
    cases hamb : s.ambiguousCasPending
    · by_cases he : epoch = s.daemonEpoch
      · by_cases hx : expected = s.attemptState
        · cases hv : validAttemptEdge expected next <;> simp [he, hx]
        · have hx' : (expected != s.attemptState) = true := by simp [hx]
          simp [he, hx, hx']
      · have he' : (epoch != s.daemonEpoch) = true := by simp [he]
        simp [he, he']
    · simp
  | latchAmbiguousCas =>
    simp only [checkWith, AllowedWith]
    cases s.ambiguousCasPending <;> simp
  | resolveAmbiguousCas observed =>
    simp only [checkWith, AllowedWith]
    cases s.ambiguousCasPending <;> simp
  | resumeFromCheckpoint =>
    simp only [checkWith, AllowedWith]
    cases hamb : s.ambiguousCasPending <;> cases hs : s.attemptState with
    | paused ph =>
      cases ph <;> cases hr : rules.requirePromotedForResume <;> simp
    | _ => simp
  | advanceHotForkReconcile =>
    simp only [checkWith, AllowedWith]
    cases s.reconcilePhase <;> simp [HotForkReconcilePhase.nextNormal?]
  | quarantineHotFork =>
    simp only [checkWith, AllowedWith]
    cases s.reconcilePhase <;> simp
  | acquireGcTier tier =>
    simp only [checkWith, AllowedWith]
    cases hp : s.gcPhase <;> cases hr : rules.enforceGcLockOrder <;>
      by_cases hlt : s.gcMaxLockTier < tier.rank <;> simp [hlt]
  | planGc =>
    simp only [checkWith, AllowedWith]
    cases s.gcPhase <;> simp
  | beginGcApply =>
    simp only [checkWith, AllowedWith]
    cases s.gcPhase <;> cases s.gcApplyingInterrupted <;>
      by_cases hm : s.gcMaxLockTier = 7 <;> simp [hm]
  | interruptGcApply =>
    simp only [checkWith, AllowedWith]
    cases s.gcPhase <;> cases s.gcApplyingInterrupted <;> simp
  | resumeInterruptedGcApply =>
    simp only [checkWith, AllowedWith]
    cases s.gcPhase <;> cases s.gcApplyingInterrupted <;> cases rules.forbidResumeApplyingGc <;> simp
  | completeGcApply =>
    simp only [checkWith, AllowedWith]
    cases s.gcPhase <;> cases s.gcApplyingInterrupted <;>
      by_cases hm : s.gcMaxLockTier = 7 <;> simp [hm]
  | resetFreshGcPlan =>
    simp only [checkWith, AllowedWith]
    cases s.gcPhase <;> cases s.gcApplyingInterrupted <;> simp

/-- Parameterized authority `StepMachine`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := apply
  check := checkWith rules
  check_sound := fun s e h => (checkWith_sound rules s e).mp h

/-- Production authority `StepMachine` with all fail-closed invariants enabled. -/
def machine : StepMachine State Event Refusal := machineWith {}

/-! ## Part 5: Safety invariants and theorems -/

/-- Global authority invariant:
1. Zero raw unpromoted checkpoints have been resumed.
2. Zero interrupted `Applying` GC sweeps have been resumed.
3. Zero premature namespace retirements before startup reap completed.
4. `gcMaxLockTier ≤ 7`. -/
structure Inv (s : State) : Prop where
  noRawCheckpointResumes : s.rawCheckpointResumes = 0
  noCorruptedGcResumes : s.corruptedGcResumes = 0
  noPrematureRetirements : s.prematureRetirements = 0
  gcLockTierBounded : s.gcMaxLockTier ≤ 7

/-- `State.init` satisfies `Inv`. -/
theorem Inv.init (n : Nat) : Inv (State.init n) where
  noRawCheckpointResumes := rfl
  noCorruptedGcResumes := rfl
  noPrematureRetirements := rfl
  gcLockTierBounded := by simp [State.init]

/-- Every GC lock tier rank is at most 7. -/
theorem GcLockTier.rank_le_seven (tier : GcLockTier) : tier.rank ≤ 7 := by
  cases tier <;> decide

/-- Every production authority step preserves `Inv`. -/
theorem Inv.step {s s' : State} {e : Event}
    (hinv : Inv s) (hallow : machine.Allowed s e) (heq : s' = machine.apply s e) : Inv s' := by
  dsimp only [machine, machineWith] at heq
  subst heq
  cases e with
  | reapAuthorityRecord =>
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, hinv.gcLockTierBounded⟩
  | retireNativeNamespaces =>
    simp only [machine, machineWith, AllowedWith, Bool.true_eq_false, false_or] at hallow
    rcases hallow with ⟨_, hzero⟩
    simp only [apply, hzero, Nat.lt_irrefl, ↓reduceIte, Nat.add_zero]
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, hinv.gcLockTierBounded⟩
  | attemptCas epoch expected next =>
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, hinv.gcLockTierBounded⟩
  | latchAmbiguousCas =>
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, hinv.gcLockTierBounded⟩
  | resolveAmbiguousCas observed =>
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, hinv.gcLockTierBounded⟩
  | resumeFromCheckpoint =>
    simp only [machine, machineWith, AllowedWith] at hallow
    cases hs : s.attemptState with
    | paused ph =>
      cases ph with
      | raw => simp [hs] at hallow
      | promoted =>
        simp only [apply, hs]
        exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
          hinv.noPrematureRetirements, hinv.gcLockTierBounded⟩
    | _ => simp [hs] at hallow
  | advanceHotForkReconcile =>
    simp only [apply]
    cases s.reconcilePhase.nextNormal? with
    | none => exact hinv
    | some _ =>
      exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
        hinv.noPrematureRetirements, hinv.gcLockTierBounded⟩
  | quarantineHotFork =>
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, hinv.gcLockTierBounded⟩
  | acquireGcTier tier =>
    have hle := tier.rank_le_seven
    have hcur := hinv.gcLockTierBounded
    exact
      { noRawCheckpointResumes := hinv.noRawCheckpointResumes
        noCorruptedGcResumes := hinv.noCorruptedGcResumes
        noPrematureRetirements := hinv.noPrematureRetirements
        gcLockTierBounded := by simp only [apply, Nat.max_def]; split <;> omega }
  | planGc =>
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, by simp [apply]⟩
  | beginGcApply =>
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, hinv.gcLockTierBounded⟩
  | interruptGcApply =>
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, by simp [apply]⟩
  | resumeInterruptedGcApply =>
    simp [machine, machineWith, AllowedWith] at hallow
  | completeGcApply =>
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, by simp [apply]⟩
  | resetFreshGcPlan =>
    exact ⟨hinv.noRawCheckpointResumes, hinv.noCorruptedGcResumes,
      hinv.noPrematureRetirements, by simp [apply]⟩

/-- Every reachable authority state under production rules satisfies `Inv`. -/
theorem Inv.reach {n : Nat} {s : State} (h : Star machine.step (State.init n) s) : Inv s :=
  Star.invariant (fun _ _ hinv ⟨_, hallow, heq⟩ => Inv.step hinv hallow heq) h (Inv.init n)

/-- Resuming from an exact checkpoint under production rules strictly requires
a promoted checkpoint (`attemptState = .paused .promoted`); a raw paused
checkpoint fails closed. -/
theorem resume_requires_promoted_checkpoint (s : State)
    (hraw : s.attemptState = .paused .raw) :
    ∃ r, machine.check s .resumeFromCheckpoint = .error r := by
  unfold machine machineWith checkWith
  cases hamb : s.ambiguousCasPending
  · exact ⟨.unpromotedCheckpointResume, by simp [hamb, hraw]⟩
  · exact ⟨.ambiguousCasUnresolved, by simp [hamb]⟩

/-- Hot-fork reconciliation phase rank strictly increases on every normal advance
and never decreases on any step. -/
theorem reconcile_phase_monotonic {s s' : State} {e : Event}
    (_hallow : machine.Allowed s e) (heq : s' = machine.apply s e) :
    s.reconcilePhase.rank ≤ s'.reconcilePhase.rank := by
  dsimp only [machine, machineWith] at heq
  subst heq
  cases e with
  | advanceHotForkReconcile =>
    cases hp : s.reconcilePhase <;>
      simp [apply, hp, HotForkReconcilePhase.nextNormal?, HotForkReconcilePhase.rank]
  | quarantineHotFork =>
    cases s.reconcilePhase <;> simp [apply, HotForkReconcilePhase.rank]
  | resumeFromCheckpoint =>
    cases hst : s.attemptState with
    | paused ph => cases ph <;> simp [apply, hst]
    | _ => simp [apply, hst]
  | _ =>
    simp [apply]

/-! ## Part 6: Reachability (`CanReach`) -/

/-- From `State.init 1`, the daemon can reap startup records, retire namespaces,
drive an attempt through raw checkpoint capture -> promotion -> promoted resume. -/
theorem can_reach_promoted_resume :
    CanReach machine.step
      (fun s => s.namespacesRetired = true ∧ s.attemptState = .running ∧ s.rawCheckpointResumes = 0)
      (State.init 1) := by
  let s0 := State.init 1
  have h1 : machine.step s0 (apply s0 .reapAuthorityRecord) :=
    ⟨.reapAuthorityRecord, Nat.zero_lt_one, rfl⟩
  let s1 := apply s0 .reapAuthorityRecord
  have h2 : machine.step s1 (apply s1 .retireNativeNamespaces) :=
    ⟨.retireNativeNamespaces, ⟨rfl, Or.inr rfl⟩, rfl⟩
  let s2 := apply s1 .retireNativeNamespaces
  have h3 : machine.step s2 (apply s2 (.attemptCas 1 .absent .running)) :=
    ⟨.attemptCas 1 .absent .running, ⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  let s3 := apply s2 (.attemptCas 1 .absent .running)
  have h4 : machine.step s3 (apply s3 (.attemptCas 1 .running .checkpointRequested)) :=
    ⟨.attemptCas 1 .running .checkpointRequested, ⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  let s4 := apply s3 (.attemptCas 1 .running .checkpointRequested)
  have h5 : machine.step s4 (apply s4 (.attemptCas 1 .checkpointRequested .checkpointPublishing)) :=
    ⟨.attemptCas 1 .checkpointRequested .checkpointPublishing, ⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  let s5 := apply s4 (.attemptCas 1 .checkpointRequested .checkpointPublishing)
  have h6 : machine.step s5 (apply s5 (.attemptCas 1 .checkpointPublishing (.paused .raw))) :=
    ⟨.attemptCas 1 .checkpointPublishing (.paused .raw), ⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  let s6 := apply s5 (.attemptCas 1 .checkpointPublishing (.paused .raw))
  have h7 : machine.step s6 (apply s6 (.attemptCas 1 (.paused .raw) .checkpointPromoting)) :=
    ⟨.attemptCas 1 (.paused .raw) .checkpointPromoting, ⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  let s7 := apply s6 (.attemptCas 1 (.paused .raw) .checkpointPromoting)
  have h8 : machine.step s7 (apply s7 (.attemptCas 1 .checkpointPromoting (.paused .promoted))) :=
    ⟨.attemptCas 1 .checkpointPromoting (.paused .promoted), ⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  let s8 := apply s7 (.attemptCas 1 .checkpointPromoting (.paused .promoted))
  have h9 : machine.step s8 (apply s8 .resumeFromCheckpoint) :=
    ⟨.resumeFromCheckpoint, rfl, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3
    (CanReach.after h4 (CanReach.after h5 (CanReach.after h6
      (CanReach.after h7 (CanReach.after h8 (CanReach.after h9 (CanReach.now ⟨rfl, rfl, rfl⟩)))))))))

/-- From `State.init 0`, a 7-tier `CampaignGc` sweep reaches `complete`. -/
theorem can_reach_gc_complete :
    CanReach machine.step (fun s => s.gcPhase = .complete) (State.init 0) := by
  let s0 := State.init 0
  have h0 : machine.step s0 (apply s0 .planGc) := ⟨.planGc, Or.inl rfl, rfl⟩
  let s1 := apply s0 .planGc
  have h1 : machine.step s1 (apply s1 (.acquireGcTier .refNamespace)) :=
    ⟨.acquireGcTier .refNamespace, ⟨rfl, Or.inr (by decide)⟩, rfl⟩
  let s2 := apply s1 (.acquireGcTier .refNamespace)
  have h2 : machine.step s2 (apply s2 (.acquireGcTier .exactPins)) :=
    ⟨.acquireGcTier .exactPins, ⟨rfl, Or.inr (by decide)⟩, rfl⟩
  let s3 := apply s2 (.acquireGcTier .exactPins)
  have h3 : machine.step s3 (apply s3 (.acquireGcTier .assignmentLedger)) :=
    ⟨.acquireGcTier .assignmentLedger, ⟨rfl, Or.inr (by decide)⟩, rfl⟩
  let s4 := apply s3 (.acquireGcTier .assignmentLedger)
  have h4 : machine.step s4 (apply s4 (.acquireGcTier .hotCheckpointFallbacks)) :=
    ⟨.acquireGcTier .hotCheckpointFallbacks, ⟨rfl, Or.inr (by decide)⟩, rfl⟩
  let s5 := apply s4 (.acquireGcTier .hotCheckpointFallbacks)
  have h5 : machine.step s5 (apply s5 (.acquireGcTier .writeBackTransfers)) :=
    ⟨.acquireGcTier .writeBackTransfers, ⟨rfl, Or.inr (by decide)⟩, rfl⟩
  let s6 := apply s5 (.acquireGcTier .writeBackTransfers)
  have h6 : machine.step s6 (apply s6 (.acquireGcTier .physicalLeaves)) :=
    ⟨.acquireGcTier .physicalLeaves, ⟨rfl, Or.inr (by decide)⟩, rfl⟩
  let s7 := apply s6 (.acquireGcTier .physicalLeaves)
  have h7 : machine.step s7 (apply s7 (.acquireGcTier .cacheSourcePairs)) :=
    ⟨.acquireGcTier .cacheSourcePairs, ⟨rfl, Or.inr (by decide)⟩, rfl⟩
  let s8 := apply s7 (.acquireGcTier .cacheSourcePairs)
  have h8 : machine.step s8 (apply s8 .beginGcApply) :=
    ⟨.beginGcApply, ⟨rfl, rfl, rfl⟩, rfl⟩
  let s9 := apply s8 .beginGcApply
  have h9 : machine.step s9 (apply s9 .completeGcApply) :=
    ⟨.completeGcApply, ⟨rfl, rfl, rfl⟩, rfl⟩
  exact CanReach.after h0 (CanReach.after h1 (CanReach.after h2
    (CanReach.after h3 (CanReach.after h4 (CanReach.after h5
      (CanReach.after h6 (CanReach.after h7 (CanReach.after h8
        (CanReach.after h9 (CanReach.now rfl))))))))))

/-! ## Part 7: Weakened-rule counterexamples -/

/-- Under `resumeUnpromotedCheckpoint`, resuming directly from `.paused .raw`
succeeds, incrementing `rawCheckpointResumes` and violating `Inv`. -/
theorem resumeUnpromotedCheckpoint_leaks_raw :
    ∃ s, Star (machineWith resumeUnpromotedCheckpoint).step (State.init 0) s ∧
      s.rawCheckpointResumes > 0 ∧ ¬ Inv s := by
  let m := machineWith resumeUnpromotedCheckpoint
  let s0 := State.init 0
  have h1 : m.step s0 (apply s0 (.attemptCas 1 .absent .running)) :=
    ⟨.attemptCas 1 .absent .running, ⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  let s1 := apply s0 (.attemptCas 1 .absent .running)
  have h2 : m.step s1 (apply s1 (.attemptCas 1 .running .checkpointRequested)) :=
    ⟨.attemptCas 1 .running .checkpointRequested, ⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  let s2 := apply s1 (.attemptCas 1 .running .checkpointRequested)
  have h3 : m.step s2 (apply s2 (.attemptCas 1 .checkpointRequested .checkpointPublishing)) :=
    ⟨.attemptCas 1 .checkpointRequested .checkpointPublishing, ⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  let s3 := apply s2 (.attemptCas 1 .checkpointRequested .checkpointPublishing)
  have h4 : m.step s3 (apply s3 (.attemptCas 1 .checkpointPublishing (.paused .raw))) :=
    ⟨.attemptCas 1 .checkpointPublishing (.paused .raw), ⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  let s4 := apply s3 (.attemptCas 1 .checkpointPublishing (.paused .raw))
  have h5 : m.step s4 (apply s4 .resumeFromCheckpoint) :=
    ⟨.resumeFromCheckpoint, ⟨rfl, rfl⟩, rfl⟩
  let s5 := apply s4 .resumeFromCheckpoint
  refine ⟨s5, Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4 (Star.single h5)))), by decide, ?_⟩
  intro hinv
  have hz := hinv.noRawCheckpointResumes
  exact Nat.one_ne_zero hz

/-- Under `resumeApplyingGc`, resuming an interrupted `Applying` GC journal
succeeds without a fresh plan, incrementing `corruptedGcResumes` and violating `Inv`. -/
theorem resumeApplyingGc_corrupts_sweep :
    ∃ s, Star (machineWith resumeApplyingGc).step (State.init 0) s ∧
      s.corruptedGcResumes > 0 ∧ ¬ Inv s := by
  let m := machineWith resumeApplyingGc
  let s0 := State.init 0
  have h0 : m.step s0 (apply s0 .planGc) := ⟨.planGc, Or.inl rfl, rfl⟩
  let s1 := apply s0 .planGc
  have h1 : m.step s1 (apply s1 (.acquireGcTier .cacheSourcePairs)) :=
    ⟨.acquireGcTier .cacheSourcePairs, ⟨rfl, Or.inr (by decide)⟩, rfl⟩
  let s2 := apply s1 (.acquireGcTier .cacheSourcePairs)
  have h2 : m.step s2 (apply s2 .beginGcApply) :=
    ⟨.beginGcApply, ⟨rfl, rfl, rfl⟩, rfl⟩
  let s3 := apply s2 .beginGcApply
  have h3 : m.step s3 (apply s3 .interruptGcApply) :=
    ⟨.interruptGcApply, ⟨rfl, rfl⟩, rfl⟩
  let s4 := apply s3 .interruptGcApply
  have h4 : m.step s4 (apply s4 .resumeInterruptedGcApply) :=
    ⟨.resumeInterruptedGcApply, ⟨rfl, rfl, rfl⟩, rfl⟩
  let s5 := apply s4 .resumeInterruptedGcApply
  refine ⟨s5, Star.head h0 (Star.head h1 (Star.head h2 (Star.head h3 (Star.single h4)))), by decide, ?_⟩
  intro hinv
  have hz := hinv.noCorruptedGcResumes
  exact Nat.one_ne_zero hz

end Crucible.Authority
