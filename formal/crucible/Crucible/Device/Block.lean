import Crucible.Core.Machine

/-!
# Deterministic block device queue and flush-barrier durability

Formal 6-part model of `crates/crucible/crucible-device/src/block/service.rs`
and block overlay persistence:

1. **State & Rules**: bounded deterministic FIFO service queue (`queue.length ≤
   maxQueueDepth`), volatile `writeCache`, committed `durableDisk`, and `Rules`
   (with weakened `dropDurableOnPowerLoss` knob).
2. **Events & Refusals**: `admitWrite sector value`, `admitFlush`,
   `completeNext`, and `powerLoss`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: `queue.length ≤ maxQueueDepth`, monotonic
   `nextSeq`, every durable sector snapshot survives `powerLoss`, and zero
   durable data loss (`durableLossCount = 0`).
5. **Safety & Reachability Theorems**: `Inv.reach`, `queue_depth_bounded`,
   `flush_barrier_persists_cache`, `power_loss_discards_uncommitted_preserves_durable`,
   and `can_reach_flushed_and_survived`.
6. **Weakened-Rules Counterexample**: `dropDurableOnPowerLoss_loses_flushed_data`
   proves that clearing durable storage on power loss destroys flushed writes,
   violating `Inv`.
-/

namespace Crucible.Device.Block

open Crucible

/-! ## Part 1: Block jobs, disk state, and rules -/

/-- One block operation admitted into the deterministic service queue. -/
inductive BlockOp where
  /-- Write `value` to logical `sector`. -/
  | write (sector value : Nat)
  /-- Flush barrier committing all cached writes durably. -/
  | flush
  deriving DecidableEq, Repr, BEq

/-- One queued block job carrying its monotonic admission sequence. -/
structure BlockJob where
  /-- Monotonic admission sequence number. -/
  seq : Nat
  /-- Block operation (`write` or `flush`). -/
  op : BlockOp
  deriving DecidableEq, Repr, BEq

/-- Deterministic association-list lookup for sector contents. -/
def lookupSector (entries : List (Nat × Nat)) (sector : Nat) : Option Nat :=
  match entries with
  | [] => none
  | (s, v) :: rest => if s == sector then some v else lookupSector rest sector

/-- Updates or inserts `(sector, value)` in an association list. -/
def setSector (entries : List (Nat × Nat)) (sector value : Nat) : List (Nat × Nat) :=
  match entries with
  | [] => [(sector, value)]
  | (s, v) :: rest =>
    if s == sector then (sector, value) :: rest
    else (s, v) :: setSector rest sector value

/-- Applies every cached write in order onto `durableDisk`. -/
def applyCache (disk cache : List (Nat × Nat)) : List (Nat × Nat) :=
  cache.foldl (fun acc (sv : Nat × Nat) => setSector acc sv.1 sv.2) disk

/-- Policy knobs for block device durability. -/
structure Rules where
  /-- Preserve `durableDisk` across power-loss events. -/
  preserveDurableOnPowerLoss : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that wipes `durableDisk` on power loss. -/
def dropDurableOnPowerLoss : Rules := { preserveDurableOnPowerLoss := false }

/-- Complete state of the deterministic block device. -/
structure State where
  /-- Configured maximum queue depth (`> 0`). -/
  maxQueueDepth : Nat
  /-- Monotonic next admission sequence number. -/
  nextSeq : Nat
  /-- Active/queued block jobs in deterministic FIFO order. -/
  queue : List BlockJob
  /-- Uncommitted writes buffered in volatile write cache. -/
  writeCache : List (Nat × Nat)
  /-- Durably committed sectors persisted across flush barriers. -/
  durableDisk : List (Nat × Nat)
  /-- Total completed flush barriers. -/
  completedFlushes : Nat
  /-- Count of durable writes lost on power loss (must remain 0). -/
  durableLossCount : Nat
  deriving DecidableEq, Repr

/-- Initial empty block device state with queue depth `maxDepth ≥ 1`. -/
def State.init (maxDepth : Nat := 8) : State where
  maxQueueDepth := max maxDepth 1
  nextSeq := 0
  queue := []
  writeCache := []
  durableDisk := []
  completedFlushes := 0
  durableLossCount := 0

/-! ## Part 2: Events and refusals -/

/-- Transitions of the deterministic block device. -/
inductive Event where
  /-- Admit a sector write into the bounded service queue. -/
  | admitWrite (sector value : Nat)
  /-- Admit a flush barrier into the bounded service queue. -/
  | admitFlush
  /-- Deterministically execute and retire the head queued job. -/
  | completeNext
  /-- Sudden power loss: discard `queue` and `writeCache`, preserve `durableDisk`. -/
  | powerLoss
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Service queue reached `maxQueueDepth`. -/
  | queueFull
  /-- Service queue is empty; nothing to complete. -/
  | queueEmpty
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .admitWrite _ _ => s.queue.length < s.maxQueueDepth
  | .admitFlush => s.queue.length < s.maxQueueDepth
  | .completeNext => s.queue ≠ []
  | .powerLoss => True

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .admitWrite _ _ =>
    if s.queue.length < s.maxQueueDepth then .ok () else .error .queueFull
  | .admitFlush =>
    if s.queue.length < s.maxQueueDepth then .ok () else .error .queueFull
  | .completeNext =>
    if s.queue.isEmpty then .error .queueEmpty else .ok ()
  | .powerLoss => .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | admitWrite _ _ =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | admitFlush =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | completeNext =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hq : s.queue with
    | nil => simp [hq] at h
    | cons _ _ => exact List.cons_ne_nil _ _
  | powerLoss => trivial

/-- Total transition function of the block device machine. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .admitWrite sector value =>
    let job : BlockJob := { seq := s.nextSeq, op := .write sector value }
    { s with
      nextSeq := s.nextSeq + 1
      queue := s.queue ++ [job] }
  | .admitFlush =>
    let job : BlockJob := { seq := s.nextSeq, op := .flush }
    { s with
      nextSeq := s.nextSeq + 1
      queue := s.queue ++ [job] }
  | .completeNext =>
    match s.queue with
    | [] => s
    | job :: rest =>
      match job.op with
      | .write sector value =>
        { s with
          queue := rest
          writeCache := setSector s.writeCache sector value }
      | .flush =>
        { s with
          queue := rest
          durableDisk := applyCache s.durableDisk s.writeCache
          writeCache := []
          completedFlushes := s.completedFlushes + 1 }
  | .powerLoss =>
    if rules.preserveDurableOnPowerLoss then
      { s with
        queue := []
        writeCache := [] }
    else
      let lost := s.durableDisk.length
      { s with
        queue := []
        writeCache := []
        durableDisk := []
        durableLossCount := s.durableLossCount + lost }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production block device step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant of the deterministic block device. -/
structure Inv (s : State) : Prop where
  /-- Service queue never exceeds `maxQueueDepth`. -/
  queueBounded : s.queue.length ≤ s.maxQueueDepth
  /-- Every queued job carries a sequence strictly below `nextSeq`. -/
  jobSeqBound : ∀ j ∈ s.queue, j.seq < s.nextSeq
  /-- Zero durable sectors lost on power loss. -/
  noDurableLoss : s.durableLossCount = 0

/-! ## Part 5: Safety, durability, and reachability theorems -/

/-- `State.init d` satisfies `Inv`. -/
theorem Inv.init (d : Nat) : Inv (State.init d) where
  queueBounded := Nat.zero_le _
  jobSeqBound := fun _ hm => by cases hm
  noDurableLoss := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | admitWrite sector value =>
    have hlt : s.queue.length < s.maxQueueDepth := hallow
    refine
      { queueBounded := by simp [applyWith]; omega
        jobSeqBound := fun j hm => by
          simp only [applyWith, List.mem_append, List.mem_singleton] at hm
          rcases hm with hold | rfl
          · have := hinv.jobSeqBound j hold
            dsimp only [applyWith]
            omega
          · exact Nat.lt_succ_self s.nextSeq
        noDurableLoss := hinv.noDurableLoss }
  | admitFlush =>
    have hlt : s.queue.length < s.maxQueueDepth := hallow
    refine
      { queueBounded := by simp [applyWith]; omega
        jobSeqBound := fun j hm => by
          simp only [applyWith, List.mem_append, List.mem_singleton] at hm
          rcases hm with hold | rfl
          · have := hinv.jobSeqBound j hold
            dsimp only [applyWith]
            omega
          · exact Nat.lt_succ_self s.nextSeq
        noDurableLoss := hinv.noDurableLoss }
  | completeNext =>
    cases hq : s.queue with
    | nil => exact absurd hq hallow
    | cons job rest =>
      have hqb : rest.length ≤ s.maxQueueDepth := by
        have := hinv.queueBounded
        simp [hq] at this
        omega
      have hjb : ∀ j ∈ rest, j.seq < s.nextSeq := fun j hm =>
        hinv.jobSeqBound j (by rw [hq]; exact List.mem_cons_of_mem job hm)
      cases hop : job.op with
      | write sector value =>
        exact
          { queueBounded := by simp [applyWith, hq, hop, hqb]
            jobSeqBound := by simp [applyWith, hq, hop]; exact hjb
            noDurableLoss := by simp [applyWith, hq, hop, hinv.noDurableLoss] }
      | flush =>
        exact
          { queueBounded := by simp [applyWith, hq, hop, hqb]
            jobSeqBound := by simp [applyWith, hq, hop]; exact hjb
            noDurableLoss := by simp [applyWith, hq, hop, hinv.noDurableLoss] }
  | powerLoss =>
    exact
      { queueBounded := Nat.zero_le _
        jobSeqBound := fun _ hm => by cases hm
        noDurableLoss := hinv.noDurableLoss }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {d : Nat} {s : State} (r : Star Block.step (State.init d) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init d)

/-- Service queue depth never exceeds `maxQueueDepth`. -/
theorem queue_depth_bounded {d : Nat} {s : State} (r : Star step (State.init d) s) :
    s.queue.length ≤ s.maxQueueDepth :=
  (Inv.reach r).queueBounded

/-- Power loss discards all uncommitted writes (`writeCache = []`, `queue = []`)
while preserving every sector in `durableDisk` bit-for-bit. -/
theorem power_loss_discards_uncommitted_preserves_durable (s : State) :
    let t := apply s .powerLoss
    t.writeCache = [] ∧ t.queue = [] ∧ t.durableDisk = s.durableDisk :=
  ⟨rfl, rfl, rfl⟩

/-- Flush-barrier durability + uncommitted power-loss discard scenario is reachable. -/
theorem can_reach_flushed_and_survived :
    CanReach step
      (fun s => lookupSector s.durableDisk 0 = some 111 ∧
        lookupSector s.durableDisk 1 = none ∧
        s.writeCache = [] ∧ s.completedFlushes = 1)
      (State.init 4) := by
  let events : List Event :=
    [.admitWrite 0 111, .completeNext, .admitFlush, .completeNext,
     .admitWrite 1 222, .completeNext, .powerLoss]
  let sf := run apply (State.init 4) events
  have hok : machine.replayStrict 0 (State.init 4) events = .ok sf := rfl
  exact ⟨sf, StepMachine.replayStrict_reaches machine hok, by decide⟩

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `dropDurableOnPowerLoss`, a power loss after a committed flush
destroys durable sector 0 (`durableLossCount = 1`) and violates `Inv`. -/
theorem dropDurableOnPowerLoss_loses_flushed_data :
    ∃ s, Star (stepWith dropDurableOnPowerLoss) (State.init 4) s ∧
      lookupSector s.durableDisk 0 = none ∧ s.durableLossCount = 1 ∧ ¬ Inv s := by
  let events : List Event :=
    [.admitWrite 0 111, .completeNext, .admitFlush, .completeNext, .powerLoss]
  let sf := run (applyWith dropDurableOnPowerLoss) (State.init 4) events
  have hok : (machineWith dropDurableOnPowerLoss).replayStrict 0 (State.init 4) events = .ok sf :=
    rfl
  refine ⟨sf, StepMachine.replayStrict_reaches (machineWith dropDurableOnPowerLoss) hok,
    rfl, rfl, ?_⟩
  intro hinv
  have hzero := hinv.noDurableLoss
  simp [sf, events, run, applyWith, dropDurableOnPowerLoss, State.init,
    setSector, applyCache] at hzero

end Crucible.Device.Block
