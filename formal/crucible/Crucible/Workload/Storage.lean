import Crucible.Core.Machine

/-!
# Crash-consistency and `fsync` durability primitives (`Crucible.Workload.Storage`)

Proven model of a crash-consistent write-ahead durable log (`DurableLog`) for
storage and stateful database workloads built on `Crucible.Workload`:

1. **State & Rules**: `WriteEntry`, `DurableLog` (`durableWrites`,
   `pendingWrites`, `allIssuedWrites`, `crashed`, `currentEpoch`), and `Rules`
   (including the weakened `dropDurableOnCrash` knob).
2. **Events & Refusals**: `write`, `fsync`, `discard`, `powerLoss`, `recover`.
3. **Guards & Transitions**: `Allowed`, `applyWith`, `check`, and `StepMachine`
   instances (`machineWith`, `machine`).
4. **Inductive Invariant (`Inv`)**: every durable or pending write was issued
   by an earlier `write` (`no_unwritten_durable_entry`), and a crashed log holds
   no volatile pending writes.
5. **Safety & Reachability Theorems**: `Inv.reach`,
   `fsynced_survives_power_loss`, `no_unwritten_durable_entry`, and
   `can_reach_recovered`.
6. **Weakened-Rules Counterexample**: `dropDurableOnCrash_loses_fsynced_write`
   proves that clearing durable writes on power loss destroys previously
   `fsync`-committed entries.
-/

namespace Crucible.Workload.Storage

open Crucible

/-! ## Part 1: State, entries, and rules -/

/-- One logical block write tracked by `DurableLog`. -/
structure WriteEntry where
  /-- Logical block address. -/
  lba : Nat
  /-- Length of the write in bytes. -/
  lenBytes : Nat
  /-- Epoch in which the write was issued. -/
  epoch : Nat
  deriving DecidableEq, Repr, BEq

/-- Policy rules controlling crash-durability semantics. -/
structure Rules where
  /-- When `true`, `powerLoss` drops only volatile `pendingWrites` and
  preserves `durableWrites`. -/
  preserveDurableOnCrash : Bool := true
  deriving DecidableEq, Repr, BEq

/-- Standard crash-consistent durability rules. -/
def strictRules : Rules := {}

/-- Weakened rules that drop durable writes during power loss. -/
def dropDurableOnCrash : Rules := { preserveDurableOnCrash := false }

/-- State of a crash-consistent durable write log. -/
structure DurableLog where
  /-- Writes committed to stable storage via `fsync`. -/
  durableWrites : List WriteEntry := []
  /-- Volatile writes buffered in page cache awaiting `fsync`. -/
  pendingWrites : List WriteEntry := []
  /-- Ghost history of all writes ever issued to this log. -/
  allIssuedWrites : List WriteEntry := []
  /-- Whether the node is currently down following a power loss. -/
  crashed : Bool := false
  /-- Monotonic durability epoch incremented on `fsync` and `recover`. -/
  currentEpoch : Nat := 0
  deriving DecidableEq, Repr, BEq

namespace DurableLog

/-- Empty healthy durable log at epoch 0. -/
def init : DurableLog := {}

end DurableLog

/-! ## Part 2: Events and refusals -/

/-- Storage operations modeled by `DurableLog`. -/
inductive Event where
  /-- Issue a volatile write to `lba` of `lenBytes` (> 0). -/
  | write (lba lenBytes : Nat)
  /-- Atomically flush all buffered `pendingWrites` into `durableWrites`. -/
  | fsync
  /-- Discard un-flushed volatile writes targeting `lba`. -/
  | discard (lba : Nat)
  /-- Simulate sudden power loss, losing volatile `pendingWrites`. -/
  | powerLoss
  /-- Reboot and recover from durable storage after `powerLoss`. -/
  | recover
  deriving DecidableEq, Repr, BEq

/-- Structured refusal reasons returned by `check`. -/
inductive Refusal where
  /-- Operation requires a live (non-crashed) log. -/
  | logCrashed
  /-- Recovery was requested while the log was not crashed. -/
  | notCrashed
  /-- Zero-length write is rejected. -/
  | emptyWrite
  deriving DecidableEq, Repr, BEq

/-- Stable wire tag for a storage refusal. -/
def Refusal.tag : Refusal → String
  | .logCrashed => "log_crashed"
  | .notCrashed => "not_crashed"
  | .emptyWrite => "empty_write"

/-! ## Part 3: Guards, transitions, and `StepMachine` -/

/-- Guard predicate determining when `e` is allowed in `s`. -/
def Allowed (s : DurableLog) : Event → Prop
  | .write _ lenBytes => s.crashed = false ∧ 0 < lenBytes
  | .fsync => s.crashed = false
  | .discard _ => s.crashed = false
  | .powerLoss => s.crashed = false
  | .recover => s.crashed = true

instance instDecidableAllowed (s : DurableLog) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- Names the specific refusal when `Allowed s e` fails. -/
def refusalReason (s : DurableLog) : Event → Refusal
  | .write _ lenBytes =>
    if s.crashed then .logCrashed
    else if lenBytes == 0 then .emptyWrite
    else .logCrashed
  | .fsync => .logCrashed
  | .discard _ => .logCrashed
  | .powerLoss => .logCrashed
  | .recover => .notCrashed

/-- Executable guard check matching `Allowed`. -/
def check (s : DurableLog) (e : Event) : Except Refusal Unit :=
  checkWith Allowed refusalReason s e

/-- Every event accepted by `check` satisfies `Allowed`. -/
theorem check_sound (s : DurableLog) (e : Event) (hok : check s e = .ok ()) :
    Allowed s e :=
  (checkWith_iff).mp hok

/-- State transition parameterized by `rules`. -/
def applyWith (rules : Rules) (s : DurableLog) : Event → DurableLog
  | .write lba lenBytes =>
    let entry : WriteEntry := { lba, lenBytes, epoch := s.currentEpoch }
    { s with
      pendingWrites := s.pendingWrites ++ [entry]
      allIssuedWrites := s.allIssuedWrites ++ [entry] }
  | .fsync =>
    { s with
      durableWrites := s.durableWrites ++ s.pendingWrites
      pendingWrites := []
      currentEpoch := s.currentEpoch + 1 }
  | .discard lba =>
    { s with
      pendingWrites := s.pendingWrites.filter (fun w => w.lba != lba) }
  | .powerLoss =>
    { s with
      durableWrites := if rules.preserveDurableOnCrash then s.durableWrites else []
      pendingWrites := []
      crashed := true }
  | .recover =>
    { s with
      pendingWrites := []
      crashed := false
      currentEpoch := s.currentEpoch + 1 }

/-- Transition function under strict crash-consistency rules. -/
def apply (s : DurableLog) (e : Event) : DurableLog :=
  applyWith strictRules s e

/-- Guarded step machine parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine DurableLog Event Refusal where
  Allowed := Allowed
  apply := applyWith rules
  check := check
  check_sound := check_sound

/-- Standard crash-consistent `DurableLog` step machine. -/
def machine : StepMachine DurableLog Event Refusal :=
  machineWith strictRules

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant of a crash-consistent `DurableLog`. -/
structure Inv (s : DurableLog) : Prop where
  /-- Every durable entry was previously issued by a `write`. -/
  durable_issued : ∀ w ∈ s.durableWrites, w ∈ s.allIssuedWrites
  /-- Every pending entry was previously issued by a `write`. -/
  pending_issued : ∀ w ∈ s.pendingWrites, w ∈ s.allIssuedWrites
  /-- While crashed, no volatile pending writes remain buffered. -/
  crashed_clears_pending : s.crashed = true → s.pendingWrites = []

/-- The initial empty log satisfies `Inv`. -/
theorem inv_init : Inv DurableLog.init where
  durable_issued := by intro w hw; cases hw
  pending_issued := by intro w hw; cases hw
  crashed_clears_pending := by intro h; cases h

/-- Every allowed step under strict rules preserves `Inv`. -/
theorem inv_step {s : DurableLog} {e : Event} (hinv : Inv s) (hall : Allowed s e) :
    Inv (apply s e) := by
  cases e with
  | write lba lenBytes =>
    unfold apply applyWith strictRules
    refine ⟨?_, ?_, ?_⟩
    · intro w hw
      exact List.mem_append_left _ (hinv.durable_issued w hw)
    · intro w hw
      rcases List.mem_append.mp hw with hp | hnew
      · exact List.mem_append_left _ (hinv.pending_issued w hp)
      · exact List.mem_append_right _ hnew
    · intro hc
      simp [hall.1] at hc
  | fsync =>
    unfold apply applyWith strictRules
    refine ⟨?_, ?_, ?_⟩
    · intro w hw
      rcases List.mem_append.mp hw with hd | hp
      · exact hinv.durable_issued w hd
      · exact hinv.pending_issued w hp
    · intro w hw; cases hw
    · intro _; rfl
  | discard lba =>
    dsimp only [apply, applyWith, strictRules]
    refine ⟨hinv.durable_issued, ?_, ?_⟩
    · intro w hw
      exact hinv.pending_issued w (List.mem_filter.mp hw).1
    · intro hc
      rw [hall] at hc
      cases hc
  | powerLoss =>
    dsimp only [apply, applyWith, strictRules]
    refine ⟨hinv.durable_issued, ?_, ?_⟩
    · intro w hw; cases hw
    · intro _; rfl
  | recover =>
    dsimp only [apply, applyWith, strictRules]
    refine ⟨hinv.durable_issued, ?_, ?_⟩
    · intro w hw; cases hw
    · intro hc; cases hc

/-! ## Part 5: Safety and reachability theorems -/

/-- Every state reachable from `DurableLog.init` satisfies `Inv`. -/
theorem Inv.reach {s : DurableLog} (hreach : Star machine.step DurableLog.init s) : Inv s :=
  Star.invariant
    (fun _ _ hi ⟨_, hall, hnext⟩ => hnext ▸ inv_step hi hall)
    hreach
    inv_init

/-- No durable entry can ever exist unless it was issued by an earlier `write`. -/
theorem no_unwritten_durable_entry {s : DurableLog}
    (hreach : Star machine.step DurableLog.init s) (w : WriteEntry)
    (hdur : w ∈ s.durableWrites) :
    w ∈ s.allIssuedWrites :=
  (Inv.reach hreach).durable_issued w hdur

/-- Every write committed by `fsync` (whether previously durable or buffered in
`pendingWrites`) survives a subsequent `powerLoss` and `recover` intact. -/
theorem fsynced_survives_power_loss (s : DurableLog) (w : WriteEntry)
    (hw : w ∈ s.durableWrites ∨ w ∈ s.pendingWrites) :
    w ∈ (apply (apply (apply s .fsync) .powerLoss) .recover).durableWrites := by
  dsimp only [apply, applyWith, strictRules]
  simp only [↓reduceIte, List.mem_append]
  exact hw

/-- From any state (healthy or crashed), the log can reach a recovered,
non-crashed state. -/
theorem can_reach_recovered (s : DurableLog) :
    CanReach machine.step (fun t => t.crashed = false) s := by
  cases hc : s.crashed with
  | false =>
    exact CanReach.now hc
  | true =>
    have hstep : machine.step s (apply s .recover) := ⟨.recover, hc, rfl⟩
    exact CanReach.after hstep (CanReach.now rfl)

/-! ## Part 6: Weakened-rules counterexample -/

/-- Weakened-rule counterexample: under `dropDurableOnCrash`, a write that was
explicitly committed with `fsync` disappears after `powerLoss` + `recover`. -/
theorem dropDurableOnCrash_loses_fsynced_write :
    ∃ (w : WriteEntry) (sAfterFsync sAfterRecover : DurableLog),
      Star (machineWith dropDurableOnCrash).step DurableLog.init sAfterFsync ∧
      Star (machineWith dropDurableOnCrash).step sAfterFsync sAfterRecover ∧
      w ∈ sAfterFsync.durableWrites ∧
      w ∉ sAfterRecover.durableWrites := by
  let w : WriteEntry := { lba := 64, lenBytes := 4096, epoch := 0 }
  let events1 : List Event := [.write 64 4096, .fsync]
  let events2 : List Event := [.powerLoss, .recover]
  let s1 := run (applyWith dropDurableOnCrash) DurableLog.init events1
  let s2 := run (applyWith dropDurableOnCrash) s1 events2
  refine ⟨w, s1, s2, ?_, ?_, ?_, ?_⟩
  · exact star_run (allowed := Allowed) (apply := applyWith dropDurableOnCrash)
      (s := DurableLog.init) (events := events1) (by decide)
  · exact star_run (allowed := Allowed) (apply := applyWith dropDurableOnCrash)
      (s := s1) (events := events2) (by decide)
  · simp [s1, w, events1, run, applyWith, DurableLog.init]
  · simp [s2, s1, w, events1, events2, run, applyWith, dropDurableOnCrash, DurableLog.init]

end Crucible.Workload.Storage
