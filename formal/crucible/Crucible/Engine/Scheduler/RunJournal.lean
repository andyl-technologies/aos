import Crucible.Core.Machine

/-!
# Single-writer Run Journal (`RunJournal`) & 8 MiB size-and-stop-only sealing

Formal 6-part model of `RunJournal` matching:
* `crates/crucible/crucible-engine/src/scheduler/run_journal.rs`
* `crates/crucible/crucible-engine/src/scheduler/run_journal/segment.rs`

Sealing obeys **two rules only**:
1. Seal the open tail strictly before appending an entry that would push the
   canonical segment encoding past the 8 MiB target
   (`RUN_JOURNAL_SEAL_TARGET_BYTES = 8 * 1024 * 1024`).
2. Seal any non-empty open tail at the attempt's modeled stop (`sealAtModeledStop`).

Checkpoint, pause, fork, host wall-clock progression, and host worker count
never seal and never perturb segment identities or boundaries.

## Theorems

* `seal_target_is_8mib`: `RUN_JOURNAL_SEAL_TARGET_BYTES = 8388608`.
* `Inv.reach`: open tail never exceeds `sealTargetBytes`, every sealed segment
  is non-empty and bounded by `sealTargetBytes`, dense sequence accounting holds,
  and stopped journals carry an empty open tail.
* `checkpoint_preserves_journal`, `pause_preserves_journal`,
  `fork_preserves_journal`, `wall_clock_invariance`, `worker_count_invariance`:
  non-sealing operational/host events leave the journal state bit-identical.
* `sealing_invariant_under_non_sealing_ops`: inserting any sequence of
  checkpoint, pause, fork, wall-clock, or worker-count events yields the exact
  same sealed segments and open tail.
* `can_reach_stopped`: any open journal can cleanly seal at modeled stop.
* `sealOnPause_breaks_segment_invariance`: weakened-rules counterexample proving
  that sealing on pause splits one 8 MiB segment into two segments and breaks
  segment identity invariance.
-/

namespace Crucible.Engine.Scheduler.RunJournal

open Crucible

/-! ## Part 1: Constants, journal types, and rules -/

/-- Canonical 8 MiB target byte ceiling triggering size-based sealing
(`RUN_JOURNAL_SEAL_TARGET_BYTES = 8 * 1024 * 1024`). -/
def RUN_JOURNAL_SEAL_TARGET_BYTES : Nat := 8 * 1024 * 1024

/-- Hard maximum encoded size of one sealed segment (`16 MiB`). -/
def RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES : Nat := 16 * 1024 * 1024

/-- Maximum sealed segments permitted in one journal manifest (`4095`). -/
def MAX_RUN_JOURNAL_SEALED_SEGMENTS : Nat := 4095

/-- `RUN_JOURNAL_SEAL_TARGET_BYTES` is exact 8 MiB (`8_388_608` bytes). -/
theorem seal_target_is_8mib : RUN_JOURNAL_SEAL_TARGET_BYTES = 8388608 := rfl

/-- One dense entry recorded in the Run Journal. -/
structure JournalEntry where
  /-- Dense monotonic sequence number. -/
  seq : Nat
  /-- Canonical encoded byte footprint (`0 < encodedBytes ≤ sealTargetBytes`). -/
  encodedBytes : Nat
  /-- Deterministic payload tag/digest. -/
  payloadTag : Nat
  deriving DecidableEq, Repr

/-- One immutable sealed journal segment. -/
structure SealedSegment where
  /-- First dense sequence number in this segment. -/
  firstSeq : Nat
  /-- Number of dense entries in this segment. -/
  entryCount : Nat
  /-- Exact canonical byte size of this segment. -/
  encodedBytes : Nat
  /-- Entries sealed into this segment. -/
  entries : List JournalEntry
  deriving DecidableEq, Repr

/-- Policy knobs for Run Journal sealing. Default rules obey size-and-stop-only
sealing; `sealOnPause` models the bug of flushing/sealing on operational pause. -/
structure Rules where
  /-- Weakened bug knob: if `true`, operational `pause` seals a non-empty open tail. -/
  sealOnOperationalPause : Bool := false
  deriving DecidableEq, Repr

/-- Weakened rule set that erroneously seals on pause. -/
def sealOnPause : Rules := { sealOnOperationalPause := true }

/-- Complete state of a single-writer `RunJournal`. -/
structure State where
  /-- Configured seal target ceiling (default `RUN_JOURNAL_SEAL_TARGET_BYTES`). -/
  sealTargetBytes : Nat
  /-- Next dense sequence number. -/
  nextSeq : Nat
  /-- Immutable sealed segments emitted so far. -/
  sealedSegments : List SealedSegment
  /-- Unsealed open tail entries carried by value across checkpoints/forks. -/
  openTail : List JournalEntry
  /-- Exact encoded byte total of `openTail`. -/
  openTailBytes : Nat
  /-- Whether `sealAtModeledStop` has finalized the journal. -/
  stopped : Bool
  deriving DecidableEq, Repr

/-- Initial empty Run Journal with configurable seal target (defaults to 8 MiB). -/
def State.init (sealTargetBytes : Nat := RUN_JOURNAL_SEAL_TARGET_BYTES) : State where
  sealTargetBytes := sealTargetBytes
  nextSeq := 0
  sealedSegments := []
  openTail := []
  openTailBytes := 0
  stopped := false

/-- Seals a non-empty open tail into a `SealedSegment`. -/
def sealTail (tail : List JournalEntry) (tailBytes : Nat) : Option SealedSegment :=
  match tail with
  | [] => none
  | first :: _ =>
    some
      { firstSeq := first.seq
        entryCount := tail.length
        encodedBytes := tailBytes
        entries := tail }

/-! ## Part 2: Events and refusals -/

/-- Events observed by `RunJournal`. -/
inductive Event where
  /-- Append one encoded entry (seals prior open tail iff adding it exceeds `sealTargetBytes`). -/
  | appendEntry (encodedBytes payloadTag : Nat)
  /-- Operational checkpoint capture (must NEVER seal). -/
  | checkpoint
  /-- Operational pause (must NEVER seal under production rules). -/
  | pause
  /-- Hot-fork capture (must NEVER seal). -/
  | fork
  /-- Host wall-clock tick (must NEVER perturb journal state or sealing). -/
  | wallClockTick (hostNs : Nat)
  /-- Host worker-count change (must NEVER perturb journal state or sealing). -/
  | workerCountChange (workerCount : Nat)
  /-- Modeled attempt stop: seals any non-empty open tail and closes the journal. -/
  | sealAtModeledStop
  deriving DecidableEq, Repr

/-- Whether an event is a non-sealing operational/host observation. -/
def Event.isNonSealingOp : Event → Bool
  | .checkpoint => true
  | .pause => true
  | .fork => true
  | .wallClockTick _ => true
  | .workerCountChange _ => true
  | _ => false

/-- Typed refusal reasons matching `RunJournalError`. -/
inductive Refusal where
  /-- Seal target must be strictly positive. -/
  | invalidSealTarget
  /-- Journal has already sealed at modeled stop. -/
  | alreadyStopped
  /-- Entry byte size must be strictly positive. -/
  | emptyEntry
  /-- Single entry exceeds `sealTargetBytes` (`EntryExceedsSealTarget`). -/
  | entryExceedsSealTarget
  /-- Sealed segment count would exceed `MAX_RUN_JOURNAL_SEALED_SEGMENTS`. -/
  | segmentManifestLimitExceeded
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .appendEntry encodedBytes _ =>
    0 < s.sealTargetBytes ∧
      s.stopped = false ∧
      0 < encodedBytes ∧
      encodedBytes ≤ s.sealTargetBytes ∧
      (s.openTail = [] ∨ s.openTailBytes + encodedBytes ≤ s.sealTargetBytes ∨
        s.sealedSegments.length < MAX_RUN_JOURNAL_SEALED_SEGMENTS)
  | .checkpoint => True
  | .pause => True
  | .fork => True
  | .wallClockTick _ => True
  | .workerCountChange _ => True
  | .sealAtModeledStop =>
    s.stopped = false ∧
      (s.openTail = [] ∨ s.sealedSegments.length < MAX_RUN_JOURNAL_SEALED_SEGMENTS)

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .appendEntry encodedBytes _ =>
    if s.sealTargetBytes = 0 then .error .invalidSealTarget
    else if s.stopped then .error .alreadyStopped
    else if encodedBytes = 0 then .error .emptyEntry
    else if s.sealTargetBytes < encodedBytes then .error .entryExceedsSealTarget
    else if !s.openTail.isEmpty && s.sealTargetBytes < s.openTailBytes + encodedBytes &&
        !(s.sealedSegments.length < MAX_RUN_JOURNAL_SEALED_SEGMENTS) then
      .error .segmentManifestLimitExceeded
    else
      .ok ()
  | .checkpoint => .ok ()
  | .pause => .ok ()
  | .fork => .ok ()
  | .wallClockTick _ => .ok ()
  | .workerCountChange _ => .ok ()
  | .sealAtModeledStop =>
    if s.stopped then .error .alreadyStopped
    else if !s.openTail.isEmpty && !(s.sealedSegments.length < MAX_RUN_JOURNAL_SEALED_SEGMENTS) then
      .error .segmentManifestLimitExceeded
    else
      .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | appendEntry encodedBytes payloadTag =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i htarget
      split at h
      · cases h
      · rename_i hstop
        have hstop' : s.stopped = false := by cases hs : s.stopped <;> simp_all
        split at h
        · cases h
        · rename_i hzero
          split at h
          · cases h
          · rename_i hle
            split at h
            · cases h
            · rename_i hlim
              refine ⟨by omega, hstop', by omega, by omega, ?_⟩
              cases htail : s.openTail with
              | nil => exact .inl rfl
              | cons _ _ =>
                by_cases hfit : s.openTailBytes + encodedBytes ≤ s.sealTargetBytes
                · exact .inr (.inl hfit)
                · by_cases hlt : s.sealedSegments.length < MAX_RUN_JOURNAL_SEALED_SEGMENTS
                  · exact .inr (.inr hlt)
                  · exfalso
                    apply hlim
                    simp only [htail, List.isEmpty_cons, Bool.not_false, Bool.true_and,
                      Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true']
                    exact ⟨by omega, decide_eq_false hlt⟩
  | checkpoint => trivial
  | pause => trivial
  | fork => trivial
  | wallClockTick _ => trivial
  | workerCountChange _ => trivial
  | sealAtModeledStop =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hstop
      have hstop' : s.stopped = false := by cases hs : s.stopped <;> simp_all
      split at h
      · cases h
      · rename_i hlim
        refine ⟨hstop', ?_⟩
        cases htail : s.openTail with
        | nil => exact .inl rfl
        | cons _ _ =>
          by_cases hlt : s.sealedSegments.length < MAX_RUN_JOURNAL_SEALED_SEGMENTS
          · exact .inr hlt
          · exfalso
            apply hlim
            simp only [htail, List.isEmpty_cons, Bool.not_false, Bool.true_and,
              Bool.not_eq_true']
            exact decide_eq_false hlt

/-- Total transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .appendEntry encodedBytes payloadTag =>
    let entry : JournalEntry := { seq := s.nextSeq, encodedBytes, payloadTag }
    if !s.openTail.isEmpty && s.openTailBytes + encodedBytes > s.sealTargetBytes then
      let sealed :=
        match sealTail s.openTail s.openTailBytes with
        | some seg => s.sealedSegments ++ [seg]
        | none => s.sealedSegments
      { s with
        nextSeq := s.nextSeq + 1
        sealedSegments := sealed
        openTail := [entry]
        openTailBytes := encodedBytes }
    else
      { s with
        nextSeq := s.nextSeq + 1
        openTail := s.openTail ++ [entry]
        openTailBytes := s.openTailBytes + encodedBytes }
  | .checkpoint => s
  | .pause =>
    if rules.sealOnOperationalPause then
      match sealTail s.openTail s.openTailBytes with
      | some seg =>
        { s with
          sealedSegments := s.sealedSegments ++ [seg]
          openTail := []
          openTailBytes := 0 }
      | none => s
    else
      s
  | .fork => s
  | .wallClockTick _ => s
  | .workerCountChange _ => s
  | .sealAtModeledStop =>
    let sealed :=
      match sealTail s.openTail s.openTailBytes with
      | some seg => s.sealedSegments ++ [seg]
      | none => s.sealedSegments
    { s with
      sealedSegments := sealed
      openTail := []
      openTailBytes := 0
      stopped := true }

/-- Production transition function (size-and-stop-only sealing). -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `RunJournal` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Sum of encoded byte lengths across a list of entries. -/
def entriesBytes (xs : List JournalEntry) : Nat :=
  (xs.map (·.encodedBytes)).sum

/-- Total entry count across all sealed segments. -/
def sealedEntryCount (segs : List SealedSegment) : Nat :=
  (segs.map (·.entryCount)).sum

/-- Inductive invariant of `RunJournal`. -/
structure Inv (s : State) : Prop where
  /-- Seal target is strictly positive. -/
  targetPos : 0 < s.sealTargetBytes
  /-- Open tail never exceeds `sealTargetBytes`. -/
  openTailBounded : s.openTailBytes ≤ s.sealTargetBytes
  /-- `openTailBytes` tracks exact encoded bytes of `openTail`. -/
  openTailBytesExact : s.openTailBytes = entriesBytes s.openTail
  /-- Every sealed segment is non-empty and fits within `sealTargetBytes`. -/
  sealedWellFormed : ∀ seg ∈ s.sealedSegments, seg.entries ≠ [] ∧ seg.encodedBytes ≤ s.sealTargetBytes
  /-- A stopped journal has no unsealed open tail. -/
  stoppedEmptyTail : s.stopped = true → s.openTail = [] ∧ s.openTailBytes = 0
  /-- Total entries across sealed segments plus open tail equals `nextSeq`. -/
  denseTotalCount : sealedEntryCount s.sealedSegments + s.openTail.length = s.nextSeq

private theorem entriesBytes_append (xs ys : List JournalEntry) :
    entriesBytes (xs ++ ys) = entriesBytes xs + entriesBytes ys := by
  simp [entriesBytes, List.map_append, List.sum_append]

private theorem sealedEntryCount_append (xs ys : List SealedSegment) :
    sealedEntryCount (xs ++ ys) = sealedEntryCount xs + sealedEntryCount ys := by
  simp [sealedEntryCount, List.map_append, List.sum_append]

/-! ## Part 5: Safety, invariance, and liveness theorems -/

/-- Initial empty journal with positive target satisfies `Inv`. -/
theorem Inv.init {target : Nat} (htarget : 0 < target) : Inv (State.init target) where
  targetPos := htarget
  openTailBounded := Nat.zero_le _
  openTailBytesExact := rfl
  sealedWellFormed := by intro seg h; cases h
  stoppedEmptyTail := by intro h; cases h
  denseTotalCount := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : RunJournal.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | appendEntry encodedBytes payloadTag =>
    rcases hallow with ⟨htarget, hstop, _, hle, _⟩
    dsimp only [applyWith]
    by_cases hroll : (!s.openTail.isEmpty && s.openTailBytes + encodedBytes > s.sealTargetBytes) = true
    · simp only [hroll, ↓reduceIte]
      cases htail : s.openTail with
      | nil =>
        simp [htail] at hroll
      | cons first rest =>
        simp only [sealTail]
        refine
          { targetPos := hinv.targetPos
            openTailBounded := hle
            openTailBytesExact := by simp [entriesBytes]
            sealedWellFormed := ?_
            stoppedEmptyTail := by intro h; rw [hstop] at h; cases h
            denseTotalCount := ?_ }
        · intro seg hseg
          rcases List.mem_append.mp hseg with hold | hnew
          · exact hinv.sealedWellFormed seg hold
          · simp only [List.mem_singleton] at hnew
            subst hnew
            exact ⟨(by intro h; cases h), hinv.openTailBounded⟩
        · rw [sealedEntryCount_append]
          simp only [sealedEntryCount, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil,
            Nat.add_zero, List.length_singleton]
          have hcnt := hinv.denseTotalCount
          unfold sealedEntryCount at hcnt
          rw [htail] at hcnt
          omega
    · simp only [hroll, Bool.false_eq_true, ↓reduceIte]
      have hfit : s.openTailBytes + encodedBytes ≤ s.sealTargetBytes := by
        cases htail : s.openTail with
        | nil =>
          have hzero : s.openTailBytes = 0 := by
            rw [hinv.openTailBytesExact, htail]; rfl
          omega
        | cons _ _ =>
          by_cases hgt : s.openTailBytes + encodedBytes > s.sealTargetBytes
          · exfalso; apply hroll; simp [htail, hgt]
          · omega
      refine
        { targetPos := hinv.targetPos
          openTailBounded := hfit
          openTailBytesExact := by
            rw [entriesBytes_append, ← hinv.openTailBytesExact]
            simp [entriesBytes]
          sealedWellFormed := hinv.sealedWellFormed
          stoppedEmptyTail := by intro h; rw [hstop] at h; cases h
          denseTotalCount := by
            simp only [List.length_append, List.length_singleton]
            have hcnt := hinv.denseTotalCount
            omega }
  | checkpoint => exact hinv
  | pause => exact hinv
  | fork => exact hinv
  | wallClockTick _ => exact hinv
  | workerCountChange _ => exact hinv
  | sealAtModeledStop =>
    dsimp only [applyWith]
    cases htail : s.openTail with
    | nil =>
      simp only [sealTail]
      exact
        { targetPos := hinv.targetPos
          openTailBounded := Nat.zero_le _
          openTailBytesExact := rfl
          sealedWellFormed := hinv.sealedWellFormed
          stoppedEmptyTail := fun _ => ⟨rfl, rfl⟩
          denseTotalCount := by
            have hcnt := hinv.denseTotalCount
            rw [htail] at hcnt
            exact hcnt }
    | cons first rest =>
      simp only [sealTail]
      refine
        { targetPos := hinv.targetPos
          openTailBounded := Nat.zero_le _
          openTailBytesExact := rfl
          sealedWellFormed := ?_
          stoppedEmptyTail := fun _ => ⟨rfl, rfl⟩
          denseTotalCount := ?_ }
      · intro seg hseg
        rcases List.mem_append.mp hseg with hold | hnew
        · exact hinv.sealedWellFormed seg hold
        · simp only [List.mem_singleton] at hnew
          subst hnew
          exact ⟨(by intro h; cases h), hinv.openTailBounded⟩
      · rw [sealedEntryCount_append]
        simp only [sealedEntryCount, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil,
          Nat.add_zero, List.length_nil]
        have hcnt := hinv.denseTotalCount
        unfold sealedEntryCount at hcnt
        rw [htail] at hcnt
        omega

/-- Every reachable journal state satisfies `Inv`. -/
theorem Inv.reach {target : Nat} (htarget : 0 < target) {s : State}
    (r : Star RunJournal.step (State.init target) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init htarget)

/-- Operational checkpoint never seals or alters `RunJournal`. -/
theorem checkpoint_preserves_journal (s : State) : apply s .checkpoint = s := rfl

/-- Operational pause never seals or alters `RunJournal`. -/
theorem pause_preserves_journal (s : State) : apply s .pause = s := rfl

/-- Hot-fork never seals or alters `RunJournal`. -/
theorem fork_preserves_journal (s : State) : apply s .fork = s := rfl

/-- Wall-clock progression never seals or alters `RunJournal`. -/
theorem wall_clock_invariance (s : State) (hostNs : Nat) :
    apply s (.wallClockTick hostNs) = s := rfl

/-- Worker-count changes never seal or alter `RunJournal`. -/
theorem worker_count_invariance (s : State) (workerCount : Nat) :
    apply s (.workerCountChange workerCount) = s := rfl

/-- **Size-and-stop-only sealing invariance**: applying any sequence of
non-sealing operational or host events (`checkpoint`, `pause`, `fork`,
`wallClockTick`, `workerCountChange`) leaves `State` bit-identical. -/
theorem sealing_invariant_under_non_sealing_ops (s : State) (ops : List Event)
    (hnon : ∀ e ∈ ops, e.isNonSealingOp = true) :
    ops.foldl apply s = s := by
  induction ops generalizing s with
  | nil => rfl
  | cons e rest ih =>
    have he := hnon e List.mem_cons_self
    have hnoop : apply s e = s := by
      cases e <;> simp [Event.isNonSealingOp] at he <;> rfl
    simp only [List.foldl_cons, hnoop]
    exact ih s (fun x hx => hnon x (List.mem_cons_of_mem e hx))

/-- Liveness: any open journal with room in the manifest can cleanly seal at modeled stop. -/
theorem can_reach_stopped (s : State) (hopen : s.stopped = false)
    (hroom : s.openTail = [] ∨ s.sealedSegments.length < MAX_RUN_JOURNAL_SEALED_SEGMENTS) :
    CanReach RunJournal.step (fun t => t.stopped = true ∧ t.openTail = []) s := by
  let s1 := apply s .sealAtModeledStop
  have h1 : RunJournal.step s s1 := ⟨.sealAtModeledStop, ⟨hopen, hroom⟩, rfl⟩
  exact CanReach.after h1 (CanReach.now ⟨rfl, rfl⟩)

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `sealOnPause`, inserting an operational `pause` between two small
appends produces 2 sealed segments instead of 1, breaking segment identity
invariance compared to the uninterrupted run. -/
theorem sealOnPause_breaks_segment_invariance :
    let straight := [Event.appendEntry 100 1, Event.appendEntry 100 2, Event.sealAtModeledStop]
    let paused := [Event.appendEntry 100 1, Event.pause, Event.appendEntry 100 2, Event.sealAtModeledStop]
    (straight.foldl (applyWith {}) (State.init RUN_JOURNAL_SEAL_TARGET_BYTES)).sealedSegments =
      (paused.foldl (applyWith {}) (State.init RUN_JOURNAL_SEAL_TARGET_BYTES)).sealedSegments ∧
    (straight.foldl (applyWith sealOnPause) (State.init RUN_JOURNAL_SEAL_TARGET_BYTES)).sealedSegments ≠
      (paused.foldl (applyWith sealOnPause) (State.init RUN_JOURNAL_SEAL_TARGET_BYTES)).sealedSegments := by
  decide

end Crucible.Engine.Scheduler.RunJournal
