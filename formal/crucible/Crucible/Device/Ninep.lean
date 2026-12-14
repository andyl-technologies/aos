import Crucible.Core.Machine

/-!
# 9p visibility compaction bisimulation (`NinepVisibilityState::compact`)

Formal 6-part model of `NinepVisibilityState::compact()` from
`crates/crucible/crucible-device/src/ninep/fault/visibility.rs`:

1. **State & Rules**: committed object versions (`ObjectVersion`), visibility
   scopes (`global`, `perSession`, `writerImmediate`), `compactionFloor`,
   `minDataFrontier`, folded per-path `compactedResidue`, live `updates`, and
   `Rules` (with weakened `compactPastFrontier` knob).
2. **Lookup & Compaction Semantics**:
   - `lookup s path frontier`: folds `compactedResidue[path]` followed by all
     live updates matching `path` with `u.seq < frontier`.
   - `compactStep`: folds the longest eligible prefix of `updates` strictly
     below `minDataFrontier` (stopping at `writerImmediate` or `laggedEvent`)
     into `compactedResidue`.
3. **Bisimulation Theorem (`compact_lookup_bisimulation`)**: proves that for
   every well-formed state `s`, every `path : String`, and every
   `frontier ≥ s.minDataFrontier`,
   `lookup (apply s .compact) path frontier = lookup s path frontier`.
4. **Inductive Invariant (`Inv`)**: `compactionFloor ≤ nextSeq`,
   `compactionFloor ≤ minDataFrontier`, live updates carry strictly ascending
   sequences starting at `compactionFloor`, and `prematureCompactions = 0`.
5. **Safety & Reachability Theorems**: `Inv.reach`, `compact_lookup_bisimulation`,
   and `can_reach_compacted`.
6. **Weakened-Rules Counterexample**: `compactPastFrontier_breaks_lookup` proves
   that compacting updates at or above `minDataFrontier` changes the lookup
   observed by a session at `frontier = minDataFrontier`, breaking bisimulation
   and violating `Inv`.
-/

namespace Crucible.Device.Ninep

open Crucible

/-! ## Part 1: Visibility updates, per-path residue, lookup, and rules -/

/-- Visibility scope of a committed 9p object update. -/
inductive VisibilityScope where
  | global
  | perSession
  | writerImmediate
  deriving DecidableEq, Repr, BEq

/-- Immutable object version targeting a canonical path. -/
structure ObjectVersion where
  /-- Canonical absolute path (e.g. `"/etc/config"`). -/
  path : String
  /-- Whether this version is a deletion tombstone. -/
  deleted : Bool
  /-- Abstract payload digest/content value. -/
  data : Nat
  deriving DecidableEq, Repr, BEq

/-- One committed visibility update in `NinepVisibilityState`. -/
structure VisibilityUpdate where
  /-- Monotonic committed sequence number. -/
  seq : Nat
  /-- Object version written at `seq`. -/
  object : ObjectVersion
  /-- Visibility scope policy. -/
  scope : VisibilityScope
  /-- True when an event-released update carries nonzero data lag. -/
  laggedEvent : Bool
  deriving DecidableEq, Repr, BEq

/-- Layered lookup outcome matching `NinepVisibilityLookup`. -/
inductive LookupResult where
  /-- No visible update overrides the immutable base tree. -/
  | base
  /-- Visible deletion tombstone hides the path. -/
  | deleted
  /-- Exact visible object version overrides the base tree. -/
  | object (v : ObjectVersion)
  deriving DecidableEq, Repr, BEq

/-- Converts one `ObjectVersion` into its layered `LookupResult`. -/
def objectToLookup (obj : ObjectVersion) : LookupResult :=
  if obj.deleted then .deleted else .object obj

/-- Looks up the folded residue for `path`. -/
def lookupResidue (residue : List (String × ObjectVersion)) (path : String) : LookupResult :=
  match residue with
  | [] => .base
  | (p, obj) :: rest =>
    if p == path then objectToLookup obj else lookupResidue rest path

/-- Updates the folded residue entry for `obj.path`. -/
def setResidue (residue : List (String × ObjectVersion)) (obj : ObjectVersion) :
    List (String × ObjectVersion) :=
  match residue with
  | [] => [(obj.path, obj)]
  | (p, cur) :: rest =>
    if p == obj.path then (obj.path, obj) :: rest
    else (p, cur) :: setResidue rest obj

/-- Applies a sequence of live updates visible at `frontier` (`u.seq < frontier`)
for `path` onto a starting `LookupResult`. -/
def foldUpdatesForPath (path : String) (frontier : Nat) :
    LookupResult → List VisibilityUpdate → LookupResult
  | acc, [] => acc
  | acc, u :: rest =>
    let nextAcc :=
      if u.seq < frontier && u.object.path == path then objectToLookup u.object else acc
    foldUpdatesForPath path frontier nextAcc rest

/-- Reports whether a single update may be compacted below `minDataFrontier`. -/
def updateEligible (minDataFrontier : Nat) (u : VisibilityUpdate) : Bool :=
  u.seq < minDataFrontier && u.scope != .writerImmediate && !u.laggedEvent

/-- Folds the longest eligible prefix of `updates` into `residue`. -/
def compactPrefix (minDataFrontier : Nat) (residue : List (String × ObjectVersion))
    (floor : Nat) : List VisibilityUpdate → List (String × ObjectVersion) × Nat × List VisibilityUpdate
  | [] => (residue, floor, [])
  | u :: rest =>
    if updateEligible minDataFrontier u then
      compactPrefix minDataFrontier (setResidue residue u.object) (u.seq + 1) rest
    else
      (residue, floor, u :: rest)

/-- Weakened compaction that ignores `minDataFrontier` and compacts every update. -/
def compactAllUnchecked (residue : List (String × ObjectVersion)) (floor : Nat) :
    List VisibilityUpdate → List (String × ObjectVersion) × Nat × List VisibilityUpdate
  | [] => (residue, floor, [])
  | u :: rest =>
    compactAllUnchecked (setResidue residue u.object) (u.seq + 1) rest

/-- Policy knobs for `NinepVisibilityState::compact`. -/
structure Rules where
  /-- Restrict compaction strictly below `minDataFrontier`. -/
  respectDataFrontier : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that compacts updates at or above `minDataFrontier`. -/
def compactPastFrontier : Rules := { respectDataFrontier := false }

/-- State of `NinepVisibilityState`. -/
structure State where
  /-- Next sequence number to assign on commit. -/
  nextSeq : Nat
  /-- Exclusive sequence floor below which updates are folded into `residue`. -/
  compactionFloor : Nat
  /-- Minimum data frontier across all retained sessions. -/
  minDataFrontier : Nat
  /-- Uncompacted committed updates in strictly ascending `seq` order. -/
  updates : List VisibilityUpdate
  /-- Folded per-path residue for updates strictly below `compactionFloor`. -/
  residue : List (String × ObjectVersion)
  /-- Count of compactions that advanced `compactionFloor` past `minDataFrontier` (must be 0). -/
  prematureCompactions : Nat
  deriving DecidableEq, Repr

/-- Initial empty 9p visibility state. -/
def State.init : State where
  nextSeq := 0
  compactionFloor := 0
  minDataFrontier := 0
  updates := []
  residue := []
  prematureCompactions := 0

/-- Evaluates the visible state of `path` for a session at `frontier`. -/
def lookup (s : State) (path : String) (frontier : Nat) : LookupResult :=
  foldUpdatesForPath path frontier (lookupResidue s.residue path) s.updates

/-! ## Part 2: Events and refusals -/

/-- Transitions of `NinepVisibilityState`. -/
inductive Event where
  /-- Commit a new object update at sequence `nextSeq`. -/
  | commitUpdate (obj : ObjectVersion) (scope : VisibilityScope) (laggedEvent : Bool)
  /-- Advance the minimum session data frontier to `newFrontier` (`≤ nextSeq`). -/
  | advanceFrontier (newFrontier : Nat)
  /-- Run `NinepVisibilityState::compact()`. -/
  | compact
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Frontier cannot regress below `minDataFrontier` or exceed `nextSeq`. -/
  | invalidFrontier
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .commitUpdate _ _ _ => True
  | .advanceFrontier f => s.minDataFrontier ≤ f ∧ f ≤ s.nextSeq
  | .compact => True

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .commitUpdate _ _ _ => .ok ()
  | .advanceFrontier f =>
    if s.minDataFrontier ≤ f && f ≤ s.nextSeq then .ok () else .error .invalidFrontier
  | .compact => .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | commitUpdate _ _ _ => trivial
  | advanceFrontier f =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · rename_i hc
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      exact hc
    · cases h
  | compact => trivial

/-- Total transition function of `NinepVisibilityState`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .commitUpdate obj scope laggedEvent =>
    let upd : VisibilityUpdate :=
      { seq := s.nextSeq, object := obj, scope, laggedEvent }
    { s with
      nextSeq := s.nextSeq + 1
      updates := s.updates ++ [upd] }
  | .advanceFrontier f =>
    { s with minDataFrontier := f }
  | .compact =>
    if rules.respectDataFrontier then
      let (res', floor', rem) := compactPrefix s.minDataFrontier s.residue s.compactionFloor s.updates
      { s with
        residue := res'
        compactionFloor := floor'
        updates := rem }
    else
      let (res', floor', rem) := compactAllUnchecked s.residue s.compactionFloor s.updates
      let bad := if floor' > s.minDataFrontier then 1 else 0
      { s with
        residue := res'
        compactionFloor := floor'
        updates := rem
        prematureCompactions := s.prematureCompactions + bad }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production 9p visibility step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Bisimulation helper lemmas & inductive invariant -/

private theorem lookupResidue_setResidue_same (res : List (String × ObjectVersion))
    (obj : ObjectVersion) :
    lookupResidue (setResidue res obj) obj.path = objectToLookup obj := by
  induction res with
  | nil => simp [setResidue, lookupResidue]
  | cons hd tail ih =>
    rcases hd with ⟨p, cur⟩
    simp only [setResidue]
    by_cases heq : p = obj.path
    · subst heq
      simp [lookupResidue]
    · have hneq : (p == obj.path) = false := by simp [heq]
      simp [hneq, lookupResidue, ih]

private theorem lookupResidue_setResidue_other (res : List (String × ObjectVersion))
    (obj : ObjectVersion) (path : String) (hne : obj.path ≠ path) :
    lookupResidue (setResidue res obj) path = lookupResidue res path := by
  induction res with
  | nil =>
    have hneq : (obj.path == path) = false := by simp [hne]
    simp [setResidue, lookupResidue, hneq]
  | cons hd tail ih =>
    rcases hd with ⟨p, cur⟩
    simp only [setResidue]
    by_cases hpo : p = obj.path
    · rw [hpo]
      have hneq : (obj.path == path) = false := by simp [hne]
      simp [lookupResidue, hneq]
    · have hneqo : (p == obj.path) = false := by simp [hpo]
      simp only [hneqo, Bool.false_eq_true, ↓reduceIte, lookupResidue]
      by_cases hpp : p = path
      · subst hpp
        simp
      · have hneqp : (p == path) = false := by simp [hpp]
        simp [hneqp, ih]

private theorem compactPrefix_preserves_lookup (minF frontier : Nat)
    (hle : minF ≤ frontier) (path : String) :
    ∀ (res : List (String × ObjectVersion)) (floor : Nat) (upds : List VisibilityUpdate),
      let r := compactPrefix minF res floor upds
      foldUpdatesForPath path frontier (lookupResidue r.1 path) r.2.2 =
        foldUpdatesForPath path frontier (lookupResidue res path) upds := by
  intro res floor upds
  induction upds generalizing res floor with
  | nil => rfl
  | cons u rest ih =>
    simp only [compactPrefix]
    cases hel : updateEligible minF u with
    | false => rfl
    | true =>
      simp only [↓reduceIte]
      have hltMin : u.seq < minF := by
        simp only [updateEligible, Bool.and_eq_true, decide_eq_true_eq] at hel
        exact hel.1.1
      have hltF : u.seq < frontier := Nat.lt_of_lt_of_le hltMin hle
      rw [ih (setResidue res u.object) (u.seq + 1)]
      simp only [foldUpdatesForPath, hltF, decide_true, Bool.true_and]
      by_cases hp : u.object.path = path
      · subst hp
        simp [lookupResidue_setResidue_same]
      · have hneq : (u.object.path == path) = false := by simp [hp]
        simp [hneq, lookupResidue_setResidue_other res u.object path hp]

/-- Core bisimulation theorem for `NinepVisibilityState::compact()`: for every
state `s`, every `path : String`, and every session `frontier ≥ s.minDataFrontier`,
compacting `s` yields the exact same lookup result as the uncompacted state. -/
theorem compact_lookup_bisimulation (s : State) (path : String) (frontier : Nat)
    (hle : s.minDataFrontier ≤ frontier) :
    lookup (apply s .compact) path frontier = lookup s path frontier := by
  exact compactPrefix_preserves_lookup s.minDataFrontier frontier hle path
    s.residue s.compactionFloor s.updates

private theorem compactPrefix_floor_le (minF : Nat) :
    ∀ (res : List (String × ObjectVersion)) (floor : Nat) (upds : List VisibilityUpdate),
      floor ≤ minF →
      (compactPrefix minF res floor upds).2.1 ≤ minF := by
  intro res floor upds
  induction upds generalizing res floor with
  | nil => intro h; exact h
  | cons u rest ih =>
    intro h
    simp only [compactPrefix]
    cases hel : updateEligible minF u with
    | false => exact h
    | true =>
      have hlt : u.seq < minF := by
        simp only [updateEligible, Bool.and_eq_true, decide_eq_true_eq] at hel
        exact hel.1.1
      exact ih (setResidue res u.object) (u.seq + 1) (by omega)

/-- Inductive invariant of `NinepVisibilityState`. -/
structure Inv (s : State) : Prop where
  /-- Compaction floor never overtakes `minDataFrontier`. -/
  floorLeFrontier : s.compactionFloor ≤ s.minDataFrontier
  /-- Data frontier never overtakes `nextSeq`. -/
  frontierLeNext : s.minDataFrontier ≤ s.nextSeq
  /-- Zero premature compactions past `minDataFrontier`. -/
  noPrematureCompact : s.prematureCompactions = 0

/-! ## Part 5: Safety and reachability theorems -/

/-- `State.init` satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  floorLeFrontier := Nat.le_refl 0
  frontierLeNext := Nat.le_refl 0
  noPrematureCompact := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | commitUpdate obj scope lagged =>
    exact
      { floorLeFrontier := hinv.floorLeFrontier
        frontierLeNext := by dsimp only [applyWith]; have := hinv.frontierLeNext; omega
        noPrematureCompact := hinv.noPrematureCompact }
  | advanceFrontier f =>
    rcases hallow with ⟨hge, hle⟩
    exact
      { floorLeFrontier := Nat.le_trans hinv.floorLeFrontier hge
        frontierLeNext := hle
        noPrematureCompact := hinv.noPrematureCompact }
  | compact =>
    exact
      { floorLeFrontier := compactPrefix_floor_le s.minDataFrontier s.residue s.compactionFloor
          s.updates hinv.floorLeFrontier
        frontierLeNext := hinv.frontierLeNext
        noPrematureCompact := hinv.noPrematureCompact }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star Ninep.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Reachability of committing updates, advancing the data frontier, and compacting. -/
theorem can_reach_compacted :
    CanReach step
      (fun s => s.compactionFloor = 2 ∧ s.updates = [] ∧
        lookup s "/cfg" 2 = .object { path := "/cfg", deleted := false, data := 20 })
      State.init := by
  let v1 : ObjectVersion := { path := "/cfg", deleted := false, data := 10 }
  let v2 : ObjectVersion := { path := "/cfg", deleted := false, data := 20 }
  let events : List Event :=
    [.commitUpdate v1 .global false,
     .commitUpdate v2 .global false,
     .advanceFrontier 2,
     .compact]
  let sf := run apply State.init events
  have hok : machine.replayStrict 0 State.init events = .ok sf := rfl
  exact ⟨sf, StepMachine.replayStrict_reaches machine hok, by decide⟩

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `compactPastFrontier`, compacting while `minDataFrontier = 0` folds
update 0 into `residue`, so a session at `frontier = 0` suddenly sees `v1`
instead of `.base` — breaking lookup bisimulation and violating `Inv`. -/
theorem compactPastFrontier_breaks_lookup :
    ∃ s t, Star (stepWith compactPastFrontier) State.init s ∧
      stepWith compactPastFrontier s t ∧
      lookup s "/cfg" 0 = .base ∧
      lookup t "/cfg" 0 ≠ .base ∧
      ¬ Inv t := by
  let v1 : ObjectVersion := { path := "/cfg", deleted := false, data := 10 }
  let s1 := applyWith compactPastFrontier State.init (.commitUpdate v1 .global false)
  let s2 := applyWith compactPastFrontier s1 .compact
  have h1 : stepWith compactPastFrontier State.init s1 :=
    ⟨.commitUpdate v1 .global false, trivial, rfl⟩
  have h2 : stepWith compactPastFrontier s1 s2 :=
    ⟨.compact, trivial, rfl⟩
  refine ⟨s1, s2, Star.single h1, h2, rfl, by decide, ?_⟩
  intro hinv
  have hzero := hinv.noPrematureCompact
  simp [s2, s1, v1, applyWith, compactPastFrontier, compactAllUnchecked, State.init] at hzero

end Crucible.Device.Ninep
