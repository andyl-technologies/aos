import Crucible.Core.Machine

/-!
# Sealed RUN admission & replanning safety (`PreparedRunAdmission`)

Formal 6-part model of `PreparedRunAdmission` and input-boundary replanning
matching:
* `crates/crucible/crucible-engine/src/scheduler/run_admission.rs`
* `crates/crucible/crucible-engine/src/scheduler/run_admission/input_replan.rs`

1. **State & Rules**: `AdmissionPlan` bound to `(revision, topologyEpoch,
   configDigest, eventLogOffset, beforeTick, semanticHorizon, dispatchCeiling)`,
   scheduler context state, and `Rules` (with weakened `ignoreEpochOnReplan`
   knob).
2. **Events & Refusals**: `sealAdmission`, `replanAdmission`,
   `advanceTopologyEpoch`, `changeConfig`, `advanceEventLog`,
   `completeAdmission`, `cancelAdmission`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: any active admission satisfies
   `beforeTick < dispatchCeiling ≤ semanticHorizon`, and zero stale-epoch or
   stale-context replans were ever accepted (`staleReplansAccepted = 0`).
5. **Safety & Reachability Theorems**: `Inv.reach`,
   `dispatch_never_exceeds_semantic_horizon`, `stale_epoch_replan_rejected`,
   `cannot_widen_beyond_semantic_horizon`, and `can_reach_idle`.
6. **Weakened-Rules Counterexample**: `ignoreEpochOnReplan_accepts_stale_plan`
   proves that omitting the topology-epoch check on replan allows a stale
   admission to continue after `advanceTopologyEpoch`, violating `Inv`.
-/

namespace Crucible.Engine.Scheduler.Admission

open Crucible

/-! ## Part 1: Admission plan, state, and rules -/

/-- Policy knobs for RUN admission replanning. Default rules reject any replan
or completion whose captured topology epoch, configuration digest, or event-log
offset no longer matches the live scheduler context. -/
structure Rules where
  /-- Enforce epoch, configuration, and log-offset matching on replan and completion. -/
  checkEpochAndContext : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that ignores topology-epoch changes during replanning. -/
def ignoreEpochOnReplan : Rules := { checkEpochAndContext := false }

/-- Sealed semantic RUN admission bound to its immutable planning context. -/
structure AdmissionPlan where
  /-- Selected logical node identifier. -/
  nodeId : Nat
  /-- Monotonic nonzero control/revision token (`NonZeroU64`). -/
  revision : Nat
  /-- Scheduler `topology_epoch` captured when sealed. -/
  topologyEpoch : Nat
  /-- Configuration/schedule digest captured when sealed. -/
  configDigest : Nat
  /-- Authoritative event-log offset captured when sealed. -/
  eventLogOffset : Nat
  /-- Node counter at initial PICK (`before`). -/
  beforeTick : Nat
  /-- Original immutable semantic horizon (`semantic_horizon`). -/
  semanticHorizon : Nat
  /-- Current finalized physical dispatch cap (`dispatch_horizon`). -/
  dispatchCeiling : Nat
  deriving DecidableEq, Repr

/-- Live scheduler admission context. -/
structure State where
  /-- Current authoritative `topology_epoch`. -/
  topologyEpoch : Nat
  /-- Current configuration digest. -/
  configDigest : Nat
  /-- Current event-log offset. -/
  eventLogOffset : Nat
  /-- Next nonzero admission revision token. -/
  nextRevision : Nat
  /-- Currently active sealed RUN admission, if any. -/
  activeAdmission : Option AdmissionPlan
  /-- Count of stale-epoch/context replans accepted (must remain 0). -/
  staleReplansAccepted : Nat
  deriving DecidableEq, Repr

/-- Initial scheduler admission context with no active RUN. -/
def State.init (configDigest : Nat := 1) : State where
  topologyEpoch := 0
  configDigest := configDigest
  eventLogOffset := 0
  nextRevision := 1
  activeAdmission := none
  staleReplansAccepted := 0

/-! ## Part 2: Events and refusals -/

/-- Events on the `PreparedRunAdmission` lifecycle. -/
inductive Event where
  /-- Seal a fresh `PreparedRunAdmission` bound to the current scheduler context. -/
  | sealAdmission (nodeId beforeTick semanticHorizon dispatchCeiling : Nat)
  /-- Refresh physical dispatch ceiling after input settlement (`refresh_physical_boundary_run`). -/
  | replanAdmission (planRevision planEpoch planConfigDigest planLogOffset reachedTick newCeiling : Nat)
  /-- Complete and commit the active admission. -/
  | completeAdmission (planRevision : Nat)
  /-- Cancel/discard the active admission (e.g. after epoch change requires re-PICK). -/
  | cancelAdmission
  /-- Advance `topology_epoch` at a topology swap boundary. -/
  | advanceTopologyEpoch
  /-- Mutate configuration digest. -/
  | changeConfig (newDigest : Nat)
  /-- Advance event-log offset. -/
  | advanceEventLog (delta : Nat)
  deriving DecidableEq, Repr

/-- Typed refusal reasons for RUN admission validation. -/
inductive Refusal where
  /-- Another RUN admission is already active. -/
  | admissionAlreadyActive
  /-- No RUN admission is currently active. -/
  | noActiveAdmission
  /-- Initial or replanned window is non-positive (`before ≥ ceiling` or `reached ≥ newCeiling`). -/
  | nonPositiveWindow
  /-- Dispatch ceiling exceeds the immutable `semantic_horizon`. -/
  | exceedsSemanticHorizon
  /-- Reached coordinate lies outside `[beforeTick, dispatchCeiling]`. -/
  | reachedOutOfBounds
  /-- Presented revision does not match the active admission. -/
  | revisionMismatch
  /-- Scheduler `topology_epoch` changed since the admission was sealed. -/
  | staleTopologyEpoch
  /-- Scheduler configuration digest changed since the admission was sealed. -/
  | staleConfigDigest
  /-- Scheduler event-log offset changed since the admission was sealed. -/
  | staleEventLogOffset
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .sealAdmission _ beforeTick semanticHorizon dispatchCeiling =>
    s.activeAdmission = none ∧
      beforeTick < dispatchCeiling ∧
      dispatchCeiling ≤ semanticHorizon
  | .replanAdmission planRevision planEpoch planConfigDigest planLogOffset reachedTick newCeiling =>
    ∃ a, s.activeAdmission = some a ∧
      a.revision = planRevision ∧
      a.beforeTick ≤ reachedTick ∧
      reachedTick ≤ a.dispatchCeiling ∧
      reachedTick < a.semanticHorizon ∧
      reachedTick < newCeiling ∧
      newCeiling ≤ a.semanticHorizon ∧
      (rules.checkEpochAndContext = false ∨
        (planEpoch = s.topologyEpoch ∧ a.topologyEpoch = s.topologyEpoch ∧
         planConfigDigest = s.configDigest ∧ a.configDigest = s.configDigest ∧
         planLogOffset = s.eventLogOffset ∧ a.eventLogOffset = s.eventLogOffset))
  | .completeAdmission planRevision =>
    ∃ a, s.activeAdmission = some a ∧
      a.revision = planRevision ∧
      (rules.checkEpochAndContext = false ∨
        (a.topologyEpoch = s.topologyEpoch ∧
         a.configDigest = s.configDigest ∧
         a.eventLogOffset = s.eventLogOffset))
  | .cancelAdmission => s.activeAdmission.isSome = true
  | .advanceTopologyEpoch => True
  | .changeConfig _ => True
  | .advanceEventLog _ => True

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .sealAdmission _ beforeTick semanticHorizon dispatchCeiling =>
    if s.activeAdmission.isSome then .error .admissionAlreadyActive
    else if dispatchCeiling ≤ beforeTick then .error .nonPositiveWindow
    else if semanticHorizon < dispatchCeiling then .error .exceedsSemanticHorizon
    else .ok ()
  | .replanAdmission planRevision planEpoch planConfigDigest planLogOffset reachedTick newCeiling =>
    match s.activeAdmission with
    | none => .error .noActiveAdmission
    | some a =>
      if a.revision != planRevision then .error .revisionMismatch
      else if reachedTick < a.beforeTick || a.dispatchCeiling < reachedTick then
        .error .reachedOutOfBounds
      else if a.semanticHorizon ≤ reachedTick || newCeiling ≤ reachedTick then
        .error .nonPositiveWindow
      else if a.semanticHorizon < newCeiling then
        .error .exceedsSemanticHorizon
      else if rules.checkEpochAndContext &&
          (planEpoch != s.topologyEpoch || a.topologyEpoch != s.topologyEpoch) then
        .error .staleTopologyEpoch
      else if rules.checkEpochAndContext &&
          (planConfigDigest != s.configDigest || a.configDigest != s.configDigest) then
        .error .staleConfigDigest
      else if rules.checkEpochAndContext &&
          (planLogOffset != s.eventLogOffset || a.eventLogOffset != s.eventLogOffset) then
        .error .staleEventLogOffset
      else
        .ok ()
  | .completeAdmission planRevision =>
    match s.activeAdmission with
    | none => .error .noActiveAdmission
    | some a =>
      if a.revision != planRevision then .error .revisionMismatch
      else if rules.checkEpochAndContext && a.topologyEpoch != s.topologyEpoch then
        .error .staleTopologyEpoch
      else if rules.checkEpochAndContext && a.configDigest != s.configDigest then
        .error .staleConfigDigest
      else if rules.checkEpochAndContext && a.eventLogOffset != s.eventLogOffset then
        .error .staleEventLogOffset
      else
        .ok ()
  | .cancelAdmission =>
    if s.activeAdmission.isSome then .ok () else .error .noActiveAdmission
  | .advanceTopologyEpoch => .ok ()
  | .changeConfig _ => .ok ()
  | .advanceEventLog _ => .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | sealAdmission nodeId beforeTick semanticHorizon dispatchCeiling =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases ha : s.activeAdmission with
    | some _ => simp [ha] at h
    | none =>
      simp only [ha, Option.isSome_none, Bool.false_eq_true, ↓reduceIte] at h
      split at h
      · cases h
      · rename_i hpos
        split at h
        · cases h
        · rename_i hsem
          exact ⟨rfl, by omega, by omega⟩
  | replanAdmission planRevision planEpoch planConfigDigest planLogOffset reachedTick newCeiling =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases ha : s.activeAdmission with
    | none => simp [ha] at h
    | some a =>
      simp only [ha] at h
      split at h
      · cases h
      · rename_i hrev
        split at h
        · cases h
        · rename_i hbounds
          split at h
          · cases h
          · rename_i hwin
            split at h
            · cases h
            · rename_i hsem
              split at h
              · cases h
              · rename_i hep
                split at h
                · cases h
                · rename_i hcfg
                  split at h
                  · cases h
                  · rename_i hlog
                    have hrev' : a.revision = planRevision := by
                      simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hrev
                      exact hrev
                    have hbounds' : a.beforeTick ≤ reachedTick ∧ reachedTick ≤ a.dispatchCeiling := by
                      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hbounds
                      omega
                    have hwin' : reachedTick < a.semanticHorizon ∧ reachedTick < newCeiling := by
                      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hwin
                      omega
                    refine ⟨a, rfl, hrev', hbounds'.1, hbounds'.2, hwin'.1, hwin'.2, by omega, ?_⟩
                    cases hc : rules.checkEpochAndContext with
                    | false => exact .inl rfl
                    | true =>
                      simp only [hc, Bool.true_and, Bool.or_eq_true, bne_iff_ne, ne_eq, not_or,
                        Decidable.not_not] at hep hcfg hlog
                      exact .inr ⟨hep.1, hep.2, hcfg.1, hcfg.2, hlog.1, hlog.2⟩
  | completeAdmission planRevision =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases ha : s.activeAdmission with
    | none => simp [ha] at h
    | some a =>
      simp only [ha] at h
      split at h
      · cases h
      · rename_i hrev
        split at h
        · cases h
        · rename_i hep
          split at h
          · cases h
          · rename_i hcfg
            split at h
            · cases h
            · rename_i hlog
              have hrev' : a.revision = planRevision := by
                simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hrev
                exact hrev
              refine ⟨a, rfl, hrev', ?_⟩
              cases hc : rules.checkEpochAndContext with
              | false => exact .inl rfl
              | true =>
                simp only [hc, Bool.true_and, bne_iff_ne, ne_eq, Decidable.not_not] at hep hcfg hlog
                exact .inr ⟨hep, hcfg, hlog⟩
  | cancelAdmission =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | advanceTopologyEpoch => trivial
  | changeConfig _ => trivial
  | advanceEventLog _ => trivial

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .sealAdmission nodeId beforeTick semanticHorizon dispatchCeiling =>
    let plan : AdmissionPlan :=
      { nodeId
        revision := s.nextRevision
        topologyEpoch := s.topologyEpoch
        configDigest := s.configDigest
        eventLogOffset := s.eventLogOffset
        beforeTick
        semanticHorizon
        dispatchCeiling }
    { s with
      nextRevision := s.nextRevision + 1
      activeAdmission := some plan }
  | .replanAdmission _ planEpoch planConfigDigest planLogOffset _ newCeiling =>
    match s.activeAdmission with
    | none => s
    | some a =>
      let stale :=
        planEpoch != s.topologyEpoch || a.topologyEpoch != s.topologyEpoch ||
        planConfigDigest != s.configDigest || a.configDigest != s.configDigest ||
        planLogOffset != s.eventLogOffset || a.eventLogOffset != s.eventLogOffset
      let updated : AdmissionPlan :=
        { a with
          revision := s.nextRevision
          dispatchCeiling := newCeiling }
      { s with
        nextRevision := s.nextRevision + 1
        activeAdmission := some updated
        staleReplansAccepted := if stale then s.staleReplansAccepted + 1 else s.staleReplansAccepted }
  | .completeAdmission _ =>
    { s with activeAdmission := none }
  | .cancelAdmission =>
    { s with activeAdmission := none }
  | .advanceTopologyEpoch =>
    { s with topologyEpoch := s.topologyEpoch + 1 }
  | .changeConfig newDigest =>
    { s with configDigest := newDigest }
  | .advanceEventLog delta =>
    { s with eventLogOffset := s.eventLogOffset + delta }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `PreparedRunAdmission` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant of a well-formed `PreparedRunAdmission` lifecycle. -/
structure Inv (s : State) : Prop where
  /-- Revision counter is always strictly positive (`NonZeroU64`). -/
  revisionPos : 0 < s.nextRevision
  /-- Any active admission has a valid positive dispatch window bounded by `semanticHorizon`. -/
  activeWindowBounded :
    ∀ a, s.activeAdmission = some a →
      0 < a.revision ∧ a.beforeTick < a.dispatchCeiling ∧ a.dispatchCeiling ≤ a.semanticHorizon
  /-- Zero stale-epoch or stale-context replans were ever accepted. -/
  noStaleReplans : s.staleReplansAccepted = 0

/-! ## Part 5: Safety and reachability theorems -/

/-- Initial state satisfies `Inv`. -/
theorem Inv.init (configDigest : Nat := 1) : Inv (State.init configDigest) where
  revisionPos := by dsimp [State.init]; omega
  activeWindowBounded := by intro a ha; cases ha
  noStaleReplans := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : Admission.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | sealAdmission nodeId beforeTick semanticHorizon dispatchCeiling =>
    rcases hallow with ⟨_, hlt, hle⟩
    refine
      { revisionPos := by dsimp only [applyWith]; have := hinv.revisionPos; omega
        activeWindowBounded := ?_
        noStaleReplans := hinv.noStaleReplans }
    intro a ha
    dsimp only [applyWith] at ha
    cases ha
    exact ⟨hinv.revisionPos, hlt, hle⟩
  | replanAdmission planRevision planEpoch planConfigDigest planLogOffset reachedTick newCeiling =>
    rcases hallow with ⟨a, ha, _, hbe, _, _, hnew, hsem, hrule⟩
    have hctx :
        planEpoch = s.topologyEpoch ∧ a.topologyEpoch = s.topologyEpoch ∧
        planConfigDigest = s.configDigest ∧ a.configDigest = s.configDigest ∧
        planLogOffset = s.eventLogOffset ∧ a.eventLogOffset = s.eventLogOffset := by
      rcases hrule with hfalse | hc
      · cases hfalse
      · exact hc
    rcases hctx with ⟨he1, he2, hc1, hc2, hl1, hl2⟩
    refine
      { revisionPos := by
          dsimp only [applyWith]
          rw [ha]
          dsimp only
          have := hinv.revisionPos
          omega
        activeWindowBounded := ?_
        noStaleReplans := ?_ }
    · intro a' ha'
      dsimp only [applyWith] at ha'
      rw [ha] at ha'
      dsimp only at ha'
      cases ha'
      exact ⟨hinv.revisionPos, by dsimp only; omega, hsem⟩
    · dsimp only [applyWith]
      rw [ha]
      dsimp only
      rw [he1, he2, hc1, hc2, hl1, hl2]
      simp [hinv.noStaleReplans]
  | completeAdmission planRevision =>
    exact
      { revisionPos := hinv.revisionPos
        activeWindowBounded := by intro a ha; cases ha
        noStaleReplans := hinv.noStaleReplans }
  | cancelAdmission =>
    exact
      { revisionPos := hinv.revisionPos
        activeWindowBounded := by intro a ha; cases ha
        noStaleReplans := hinv.noStaleReplans }
  | advanceTopologyEpoch =>
    exact
      { revisionPos := hinv.revisionPos
        activeWindowBounded := hinv.activeWindowBounded
        noStaleReplans := hinv.noStaleReplans }
  | changeConfig newDigest =>
    exact
      { revisionPos := hinv.revisionPos
        activeWindowBounded := hinv.activeWindowBounded
        noStaleReplans := hinv.noStaleReplans }
  | advanceEventLog delta =>
    exact
      { revisionPos := hinv.revisionPos
        activeWindowBounded := hinv.activeWindowBounded
        noStaleReplans := hinv.noStaleReplans }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {configDigest : Nat} {s : State}
    (r : Star Admission.step (State.init configDigest) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init configDigest)

/-- Active dispatch ceiling never exceeds the immutable `semanticHorizon`. -/
theorem dispatch_never_exceeds_semantic_horizon {configDigest : Nat} {s : State}
    (r : Star Admission.step (State.init configDigest) s)
    {a : AdmissionPlan} (ha : s.activeAdmission = some a) :
    a.dispatchCeiling ≤ a.semanticHorizon :=
  ((Inv.reach r).activeWindowBounded a ha).2.2

/-- Stale topology epoch guarantees `replanAdmission` is rejected with `.staleTopologyEpoch`. -/
theorem stale_epoch_replan_rejected (s : State) (a : AdmissionPlan)
    (ha : s.activeAdmission = some a)
    (planEpoch planCfg planLog reachedTick newCeiling : Nat)
    (hbounds : a.beforeTick ≤ reachedTick ∧ reachedTick ≤ a.dispatchCeiling)
    (hwin : reachedTick < a.semanticHorizon ∧ reachedTick < newCeiling ∧ newCeiling ≤ a.semanticHorizon)
    (hstale : planEpoch ≠ s.topologyEpoch) :
    machine.check s (.replanAdmission a.revision planEpoch planCfg planLog reachedTick newCeiling) =
      .error .staleTopologyEpoch := by
  have h1 : ¬ (reachedTick < a.beforeTick) := by omega
  have h2 : ¬ (a.dispatchCeiling < reachedTick) := by omega
  have h3 : ¬ (a.semanticHorizon ≤ reachedTick) := by omega
  have h4 : ¬ (newCeiling ≤ reachedTick) := by omega
  have h5 : ¬ (a.semanticHorizon < newCeiling) := by omega
  simp [machine, machineWith, checkWith, ha, h1, h2, h3, h4, h5, hstale]

/-- Attempting to widen `newCeiling` past `a.semanticHorizon` is always rejected. -/
theorem cannot_widen_beyond_semantic_horizon (s : State) (a : AdmissionPlan)
    (ha : s.activeAdmission = some a)
    (planEpoch planCfg planLog reachedTick newCeiling : Nat)
    (hbounds : a.beforeTick ≤ reachedTick ∧ reachedTick ≤ a.dispatchCeiling)
    (hwin : reachedTick < a.semanticHorizon ∧ reachedTick < newCeiling)
    (hwiden : a.semanticHorizon < newCeiling) :
    machine.check s (.replanAdmission a.revision planEpoch planCfg planLog reachedTick newCeiling) =
      .error .exceedsSemanticHorizon := by
  have h1 : ¬ (reachedTick < a.beforeTick) := by omega
  have h2 : ¬ (a.dispatchCeiling < reachedTick) := by omega
  have h3 : ¬ (a.semanticHorizon ≤ reachedTick) := by omega
  have h4 : ¬ (newCeiling ≤ reachedTick) := by omega
  simp [machine, machineWith, checkWith, ha, h1, h2, h3, h4, hwiden]

/-- Liveness: from any state, we can always settle `activeAdmission = none`. -/
theorem can_reach_idle (s : State) :
    CanReach Admission.step (fun t => t.activeAdmission = none) s := by
  cases ha : s.activeAdmission with
  | none => exact CanReach.now ha
  | some a =>
    let s1 := apply s .cancelAdmission
    have h1 : Admission.step s s1 := ⟨.cancelAdmission, by simp [machine, machineWith, AllowedWith, ha], rfl⟩
    exact CanReach.after h1 (CanReach.now rfl)

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `ignoreEpochOnReplan`, advancing `topologyEpoch` after sealing an
admission still permits `replanAdmission` with the stale epoch, incrementing
`staleReplansAccepted` and violating `Inv`. -/
theorem ignoreEpochOnReplan_accepts_stale_plan :
    ∃ s, Star (stepWith ignoreEpochOnReplan) (State.init 1) s ∧ ¬ Inv s := by
  let s0 := State.init 1
  let s1 := applyWith ignoreEpochOnReplan s0 (.sealAdmission 1 0 500 200)
  let s2 := applyWith ignoreEpochOnReplan s1 .advanceTopologyEpoch
  let s3 := applyWith ignoreEpochOnReplan s2 (.replanAdmission 1 0 1 0 100 300)
  have h1 : stepWith ignoreEpochOnReplan s0 s1 :=
    ⟨.sealAdmission 1 0 500 200, ⟨rfl, by decide, by decide⟩, rfl⟩
  have h2 : stepWith ignoreEpochOnReplan s1 s2 :=
    ⟨.advanceTopologyEpoch, trivial, rfl⟩
  have h3 : stepWith ignoreEpochOnReplan s2 s3 :=
    ⟨.replanAdmission 1 0 1 0 100 300,
      ⟨{ nodeId := 1, revision := 1, topologyEpoch := 0, configDigest := 1,
         eventLogOffset := 0, beforeTick := 0, semanticHorizon := 500, dispatchCeiling := 200 },
        rfl, rfl, by decide, by decide, by decide, by decide, by decide, .inl rfl⟩,
      rfl⟩
  refine ⟨s3, Star.head h1 (Star.head h2 (Star.single h3)), ?_⟩
  intro hinv
  have hzero := hinv.noStaleReplans
  simp [s3, s2, s1, s0, applyWith, State.init] at hzero

end Crucible.Engine.Scheduler.Admission
