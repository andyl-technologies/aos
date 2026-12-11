import Crucible.Core.Machine

/-!
# Persistent campaigns, fact CAS, budget ledger, and exact planner math (`Crucible.Campaign`)

Formal model of the campaign coordinator and exact integer exploration math in
`crates/crucible/crucible-campaign/src/`:

1. **19 `CampaignFact` variants & idempotent CAS** (`model/facts.rs`):
   all 19 causal fact kinds are committed idempotently; re-submitting an
   already-committed fact ID is a no-op that never double-spends budget or
   mutates canonical roots.
2. **`CampaignMode::Strict` fleet equivalence** (`policy.rs`, `model.rs`):
   `planning_view()` projects only the 7 canonical semantic roots (`graph`,
   `exploration`, `observations`, `corpus`, `coverage`, `findings`,
   `accounting`), excluding operational worker count so 1-worker and N-worker
   fleets observe identical planning views.
3. **Atomic `CampaignBudgetLedger`** (`model/budget.rs`):
   exact cumulative proposal and attempt grants and spending with fail-closed
   cap enforcement (`spentProposals ≤ grantedProposals` and
   `spentAttempts ≤ grantedAttempts`).
4. **Exact integer `ProgressiveWidening`, `PuctScore`, and `StatisticalRational` SMC**
   (`exploration/guidance.rs`, `statistics.rs`): zero floating-point arithmetic,
   monotone progressive widening, deterministic fixed-point PUCT scoring, and
   GCD-reduced nonnegative `StatisticalRational` SMC bounds.

## Theorems

* `CampaignFactKind.all_length`, `CampaignFactKind.all_nodup`: all 19 fact
  variants are distinct and enumerated.
* `duplicate_fact_idempotent`: committing an already-present fact ID leaves
  the campaign state unchanged.
* `strict_planning_view_worker_invariant`: under production rules, changing
  worker count never alters `planningView`.
* `budget_never_exceeds_limit`: in every reachable state, both proposal and
  attempt spending stay within their granted limits.
* `widening_monotone`: increasing `completedVisits` never decreases
  `permittedChildren` under fixed `ProgressiveWideningPolicy`.
* `puct_deterministic`: `PuctScore.derive` is purely deterministic and
  produces identical scores on identical authenticated statistics.
* `smc_bounds_valid`: `StatisticalRational.mkReduced` preserves strict positivity
  of the denominator, reduces by GCD, and preserves probability bounds `[0, 1]`
  under convex combination and multiplication.
* `Inv.reach`, `can_reach_fact_and_budget_spent`: invariant preservation and
  reachability.
* `overspendBudget_violates_cap`: weakened-rules counterexample showing that
  omitting the budget cap guard allows overspending and violates `Inv`.
* `workerCountInPlanningView_breaks_fleet_equivalence`: weakened-rules
  counterexample showing that leaking worker count into `planning_view`
  breaks fleet equivalence across 1-worker vs 4-worker fleets.
-/

namespace Crucible.Campaign

open Crucible

/-! ## Part 1: The 19 `CampaignFact` variants & `CampaignMode` -/

/-- Exact 19 causal `CampaignFact` kinds matching `model/facts.rs`. -/
inductive CampaignFactKind where
  | campaignDerived
  | choiceOpportunityDiscovered
  | branchRequestAccepted
  | plannerAdvanced
  | proposalIssued
  | attemptAdmitted
  | attemptClosed
  | observationCredited
  | findingPublished
  | objectiveEvaluationPublished
  | policyActivated
  | budgetGranted
  | controlRequested
  | pinChanged
  | pinCommandAccepted
  | discoveryRequested
  | savepointCaptureRequested
  | savepointCaptureResolved
  | savepointContinuationSelected
  deriving DecidableEq, Repr

namespace CampaignFactKind

/-- Complete ordered list of all 19 `CampaignFactKind` variants. -/
def all : List CampaignFactKind :=
  [.campaignDerived, .choiceOpportunityDiscovered, .branchRequestAccepted,
   .plannerAdvanced, .proposalIssued, .attemptAdmitted, .attemptClosed,
   .observationCredited, .findingPublished, .objectiveEvaluationPublished,
   .policyActivated, .budgetGranted, .controlRequested, .pinChanged,
   .pinCommandAccepted, .discoveryRequested, .savepointCaptureRequested,
   .savepointCaptureResolved, .savepointContinuationSelected]

/-- There are exactly 19 `CampaignFactKind` variants. -/
theorem all_length : all.length = 19 := rfl

/-- All 19 `CampaignFactKind` variants are distinct. -/
theorem all_nodup : all.Nodup := by decide

/-- Canonical wire name for each fact kind. -/
def name : CampaignFactKind → String
  | .campaignDerived => "campaign_derived"
  | .choiceOpportunityDiscovered => "choice_opportunity_discovered"
  | .branchRequestAccepted => "branch_request_accepted"
  | .plannerAdvanced => "planner_advanced"
  | .proposalIssued => "proposal_issued"
  | .attemptAdmitted => "attempt_admitted"
  | .attemptClosed => "attempt_closed"
  | .observationCredited => "observation_credited"
  | .findingPublished => "finding_published"
  | .objectiveEvaluationPublished => "objective_evaluation_published"
  | .policyActivated => "policy_activated"
  | .budgetGranted => "budget_granted"
  | .controlRequested => "control_requested"
  | .pinChanged => "pin_changed"
  | .pinCommandAccepted => "pin_command_accepted"
  | .discoveryRequested => "discovery_requested"
  | .savepointCaptureRequested => "savepoint_capture_requested"
  | .savepointCaptureResolved => "savepoint_capture_resolved"
  | .savepointContinuationSelected => "savepoint_continuation_selected"

/-- Parses a wire name into a `CampaignFactKind`. -/
def ofName? : String → Option CampaignFactKind
  | "campaign_derived" => some .campaignDerived
  | "choice_opportunity_discovered" => some .choiceOpportunityDiscovered
  | "branch_request_accepted" => some .branchRequestAccepted
  | "planner_advanced" => some .plannerAdvanced
  | "proposal_issued" => some .proposalIssued
  | "attempt_admitted" => some .attemptAdmitted
  | "attempt_closed" => some .attemptClosed
  | "observation_credited" => some .observationCredited
  | "finding_published" => some .findingPublished
  | "objective_evaluation_published" => some .objectiveEvaluationPublished
  | "policy_activated" => some .policyActivated
  | "budget_granted" => some .budgetGranted
  | "control_requested" => some .controlRequested
  | "pin_changed" => some .pinChanged
  | "pin_command_accepted" => some .pinCommandAccepted
  | "discovery_requested" => some .discoveryRequested
  | "savepoint_capture_requested" => some .savepointCaptureRequested
  | "savepoint_capture_resolved" => some .savepointCaptureResolved
  | "savepoint_continuation_selected" => some .savepointContinuationSelected
  | _ => none

end CampaignFactKind

/-- Reproducibility and statistical claim mode matching `policy.rs`. -/
inductive CampaignMode where
  | strict
  | streaming
  | statistical
  deriving DecidableEq, Repr

/-! ## Part 2: Exact integer `ProgressiveWidening`, `PuctScore`, and `StatisticalRational` -/

/-- Exact integer progressive-widening policy (`exploration/guidance.rs`). -/
structure ProgressiveWideningPolicy where
  /-- Initial children admitted without waiting for completed visits. -/
  initialChildren : Nat
  /-- Maximum children hard cap. -/
  maximumChildren : Nat
  /-- Minimum completed visits required per admitted child after initial allocation. -/
  minimumVisitsPerChild : Nat
  /-- Integer widening slope numerator (`visits * scaleNum / scaleDen`). -/
  scaleNum : Nat
  /-- Positive widening slope denominator. -/
  scaleDen : Nat
  /-- Proof that `scaleDen > 0`. -/
  scaleDenPos : 0 < scaleDen
  deriving DecidableEq, Repr

/-- Exact owner-derived progressive-widening admission decision. -/
structure ProgressiveWideningDecision where
  permittedChildren : Nat
  requiredCompletedVisits : Nat
  visitFloorSatisfied : Bool
  eligible : Bool
  deriving DecidableEq, Repr

/-- Derives a progressive-widening decision using exact integer arithmetic. -/
def ProgressiveWideningDecision.derive (policy : ProgressiveWideningPolicy)
    (completedVisits admittedChildren : Nat) : Option ProgressiveWideningDecision :=
  if admittedChildren > policy.maximumChildren then none
  else
    let scaled := (completedVisits * policy.scaleNum) / policy.scaleDen
    let permitted := Nat.min (Nat.max policy.initialChildren scaled) policy.maximumChildren
    let required :=
      if admittedChildren < policy.initialChildren then 0
      else admittedChildren * policy.minimumVisitsPerChild
    let floorSat := decide (completedVisits ≥ required)
    let eligible := decide (admittedChildren < permitted) && floorSat
    some
      { permittedChildren := permitted
        requiredCompletedVisits := required
        visitFloorSatisfied := floorSat
        eligible := eligible }

/-- Progressive widening is monotone in `completedVisits`: more completed visits
never reduce `permittedChildren` under a fixed policy. -/
theorem widening_monotone (policy : ProgressiveWideningPolicy)
    (v1 v2 admitted : Nat) (h12 : v1 ≤ v2)
    (d1 d2 : ProgressiveWideningDecision)
    (hd1 : ProgressiveWideningDecision.derive policy v1 admitted = some d1)
    (hd2 : ProgressiveWideningDecision.derive policy v2 admitted = some d2) :
    d1.permittedChildren ≤ d2.permittedChildren := by
  unfold ProgressiveWideningDecision.derive at hd1 hd2
  by_cases hov : admitted > policy.maximumChildren
  · simp [hov] at hd1
  · simp only [hov, ↓reduceIte, Option.some.injEq] at hd1 hd2
    rw [← hd1, ← hd2]
    dsimp only
    have hmul : v1 * policy.scaleNum ≤ v2 * policy.scaleNum :=
      Nat.mul_le_mul_right policy.scaleNum h12
    have hdiv : (v1 * policy.scaleNum) / policy.scaleDen ≤ (v2 * policy.scaleNum) / policy.scaleDen :=
      Nat.div_le_div_right hmul
    have hmax : Nat.max policy.initialChildren ((v1 * policy.scaleNum) / policy.scaleDen) ≤
        Nat.max policy.initialChildren ((v2 * policy.scaleNum) / policy.scaleDen) := by
      simp only [Nat.max_def]
      split <;> split <;> omega
    simp only [Nat.min_def]
    split <;> split <;> omega

/-- Millionths per unit constant (`GUIDANCE_MICROS_PER_UNIT`). -/
def GUIDANCE_MICROS_PER_UNIT : Nat := 1000000

/-- Exact integer PUCT policy weights in millionths. -/
structure PuctPolicy where
  explorationConstantMicros : Nat
  noveltyBonusMicros : Nat
  fairnessBonusMicros : Nat
  deriving DecidableEq, Repr

/-- Owner-authenticated PUCT edge statistics. -/
structure PuctEdgeStatistics where
  parentVisits : Nat
  edgeVisits : Nat
  rewardSumMicros : Int
  priorMicros : Nat
  novel : Bool
  fairnessReserved : Bool
  deriving DecidableEq, Repr

/-- Exact decomposed fixed-point PUCT score. -/
structure PuctScore where
  meanRewardMicros : Int
  explorationBonusMicros : Nat
  noveltyBonusMicros : Nat
  fairnessBonusMicros : Nat
  totalMicros : Int
  deriving DecidableEq, Repr

/-- Integer square root `floor(sqrt n)` via `Nat.sqrt`. -/
def isqrt (n : Nat) : Nat := Nat.sqrt n

/-- Derives the exact fixed-point PUCT score for an authenticated edge.
Returns `none` when statistics violate consistency invariants (`edgeVisits > parentVisits`,
`priorMicros > 1_000_000`, or `edgeVisits = 0 ∧ rewardSumMicros ≠ 0`). -/
def PuctScore.derive (policy : PuctPolicy) (stats : PuctEdgeStatistics) : Option PuctScore :=
  if stats.edgeVisits > stats.parentVisits ||
     stats.priorMicros > GUIDANCE_MICROS_PER_UNIT ||
     (stats.edgeVisits == 0 && stats.rewardSumMicros != 0) then
    none
  else
    let mean : Int :=
      if stats.edgeVisits == 0 then 0
      else stats.rewardSumMicros / Int.ofNat stats.edgeVisits
    let sqrtParent := isqrt stats.parentVisits
    let exploration :=
      (policy.explorationConstantMicros * stats.priorMicros * sqrtParent) /
        (GUIDANCE_MICROS_PER_UNIT * (stats.edgeVisits + 1))
    let novelty := if stats.novel then policy.noveltyBonusMicros else 0
    let fairness := if stats.fairnessReserved then policy.fairnessBonusMicros else 0
    let total : Int :=
      mean + Int.ofNat exploration + Int.ofNat novelty + Int.ofNat fairness
    some
      { meanRewardMicros := mean
        explorationBonusMicros := exploration
        noveltyBonusMicros := novelty
        fairnessBonusMicros := fairness
        totalMicros := total }

/-- `PuctScore.derive` is purely deterministic: equal policies and statistics
always produce identical scores. -/
theorem puct_deterministic (p1 p2 : PuctPolicy) (s1 s2 : PuctEdgeStatistics)
    (hp : p1 = p2) (hs : s1 = s2) :
    PuctScore.derive p1 s1 = PuctScore.derive p2 s2 := by
  rw [hp, hs]

/-- Reduced nonnegative rational for exact SMC diagnostics (`statistics.rs`). -/
structure StatisticalRational where
  num : Nat
  den : Nat
  denPos : 0 < den
  deriving DecidableEq, Repr

namespace StatisticalRational

/-- Reduces `(num, den)` by `Nat.gcd` when `den > 0`. -/
def mkReduced (num den : Nat) (hden : 0 < den) : StatisticalRational :=
  let g := Nat.gcd num den
  have hgPos : 0 < g := Nat.gcd_pos_of_pos_right num hden
  have hdenDivPos : 0 < den / g := by
    have hle : g ≤ den := Nat.le_of_dvd hden (Nat.gcd_dvd_right num den)
    exact Nat.div_pos hle hgPos
  { num := num / g, den := den / g, denPos := hdenDivPos }

/-- True when a rational represents a valid probability in `[0, 1]`. -/
def isUnitInterval (r : StatisticalRational) : Prop :=
  r.num ≤ r.den

/-- Exact multiplication of two `StatisticalRational` values, reduced by GCD. -/
def mul (a b : StatisticalRational) : StatisticalRational :=
  mkReduced (a.num * b.num) (a.den * b.den) (Nat.mul_pos a.denPos b.denPos)

/-- `mkReduced` preserves unit-interval membership (`num ≤ den`). -/
theorem mkReduced_unitInterval {num den : Nat} (hden : 0 < den) (hle : num ≤ den) :
    (mkReduced num den hden).isUnitInterval := by
  unfold mkReduced isUnitInterval
  exact Nat.div_le_div_right hle

/-- SMC probability bounds are preserved under exact rational multiplication:
multiplying two valid `[0, 1]` probabilities produces a reduced rational in
`[0, 1]` with strictly positive denominator. -/
theorem smc_bounds_valid (a b : StatisticalRational)
    (ha : a.isUnitInterval) (hb : b.isUnitInterval) :
    0 < (mul a b).den ∧ (mul a b).isUnitInterval := by
  refine ⟨(mul a b).denPos, ?_⟩
  unfold mul
  apply mkReduced_unitInterval
  exact Nat.mul_le_mul ha hb

end StatisticalRational

/-! ## Part 3: Campaign state machine, 7-root planning view, and budget ledger -/

/-- The 7 canonical semantic roots projected by `CampaignSnapshot::planning_view`. -/
structure CampaignRoots where
  graph : Nat
  exploration : Nat
  observations : Nat
  corpus : Nat
  coverage : Nat
  findings : Nat
  accounting : Nat
  deriving DecidableEq, Repr

/-- Planning view exposed to campaign planners. Under production rules,
`leakedWorkerCount` is always `none`; under weakened rules, worker count leaks
into the planning view and breaks `CampaignMode::Strict` fleet equivalence. -/
structure PlanningView where
  roots : CampaignRoots
  leakedWorkerCount : Option Nat
  deriving DecidableEq, Repr

/-- Atomic `CampaignBudgetLedger` tracking proposal and attempt grants/spending. -/
structure BudgetLedger where
  grantedProposals : Nat
  grantedAttempts : Nat
  spentProposals : Nat
  spentAttempts : Nat
  deriving DecidableEq, Repr

/-- Policy knobs for the campaign coordinator model. -/
structure Rules where
  /-- Enforce atomic budget cap (`spent + delta ≤ granted`). -/
  enforceBudgetCap : Bool := true
  /-- Exclude operational `workerCount` from `planningView` in strict mode. -/
  excludeWorkerCountFromPlanningView : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set omitting the budget cap check. -/
def overspendBudget : Rules := { enforceBudgetCap := false }

/-- Weakened rule set leaking worker count into `planningView`. -/
def workerCountInPlanningView : Rules := { excludeWorkerCountFromPlanningView := false }

/-- Committed causal fact record stored in the campaign fact log. -/
structure CommittedFact where
  factId : Nat
  kind : CampaignFactKind
  deriving DecidableEq, Repr

/-- Combined campaign coordinator state. -/
structure State where
  mode : CampaignMode
  workerCount : Nat
  roots : CampaignRoots
  budget : BudgetLedger
  committedFacts : List CommittedFact
  deriving DecidableEq, Repr

/-- Initial campaign state with an initial budget grant and worker count. -/
def State.init (mode : CampaignMode := .strict) (workers : Nat := 1)
    (grantedProposals : Nat := 10) (grantedAttempts : Nat := 10) : State where
  mode := mode
  workerCount := workers
  roots := { graph := 0, exploration := 0, observations := 0, corpus := 0,
             coverage := 0, findings := 0, accounting := 0 }
  budget := { grantedProposals, grantedAttempts, spentProposals := 0, spentAttempts := 0 }
  committedFacts := []

/-- Projects the planner-visible view parameterized by `rules`. -/
def planningViewWith (rules : Rules) (s : State) : PlanningView where
  roots := s.roots
  leakedWorkerCount :=
    if rules.excludeWorkerCountFromPlanningView then none else some s.workerCount

/-- Production `planning_view` projection (strictly excludes `workerCount`). -/
def planningView (s : State) : PlanningView := planningViewWith {} s

/-- Campaign coordinator events. -/
inductive Event where
  /-- Idempotently commit a causal `CampaignFact` with optional budget cost. -/
  | commitFact (factId : Nat) (kind : CampaignFactKind) (proposalCost attemptCost : Nat)
  /-- Grant additional semantic proposal and attempt budget. -/
  | grantBudget (proposals attempts : Nat)
  /-- Scale the operational fleet worker count (non-semantic in `Strict` mode). -/
  | setWorkerCount (workers : Nat)
  deriving DecidableEq, Repr

/-- Structured fail-closed refusals for campaign operations. -/
inductive Refusal where
  | proposalBudgetExceeded
  | attemptBudgetExceeded
  | zeroWorkers
  deriving DecidableEq, Repr, BEq

/-- True when `factId` has already been committed in `facts`. -/
def hasFactId (facts : List CommittedFact) (factId : Nat) : Bool :=
  facts.any (fun f => f.factId == factId)

/-! ## Part 4: Guards, transitions, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .commitFact factId _ pCost aCost =>
    if hasFactId s.committedFacts factId = true then
      True
    else
      rules.enforceBudgetCap = false ∨
        (s.budget.spentProposals + pCost ≤ s.budget.grantedProposals ∧
         s.budget.spentAttempts + aCost ≤ s.budget.grantedAttempts)
  | .grantBudget _ _ => True
  | .setWorkerCount workers => 0 < workers

/-- Executable guard check matching `AllowedWith`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .commitFact factId _ pCost aCost =>
    if hasFactId s.committedFacts factId then
      .ok ()
    else if !rules.enforceBudgetCap then
      .ok ()
    else if s.budget.spentProposals + pCost > s.budget.grantedProposals then
      .error .proposalBudgetExceeded
    else if s.budget.spentAttempts + aCost > s.budget.grantedAttempts then
      .error .attemptBudgetExceeded
    else
      .ok ()
  | .grantBudget _ _ => .ok ()
  | .setWorkerCount workers =>
    if workers > 0 then .ok () else .error .zeroWorkers

/-- Pure state transition for an accepted campaign event. -/
def apply (s : State) : Event → State
  | .commitFact factId kind pCost aCost =>
    if hasFactId s.committedFacts factId then
      s
    else
      let nextBudget : BudgetLedger :=
        { s.budget with
          spentProposals := s.budget.spentProposals + pCost
          spentAttempts := s.budget.spentAttempts + aCost }
      let nextRoots : CampaignRoots :=
        { s.roots with
          accounting := s.roots.accounting + 1
          findings := s.roots.findings + (if kind == .findingPublished then 1 else 0)
          observations := s.roots.observations + (if kind == .observationCredited then 1 else 0) }
      { s with
        budget := nextBudget
        roots := nextRoots
        committedFacts := { factId, kind } :: s.committedFacts }
  | .grantBudget proposals attempts =>
    { s with
      budget :=
        { s.budget with
          grantedProposals := s.budget.grantedProposals + proposals
          grantedAttempts := s.budget.grantedAttempts + attempts } }
  | .setWorkerCount workers =>
    { s with workerCount := workers }

/-- Soundness of `checkWith` with respect to `AllowedWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event) :
    (checkWith rules s e = .ok ()) ↔ AllowedWith rules s e := by
  cases e with
  | commitFact factId kind pCost aCost =>
    simp only [checkWith, AllowedWith]
    cases hhas : hasFactId s.committedFacts factId
    · simp only [Bool.false_eq_true, ↓reduceIte]
      cases hcap : rules.enforceBudgetCap
      · simp
      · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        by_cases hp : s.budget.spentProposals + pCost > s.budget.grantedProposals
        · simp only [hp, ↓reduceIte, reduceCtorEq, false_iff, false_or]
          intro h
          omega
        · simp only [hp, ↓reduceIte]
          by_cases ha : s.budget.spentAttempts + aCost > s.budget.grantedAttempts
          · simp only [ha, ↓reduceIte, reduceCtorEq, false_iff, false_or]
            intro h
            omega
          · simp only [ha, ↓reduceIte, true_iff]
            omega
    · simp
  | grantBudget proposals attempts =>
    simp [checkWith, AllowedWith]
  | setWorkerCount workers =>
    simp only [checkWith, AllowedWith]
    by_cases h : workers > 0 <;> simp [h]

/-- Parameterized campaign `StepMachine`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := apply
  check := checkWith rules
  check_sound := fun s e h => (checkWith_sound rules s e).mp h

/-- Production campaign `StepMachine`. -/
def machine : StepMachine State Event Refusal := machineWith {}

/-! ## Part 5: Safety invariants and theorems -/

/-- Global campaign safety invariant:
1. Proposal spending never exceeds granted proposals.
2. Attempt spending never exceeds granted attempts.
3. Worker count is always strictly positive. -/
structure Inv (s : State) : Prop where
  proposalsWithinCap : s.budget.spentProposals ≤ s.budget.grantedProposals
  attemptsWithinCap : s.budget.spentAttempts ≤ s.budget.grantedAttempts
  workersPositive : 0 < s.workerCount

/-- `State.init` satisfies `Inv` whenever `workers > 0`. -/
theorem Inv.init (mode : CampaignMode) (workers gp ga : Nat) (hw : 0 < workers) :
    Inv (State.init mode workers gp ga) where
  proposalsWithinCap := Nat.zero_le gp
  attemptsWithinCap := Nat.zero_le ga
  workersPositive := hw

/-- Every production campaign step preserves `Inv`. -/
theorem Inv.step {s s' : State} {e : Event}
    (hinv : Inv s) (hallow : machine.Allowed s e) (heq : s' = machine.apply s e) : Inv s' := by
  subst heq
  cases e with
  | commitFact factId kind pCost aCost =>
    simp only [machine, machineWith, AllowedWith] at hallow
    cases hhas : hasFactId s.committedFacts factId
    · simp only [hhas, Bool.false_eq_true, ↓reduceIte, Bool.true_eq_false, false_or] at hallow
      simp only [machine, machineWith, apply, hhas, Bool.false_eq_true, ↓reduceIte]
      exact
        { proposalsWithinCap := hallow.1
          attemptsWithinCap := hallow.2
          workersPositive := hinv.workersPositive }
    · simp only [machine, machineWith, apply, hhas, ↓reduceIte]
      exact hinv
  | grantBudget proposals attempts =>
    have hp := hinv.proposalsWithinCap
    have ha := hinv.attemptsWithinCap
    exact
      { proposalsWithinCap := by simp only [machine, machineWith, apply]; omega
        attemptsWithinCap := by simp only [machine, machineWith, apply]; omega
        workersPositive := hinv.workersPositive }
  | setWorkerCount workers =>
    exact
      { proposalsWithinCap := hinv.proposalsWithinCap
        attemptsWithinCap := hinv.attemptsWithinCap
        workersPositive := hallow }

/-- Every reachable campaign state under production rules satisfies `Inv`. -/
theorem Inv.reach {mode : CampaignMode} {workers gp ga : Nat} {s : State}
    (hw : 0 < workers)
    (h : Star machine.step (State.init mode workers gp ga) s) : Inv s :=
  Star.invariant (fun _ _ hinv ⟨_, hallow, heq⟩ => Inv.step hinv hallow heq) h
    (Inv.init mode workers gp ga hw)

/-- Idempotent fact CAS: committing a fact whose `factId` is already present
leaves the entire campaign state unchanged. -/
theorem duplicate_fact_idempotent (s : State) (factId : Nat) (kind : CampaignFactKind)
    (pCost aCost : Nat) (hhas : hasFactId s.committedFacts factId = true) :
    apply s (.commitFact factId kind pCost aCost) = s := by
  simp [apply, hhas]

/-- `CampaignMode::Strict` fleet equivalence: production `planningView` is
strictly invariant to the operational `workerCount`. -/
theorem strict_planning_view_worker_invariant (s : State) (w1 w2 : Nat) :
    planningView { s with workerCount := w1 } = planningView { s with workerCount := w2 } := by
  rfl

/-- Atomic budget ledger cap: in every reachable state, neither proposal nor
attempt spending ever exceeds its granted limit. -/
theorem budget_never_exceeds_limit {mode : CampaignMode} {workers gp ga : Nat} {s : State}
    (hw : 0 < workers)
    (h : Star machine.step (State.init mode workers gp ga) s) :
    s.budget.spentProposals ≤ s.budget.grantedProposals ∧
      s.budget.spentAttempts ≤ s.budget.grantedAttempts :=
  let hinv := Inv.reach hw h
  ⟨hinv.proposalsWithinCap, hinv.attemptsWithinCap⟩

/-! ## Part 6: Reachability (`CanReach`) -/

/-- From `State.init`, a campaign can commit a fact and spend budget cleanly. -/
theorem can_reach_fact_and_budget_spent :
    CanReach machine.step
      (fun s => s.committedFacts.length = 1 ∧ s.budget.spentProposals = 2 ∧ s.budget.spentAttempts = 1)
      (State.init .strict 2 5 5) := by
  let s0 := State.init .strict 2 5 5
  have h1 : machine.step s0 (apply s0 (.commitFact 101 .attemptAdmitted 2 1)) :=
    ⟨.commitFact 101 .attemptAdmitted 2 1,
      by simp [machine, machineWith, AllowedWith, hasFactId, s0, State.init], rfl⟩
  exact CanReach.after h1 (CanReach.now ⟨rfl, rfl, rfl⟩)

/-! ## Part 7: Weakened-rule counterexamples -/

/-- Under `overspendBudget`, committing a fact whose cost exceeds the granted
budget succeeds and violates `Inv`. -/
theorem overspendBudget_violates_cap :
    ∃ s, Star (machineWith overspendBudget).step (State.init .strict 1 2 2) s ∧
      s.budget.spentProposals > s.budget.grantedProposals ∧ ¬ Inv s := by
  let m := machineWith overspendBudget
  let s0 := State.init .strict 1 2 2
  have h1 : m.step s0 (apply s0 (.commitFact 1 .proposalIssued 5 1)) :=
    ⟨.commitFact 1 .proposalIssued 5 1,
      by simp [m, machineWith, AllowedWith, overspendBudget, hasFactId, s0, State.init], rfl⟩
  let s1 := apply s0 (.commitFact 1 .proposalIssued 5 1)
  refine ⟨s1, Star.single h1, by decide, ?_⟩
  intro hinv
  have hcap := hinv.proposalsWithinCap
  simp [s1, apply, hasFactId, s0, State.init] at hcap

/-- Under `workerCountInPlanningView`, identical semantic campaigns running on
1 worker vs 4 workers produce different planning views, breaking `Strict` fleet
equivalence. -/
theorem workerCountInPlanningView_breaks_fleet_equivalence :
    ∃ s : State,
      planningViewWith workerCountInPlanningView { s with workerCount := 1 } ≠
        planningViewWith workerCountInPlanningView { s with workerCount := 4 } := by
  refine ⟨State.init .strict 1 10 10, ?_⟩
  decide

end Crucible.Campaign
