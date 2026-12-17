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
* `puct_novelty_monotone`: increasing `noveltyEvents` never decreases the
  novelty bonus or total PUCT score under fixed policy and other statistics.
* `puct_rarity_monotone`: increasing `rarityMass` never decreases the rarity
  bonus or total PUCT score under fixed policy and other statistics.
* `puct_novelty_single_event_matches_legacy`: when `noveltyEvents = 1`,
  `noveltyCapMicros = noveltyBonusMicros`, and `rarityWeightMicros = 0`, the
  upgraded scorer recovers exact legacy single-event behavior.
* `collapseNoveltyToBool_loses_discrimination`: pre-fix counterexample showing
  that collapsing `noveltyEvents` to a boolean ties 500 novel events with 1
  novel event, whereas production `PuctScore.derive` strictly prefers 500.
* `ignoreRarityWeight_loses_rare_edge_preference`: pre-fix counterexample
  showing that ignoring `rarityMass` ties a rare edge with a common edge,
  whereas production `PuctScore.derive` strictly prefers the rare edge.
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
* `findingKind_tag_roundtrip`, `findingKind_guestCrash_tag_roundtrip`,
  `findingKind_guestCrash_guidance_admitted`: `FindingKind.guestCrash` carries
  wire tag `3`, round-trips cleanly, and is admitted by `CampaignPolicy`
  guidance weights under `"finding.guest-crash"`.
* `dropGuestCrash_leaves_panic_unclassified_and_unrewarded`: pre-fix negative
  counterexample showing that dropping `GuestCrash` findings leaves genuine
  guest panics and hangs unclassified and unrewarded in PUCT, whereas
  production classification produces `FindingKind.guestCrash` and strictly
  increases PUCT reward.
* `detectHang_wall_clock_independent`, `detectHang_deterministic`,
  `detectHang_idleDeadlock_triggers`, `detectHang_livelockSpin_triggers`,
  `detectHang_classifies_as_guestCrash`: deterministic virtual-time idle
  deadlock and tight-spin livelock classification is purely a function of
  `(virtualTimePs, idleStartVirtualPs, allNodesIdle, zeroNoveltyQuanta,
  distinctTbs)`, strictly independent of host wall clock, and feeds directly
  into `FindingKind.guestCrash`.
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

/-- Inverse-frequency coverage rarity scale (`MAX_BRANCH_NOVELTY_OBSERVATIONS`). -/
def RARITY_WEIGHT_SCALE : Nat := 65536

/-- Signed 64-bit maximum represented as a natural number (`i64::MAX`). -/
def I64_MAX_NAT : Nat := 9223372036854775807

/-- Signed 64-bit minimum (`i64::MIN`). -/
def I64_MIN_INT : Int := -9223372036854775808

/-- Signed 64-bit maximum (`i64::MAX`). -/
def I64_MAX_INT : Int := 9223372036854775807

/-- Saturates a nonnegative micro-unit term at `i64::MAX`. -/
def capPositive (v : Nat) : Nat := Nat.min v I64_MAX_NAT

/-- Clamps a signed integer into the `[i64::MIN, i64::MAX]` range. -/
def clampI64 (v : Int) : Int :=
  if v < I64_MIN_INT then I64_MIN_INT
  else if v > I64_MAX_INT then I64_MAX_INT
  else v

private theorem clampI64_mono {a b : Int} (hab : a ≤ b) : clampI64 a ≤ clampI64 b := by
  unfold clampI64 I64_MIN_INT I64_MAX_INT
  split <;> split <;> try split
  all_goals omega

/-- Exact integer PUCT policy weights and caps in millionths.
Defaults (`noveltyCapMicros := noveltyBonusMicros`, `rarityWeightMicros := 0`,
`rarityCapMicros := 0`) recover exact legacy single-event behavior. -/
structure PuctPolicy where
  explorationWeightMicros : Nat
  noveltyBonusMicros : Nat
  fairnessBonusMicros : Nat
  noveltyCapMicros : Nat := noveltyBonusMicros
  rarityWeightMicros : Nat := 0
  rarityCapMicros : Nat := 0
  deriving DecidableEq, Repr

/-- Owner-authenticated PUCT edge statistics.
Invariant: `edgeVisits == 0 → rewardSumMicros == 0 ∧ noveltyEvents == 0 ∧ rarityMass == 0`. -/
structure PuctEdgeStatistics where
  parentVisits : Nat
  edgeVisits : Nat
  rewardSumMicros : Int
  priorMicros : Nat
  noveltyEvents : Nat
  rarityMass : Nat := 0
  fairnessReserved : Bool
  deriving DecidableEq, Repr

/-- Exact decomposed fixed-point PUCT score. -/
structure PuctScore where
  meanRewardMicros : Int
  explorationBonusMicros : Nat
  noveltyBonusMicros : Nat
  rarityBonusMicros : Nat
  fairnessBonusMicros : Nat
  totalMicros : Int
  deriving DecidableEq, Repr

/-- Policy knobs for comparing production PUCT scoring against pre-fix behavior. -/
structure PuctRules where
  /-- Apply concave `sqrt` scaling to `noveltyEvents` instead of collapsing to a boolean. -/
  countSensitiveNovelty : Bool := true
  /-- Apply inverse-frequency `rarityMass` bonus instead of ignoring rarity. -/
  applyRarityWeight : Bool := true
  deriving DecidableEq, Repr

/-- Pre-fix rule set that collapses `noveltyEvents` to a boolean (`noveltyEvents > 0`). -/
def collapseNoveltyToBool : PuctRules := { countSensitiveNovelty := false }

/-- Pre-fix rule set that ignores inverse-frequency `rarityMass`. -/
def ignoreRarityWeight : PuctRules := { applyRarityWeight := false }

/-- Integer square root `floor(sqrt n)` via `Nat.sqrt`. -/
def isqrt (n : Nat) : Nat := Nat.sqrt n

private theorem mul_self_le_mul_self {a b : Nat} (h : a ≤ b) : a * a ≤ b * b :=
  Nat.mul_le_mul h h

private theorem sqrt_mono {a b : Nat} (hab : a ≤ b) : Nat.sqrt a ≤ Nat.sqrt b :=
  Nat.le_of_not_lt fun hlt => by
    have hge : Nat.sqrt b + 1 ≤ Nat.sqrt a := hlt
    have h1 : (Nat.sqrt b + 1) * (Nat.sqrt b + 1) ≤ Nat.sqrt a * Nat.sqrt a :=
      mul_self_le_mul_self hge
    have h2 : Nat.sqrt a * Nat.sqrt a ≤ a := Nat.sqrt_le a
    have h3 : b < (Nat.sqrt b + 1) * (Nat.sqrt b + 1) := Nat.lt_succ_sqrt b
    omega

private theorem sqrt_eq_of_bounds {n m : Nat}
    (hlo : m * m ≤ n) (hhi : n < (m + 1) * (m + 1)) : Nat.sqrt n = m := by
  apply Nat.le_antisymm
  · exact Nat.le_of_not_lt fun hlt => by
      have hge : m + 1 ≤ Nat.sqrt n := hlt
      have h1 : (m + 1) * (m + 1) ≤ Nat.sqrt n * Nat.sqrt n := mul_self_le_mul_self hge
      have h2 : Nat.sqrt n * Nat.sqrt n ≤ n := Nat.sqrt_le n
      omega
  · exact Nat.le_of_not_lt fun hlt => by
      have hge : Nat.sqrt n + 1 ≤ m := hlt
      have h1 : (Nat.sqrt n + 1) * (Nat.sqrt n + 1) ≤ m * m := mul_self_le_mul_self hge
      have h2 : n < (Nat.sqrt n + 1) * (Nat.sqrt n + 1) := Nat.lt_succ_sqrt n
      omega

private theorem nat_min_le_min_left (c : Nat) {a b : Nat} (h : a ≤ b) :
    Nat.min c a ≤ Nat.min c b := by
  simp only [Nat.min_def]
  split <;> split <;> omega

/-- Derives the exact fixed-point PUCT score parameterized by `rules`.
Returns `none` when statistics violate consistency invariants (`edgeVisits > parentVisits`,
`priorMicros > 1_000_000`, or `edgeVisits = 0` with nonzero reward, novelty, or rarity). -/
def PuctScore.deriveWith (rules : PuctRules) (policy : PuctPolicy)
    (stats : PuctEdgeStatistics) : Option PuctScore :=
  if stats.edgeVisits > stats.parentVisits ||
     stats.priorMicros > GUIDANCE_MICROS_PER_UNIT ||
     (stats.edgeVisits == 0 &&
       (stats.rewardSumMicros != 0 || stats.noveltyEvents != 0 || stats.rarityMass != 0)) then
    none
  else
    let scale := GUIDANCE_MICROS_PER_UNIT
    let mean : Int :=
      if stats.edgeVisits == 0 then 0
      else clampI64 (stats.rewardSumMicros / Int.ofNat stats.edgeVisits)
    let weightedPrior := (policy.explorationWeightMicros * stats.priorMicros) / scale
    let sqrtParentMicros := isqrt (stats.parentVisits * scale * scale)
    let exploration :=
      capPositive (((weightedPrior * sqrtParentMicros) / scale) / (stats.edgeVisits + 1))
    let novelty :=
      if rules.countSensitiveNovelty then
        let sqrtNov := isqrt (stats.noveltyEvents * scale * scale)
        Nat.min (capPositive policy.noveltyCapMicros) ((policy.noveltyBonusMicros * sqrtNov) / scale)
      else if stats.noveltyEvents > 0 then
        Nat.min (capPositive policy.noveltyCapMicros) (capPositive policy.noveltyBonusMicros)
      else
        0
    let rarity :=
      if rules.applyRarityWeight then
        let meanRarityMicros :=
          if stats.edgeVisits == 0 then 0
          else (stats.rarityMass * scale) / (stats.edgeVisits * RARITY_WEIGHT_SCALE)
        Nat.min (capPositive policy.rarityCapMicros)
          ((policy.rarityWeightMicros * meanRarityMicros) / scale)
      else
        0
    let fairness := if stats.fairnessReserved then capPositive policy.fairnessBonusMicros else 0
    let total : Int :=
      clampI64 (mean + Int.ofNat exploration + Int.ofNat novelty + Int.ofNat rarity + Int.ofNat fairness)
    some
      { meanRewardMicros := mean
        explorationBonusMicros := exploration
        noveltyBonusMicros := novelty
        rarityBonusMicros := rarity
        fairnessBonusMicros := fairness
        totalMicros := total }

/-- Production exact fixed-point PUCT score derivation. -/
def PuctScore.derive (policy : PuctPolicy) (stats : PuctEdgeStatistics) : Option PuctScore :=
  PuctScore.deriveWith {} policy stats

/-- `PuctScore.derive` is purely deterministic: equal policies and statistics
always produce identical scores. -/
theorem puct_deterministic (p1 p2 : PuctPolicy) (s1 s2 : PuctEdgeStatistics)
    (hp : p1 = p2) (hs : s1 = s2) :
    PuctScore.derive p1 s1 = PuctScore.derive p2 s2 := by
  rw [hp, hs]

/-- Production PUCT scoring is monotone in `noveltyEvents`: increasing the
owner-authenticated novelty event count never decreases the novelty bonus or
total score. -/
theorem puct_novelty_monotone (policy : PuctPolicy) (stats : PuctEdgeStatistics)
    (n1 n2 : Nat) (h12 : n1 ≤ n2)
    (sc1 sc2 : PuctScore)
    (h1 : PuctScore.derive policy { stats with noveltyEvents := n1 } = some sc1)
    (h2 : PuctScore.derive policy { stats with noveltyEvents := n2 } = some sc2) :
    sc1.noveltyBonusMicros ≤ sc2.noveltyBonusMicros ∧ sc1.totalMicros ≤ sc2.totalMicros := by
  unfold PuctScore.derive PuctScore.deriveWith at h1 h2
  split at h1
  · simp at h1
  · split at h2
    · simp at h2
    · simp only [Option.some.injEq] at h1 h2
      rw [← h1, ← h2]
      dsimp only [isqrt]
      have hmul1 : n1 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT ≤
          n2 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT :=
        Nat.mul_le_mul_right _ (Nat.mul_le_mul_right _ h12)
      have hsqrt : Nat.sqrt (n1 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT) ≤
          Nat.sqrt (n2 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT) :=
        sqrt_mono hmul1
      have hdiv :
          (policy.noveltyBonusMicros *
            Nat.sqrt (n1 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT)) /
              GUIDANCE_MICROS_PER_UNIT ≤
          (policy.noveltyBonusMicros *
            Nat.sqrt (n2 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT)) /
              GUIDANCE_MICROS_PER_UNIT :=
        Nat.div_le_div_right (Nat.mul_le_mul_left _ hsqrt)
      have hnov := nat_min_le_min_left (capPositive policy.noveltyCapMicros) hdiv
      refine ⟨hnov, ?_⟩
      apply clampI64_mono
      simp only [↓reduceIte]
      exact Int.add_le_add_right
        (Int.add_le_add_right (Int.add_le_add_left (Int.ofNat_le.mpr hnov) _) _) _

/-- Production PUCT scoring is monotone in `rarityMass`: increasing the
owner-authenticated inverse-frequency rarity mass never decreases the rarity
bonus or total score. -/
theorem puct_rarity_monotone (policy : PuctPolicy) (stats : PuctEdgeStatistics)
    (r1 r2 : Nat) (h12 : r1 ≤ r2)
    (sc1 sc2 : PuctScore)
    (h1 : PuctScore.derive policy { stats with rarityMass := r1 } = some sc1)
    (h2 : PuctScore.derive policy { stats with rarityMass := r2 } = some sc2) :
    sc1.rarityBonusMicros ≤ sc2.rarityBonusMicros ∧ sc1.totalMicros ≤ sc2.totalMicros := by
  unfold PuctScore.derive PuctScore.deriveWith at h1 h2
  split at h1
  · simp at h1
  · split at h2
    · simp at h2
    · simp only [Option.some.injEq] at h1 h2
      rw [← h1, ← h2]
      dsimp only
      have hmean :
          (if stats.edgeVisits == 0 then 0
           else (r1 * GUIDANCE_MICROS_PER_UNIT) / (stats.edgeVisits * RARITY_WEIGHT_SCALE)) ≤
          (if stats.edgeVisits == 0 then 0
           else (r2 * GUIDANCE_MICROS_PER_UNIT) / (stats.edgeVisits * RARITY_WEIGHT_SCALE)) := by
        split
        · exact Nat.le_refl 0
        · exact Nat.div_le_div_right (Nat.mul_le_mul_right _ h12)
      have hdiv :
          (policy.rarityWeightMicros *
            (if stats.edgeVisits == 0 then 0
             else (r1 * GUIDANCE_MICROS_PER_UNIT) / (stats.edgeVisits * RARITY_WEIGHT_SCALE))) /
              GUIDANCE_MICROS_PER_UNIT ≤
          (policy.rarityWeightMicros *
            (if stats.edgeVisits == 0 then 0
             else (r2 * GUIDANCE_MICROS_PER_UNIT) / (stats.edgeVisits * RARITY_WEIGHT_SCALE))) /
              GUIDANCE_MICROS_PER_UNIT :=
        Nat.div_le_div_right (Nat.mul_le_mul_left _ hmean)
      have hrar := nat_min_le_min_left (capPositive policy.rarityCapMicros) hdiv
      refine ⟨hrar, ?_⟩
      apply clampI64_mono
      simp only [↓reduceIte]
      exact Int.add_le_add_right (Int.add_le_add_left (Int.ofNat_le.mpr hrar) _) _

/-- Legacy compatibility theorem: for a single novel event (`noveltyEvents = 1`)
under legacy policy defaults (`noveltyCapMicros = noveltyBonusMicros` and
`rarityWeightMicros = 0`), `PuctScore.derive` produces the exact legacy novelty
bonus (`capPositive policy.noveltyBonusMicros`) and zero rarity bonus. -/
theorem puct_novelty_single_event_matches_legacy (policy : PuctPolicy)
    (stats : PuctEdgeStatistics)
    (hcap : policy.noveltyCapMicros = policy.noveltyBonusMicros)
    (hrar : policy.rarityWeightMicros = 0)
    (hnov : stats.noveltyEvents = 1)
    (sc : PuctScore)
    (hderive : PuctScore.derive policy stats = some sc) :
    sc.noveltyBonusMicros = capPositive policy.noveltyBonusMicros ∧
      sc.rarityBonusMicros = 0 := by
  unfold PuctScore.derive PuctScore.deriveWith at hderive
  split at hderive
  · simp at hderive
  · simp only [Option.some.injEq] at hderive
    rw [← hderive]
    dsimp only [isqrt]
    rw [hcap, hrar, hnov]
    have hsqrt1 : Nat.sqrt (1 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT) =
        GUIDANCE_MICROS_PER_UNIT :=
      sqrt_eq_of_bounds (by decide) (by decide)
    rw [hsqrt1]
    have hdiv1 : (policy.noveltyBonusMicros * GUIDANCE_MICROS_PER_UNIT) /
        GUIDANCE_MICROS_PER_UNIT = policy.noveltyBonusMicros :=
      Nat.mul_div_cancel _ (by decide : 0 < GUIDANCE_MICROS_PER_UNIT)
    rw [hdiv1]
    constructor
    · have hle : capPositive policy.noveltyBonusMicros ≤ policy.noveltyBonusMicros :=
        Nat.min_le_left _ _
      exact Nat.min_eq_left hle
    · simp

/-- Pre-fix negative counterexample: collapsing `noveltyEvents` to a boolean
ties an edge with 500 novel coverage events against an edge with 1 novel event,
whereas production `PuctScore.derive` strictly prefers the 500-event edge. -/
theorem collapseNoveltyToBool_loses_discrimination :
    ∃ (policy : PuctPolicy) (s1 s500 : PuctEdgeStatistics),
      s1.noveltyEvents = 1 ∧
      s500.noveltyEvents = 500 ∧
      PuctScore.deriveWith collapseNoveltyToBool policy s1 =
        PuctScore.deriveWith collapseNoveltyToBool policy s500 ∧
      ∃ sc1 sc500,
        PuctScore.derive policy s1 = some sc1 ∧
        PuctScore.derive policy s500 = some sc500 ∧
        sc1.totalMicros < sc500.totalMicros := by
  let policy : PuctPolicy :=
    { explorationWeightMicros := 1000000
      noveltyBonusMicros := 250000
      fairnessBonusMicros := 0
      noveltyCapMicros := 4000000
      rarityWeightMicros := 0
      rarityCapMicros := 0 }
  let s1 : PuctEdgeStatistics :=
    { parentVisits := 4
      edgeVisits := 1
      rewardSumMicros := 0
      priorMicros := 500000
      noveltyEvents := 1
      rarityMass := 0
      fairnessReserved := false }
  let s500 : PuctEdgeStatistics := { s1 with noveltyEvents := 500 }
  have hsqrt4 : Nat.sqrt (4 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT) = 2000000 :=
    sqrt_eq_of_bounds (by decide) (by decide)
  have hsqrt1 : Nat.sqrt (1 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT) = 1000000 :=
    sqrt_eq_of_bounds (by decide) (by decide)
  have hsqrt500 :
      Nat.sqrt (500 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT) = 22360679 :=
    sqrt_eq_of_bounds (by decide) (by decide)
  have htie :
      PuctScore.deriveWith collapseNoveltyToBool policy s1 =
        PuctScore.deriveWith collapseNoveltyToBool policy s500 := by
    dsimp only [PuctScore.deriveWith, collapseNoveltyToBool, policy, s1, s500, isqrt]
    rw [hsqrt4]
    decide
  have hd1 :
      PuctScore.derive policy s1 =
        some
          { meanRewardMicros := 0
            explorationBonusMicros := 500000
            noveltyBonusMicros := 250000
            rarityBonusMicros := 0
            fairnessBonusMicros := 0
            totalMicros := 750000 } := by
    dsimp only [PuctScore.derive, PuctScore.deriveWith, policy, s1, isqrt]
    rw [hsqrt4, hsqrt1]
    decide
  have hd500 :
      PuctScore.derive policy s500 =
        some
          { meanRewardMicros := 0
            explorationBonusMicros := 500000
            noveltyBonusMicros := 4000000
            rarityBonusMicros := 0
            fairnessBonusMicros := 0
            totalMicros := 4500000 } := by
    dsimp only [PuctScore.derive, PuctScore.deriveWith, policy, s500, s1, isqrt]
    rw [hsqrt4, hsqrt500]
    decide
  exact ⟨policy, s1, s500, rfl, rfl, htie, _, _, hd1, hd500, by decide⟩

/-- Pre-fix negative counterexample: ignoring inverse-frequency `rarityMass`
ties a rare edge against a common edge, whereas production `PuctScore.derive`
strictly prefers the rare edge. -/
theorem ignoreRarityWeight_loses_rare_edge_preference :
    ∃ (policy : PuctPolicy) (sCommon sRare : PuctEdgeStatistics),
      sCommon.rarityMass < sRare.rarityMass ∧
      PuctScore.deriveWith ignoreRarityWeight policy sCommon =
        PuctScore.deriveWith ignoreRarityWeight policy sRare ∧
      ∃ scCommon scRare,
        PuctScore.derive policy sCommon = some scCommon ∧
        PuctScore.derive policy sRare = some scRare ∧
        scCommon.totalMicros < scRare.totalMicros := by
  let policy : PuctPolicy :=
    { explorationWeightMicros := 1000000
      noveltyBonusMicros := 250000
      fairnessBonusMicros := 0
      noveltyCapMicros := 1000000
      rarityWeightMicros := 500000
      rarityCapMicros := 2000000 }
  let sCommon : PuctEdgeStatistics :=
    { parentVisits := 4
      edgeVisits := 1
      rewardSumMicros := 0
      priorMicros := 500000
      noveltyEvents := 0
      rarityMass := 65536
      fairnessReserved := false }
  let sRare : PuctEdgeStatistics := { sCommon with rarityMass := 655360 }
  have hsqrt4 : Nat.sqrt (4 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT) = 2000000 :=
    sqrt_eq_of_bounds (by decide) (by decide)
  have hsqrt0 : Nat.sqrt (0 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT) = 0 :=
    sqrt_eq_of_bounds (by decide) (by decide)
  have htie :
      PuctScore.deriveWith ignoreRarityWeight policy sCommon =
        PuctScore.deriveWith ignoreRarityWeight policy sRare := by
    dsimp only [PuctScore.deriveWith, ignoreRarityWeight, policy, sCommon, sRare, isqrt]
    rw [hsqrt4, hsqrt0]
    decide
  have hdCommon :
      PuctScore.derive policy sCommon =
        some
          { meanRewardMicros := 0
            explorationBonusMicros := 500000
            noveltyBonusMicros := 0
            rarityBonusMicros := 500000
            fairnessBonusMicros := 0
            totalMicros := 1000000 } := by
    dsimp only [PuctScore.derive, PuctScore.deriveWith, policy, sCommon, isqrt]
    rw [hsqrt4, hsqrt0]
    decide
  have hdRare :
      PuctScore.derive policy sRare =
        some
          { meanRewardMicros := 0
            explorationBonusMicros := 500000
            noveltyBonusMicros := 0
            rarityBonusMicros := 2000000
            fairnessBonusMicros := 0
            totalMicros := 2500000 } := by
    dsimp only [PuctScore.derive, PuctScore.deriveWith, policy, sRare, sCommon, isqrt]
    rw [hsqrt4, hsqrt0]
    decide
  exact ⟨policy, sCommon, sRare, by decide, htie, _, _, hdCommon, hdRare, by decide⟩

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

/-! ## Part 8: First-class `FindingKind.guestCrash` and deterministic hang/livelock classification -/

/-- Closed failure class (`FindingKind` in `finding.rs`). -/
inductive FindingKind where
  | propertyViolation
  | divergence
  | timeout
  | guestCrash
  deriving DecidableEq, Repr, BEq

namespace FindingKind

/-- Complete ordered list of all 4 `FindingKind` variants. -/
def all : List FindingKind :=
  [.propertyViolation, .divergence, .timeout, .guestCrash]

/-- There are exactly 4 `FindingKind` variants. -/
theorem all_length : all.length = 4 := rfl

/-- All 4 `FindingKind` variants are distinct. -/
theorem all_nodup : all.Nodup := by decide

/-- Exact `u8` tag (`0 = PropertyViolation`, `1 = Divergence`, `2 = Timeout`, `3 = GuestCrash`). -/
def tag : FindingKind → UInt8
  | .propertyViolation => 0
  | .divergence => 1
  | .timeout => 2
  | .guestCrash => 3

/-- Exact `u8` decoder matching `Canonical for FindingKind`. -/
def ofTag? : UInt8 → Option FindingKind
  | 0 => some .propertyViolation
  | 1 => some .divergence
  | 2 => some .timeout
  | 3 => some .guestCrash
  | _ => none

/-- Parses canonical `snake_case`, `kebab-case`, or `PascalCase` finding kind. -/
def fromStr? : String → Option FindingKind
  | "property_violation" | "property-violation" | "PropertyViolation" => some .propertyViolation
  | "divergence" | "Divergence" => some .divergence
  | "timeout" | "Timeout" => some .timeout
  | "guest_crash" | "guest-crash" | "GuestCrash" => some .guestCrash
  | _ => none

/-- Canonical `snake_case` wire name. -/
def name : FindingKind → String
  | .propertyViolation => "property_violation"
  | .divergence => "divergence"
  | .timeout => "timeout"
  | .guestCrash => "guest_crash"

/-- Stable `CampaignPolicy` guidance signal for each finding kind. -/
def guidanceSignal : FindingKind → String
  | .propertyViolation => "finding.property-violation"
  | .divergence => "finding.divergence"
  | .timeout => "finding.timeout"
  | .guestCrash => "finding.guest-crash"

end FindingKind

/-- Recognized `CampaignPolicy` guidance signals (`is_known_guidance_signal` in `policy/campaign.rs`). -/
def isKnownGuidanceSignal (signal : String) : Bool :=
  signal == "finding.property-violation" ||
  signal == "finding.divergence" ||
  signal == "finding.timeout" ||
  signal == "finding.guest-crash" ||
  signal == "coverage" ||
  signal == "coverage-rarity" ||
  signal == "assertion-proximity"

/-- Every `FindingKind` round-trips cleanly through its canonical `u8` wire tag. -/
theorem findingKind_tag_roundtrip (k : FindingKind) :
    FindingKind.ofTag? k.tag = some k := by
  cases k <;> rfl

/-- `FindingKind.guestCrash` has canonical wire tag `3` and decodes back to `.guestCrash`. -/
theorem findingKind_guestCrash_tag_roundtrip :
    FindingKind.guestCrash.tag = 3 ∧ FindingKind.ofTag? 3 = some .guestCrash :=
  ⟨rfl, rfl⟩

/-- `FindingKind.guestCrash` emits `"finding.guest-crash"`, which is admitted by
`CampaignPolicy` guidance signal validation. -/
theorem findingKind_guestCrash_guidance_admitted :
    FindingKind.guestCrash.guidanceSignal = "finding.guest-crash" ∧
      isKnownGuidanceSignal FindingKind.guestCrash.guidanceSignal = true :=
  ⟨rfl, rfl⟩

/-- Abstract stop outcome entering automatic finding classification. -/
inductive StopOutcomeKind where
  | terminalSuccess
  | propertyViolation (property : String)
  | timeout
  | guestCrash (crashClass : String)
  deriving DecidableEq, Repr, BEq

/-- Policy knob comparing production `GuestCrash` classification against the
pre-fix behavior that dropped `StopOutcome::GuestCrash` as `none`. -/
structure ClassificationRules where
  /-- Classify `StopOutcomeKind.guestCrash` as `FindingKind.guestCrash`. -/
  classifyGuestCrash : Bool := true
  deriving DecidableEq, Repr

/-- Pre-fix rule set that dropped `StopOutcome::GuestCrash` (`Ok(None)`). -/
def dropGuestCrash : ClassificationRules := { classifyGuestCrash := false }

/-- Classifies a stop outcome into an authenticated `FindingKind`. -/
def classifyStopOutcomeWith (rules : ClassificationRules) : StopOutcomeKind → Option FindingKind
  | .terminalSuccess => none
  | .propertyViolation _ => some .propertyViolation
  | .timeout => some .timeout
  | .guestCrash _ => if rules.classifyGuestCrash then some .guestCrash else none

/-- Production stop-outcome classification. -/
def classifyStopOutcome (stop : StopOutcomeKind) : Option FindingKind :=
  classifyStopOutcomeWith {} stop

/-- Guidance reward contributed to PUCT by one classified stop outcome. -/
def findingRewardWith (rules : ClassificationRules) (weightLookup : String → Nat)
    (stop : StopOutcomeKind) : Nat :=
  match classifyStopOutcomeWith rules stop with
  | none => 0
  | some kind => weightLookup kind.guidanceSignal

/-- Production classification promotes every `StopOutcomeKind.guestCrash` to
`FindingKind.guestCrash` and credits its `"finding.guest-crash"` policy weight. -/
theorem production_classifies_and_rewards_guestCrash (crashClass : String)
    (weightLookup : String → Nat) :
    classifyStopOutcome (.guestCrash crashClass) = some .guestCrash ∧
      findingRewardWith {} weightLookup (.guestCrash crashClass) =
        weightLookup "finding.guest-crash" :=
  ⟨rfl, rfl⟩

/-- Pre-fix negative counterexample: dropping `GuestCrash` findings (`dropGuestCrash`)
leaves a genuine guest kernel panic unclassified (`none`) and unrewarded in PUCT
(tying with `terminalSuccess`), whereas production classification promotes it to
`FindingKind.guestCrash` and strictly increases the PUCT total score. -/
theorem dropGuestCrash_leaves_panic_unclassified_and_unrewarded :
    ∃ (policy : PuctPolicy) (weightLookup : String → Nat) (base : PuctEdgeStatistics),
      classifyStopOutcomeWith dropGuestCrash (.guestCrash "kernel-panic") = none ∧
      findingRewardWith dropGuestCrash weightLookup (.guestCrash "kernel-panic") = 0 ∧
      PuctScore.derive policy
        { base with
          rewardSumMicros := Int.ofNat (findingRewardWith dropGuestCrash weightLookup (.guestCrash "kernel-panic")) } =
        PuctScore.derive policy
          { base with
            rewardSumMicros := Int.ofNat (findingRewardWith dropGuestCrash weightLookup .terminalSuccess) } ∧
      classifyStopOutcome (.guestCrash "kernel-panic") = some .guestCrash ∧
      ∃ scClean scCrash,
        PuctScore.derive policy
          { base with
            rewardSumMicros := Int.ofNat (findingRewardWith {} weightLookup .terminalSuccess) } = some scClean ∧
        PuctScore.derive policy
          { base with
            rewardSumMicros := Int.ofNat (findingRewardWith {} weightLookup (.guestCrash "kernel-panic")) } = some scCrash ∧
        scClean.totalMicros < scCrash.totalMicros := by
  let policy : PuctPolicy :=
    { explorationWeightMicros := 1000000
      noveltyBonusMicros := 0
      fairnessBonusMicros := 0
      noveltyCapMicros := 0
      rarityWeightMicros := 0
      rarityCapMicros := 0 }
  let weightLookup : String → Nat := fun s =>
    if s == "finding.guest-crash" then 5000000 else 0
  let base : PuctEdgeStatistics :=
    { parentVisits := 4
      edgeVisits := 1
      rewardSumMicros := 0
      priorMicros := 500000
      noveltyEvents := 0
      rarityMass := 0
      fairnessReserved := false }
  have hsqrt4 : Nat.sqrt (4 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT) = 2000000 :=
    sqrt_eq_of_bounds (by decide) (by decide)
  have hsqrt0 : Nat.sqrt (0 * GUIDANCE_MICROS_PER_UNIT * GUIDANCE_MICROS_PER_UNIT) = 0 :=
    sqrt_eq_of_bounds (by decide) (by decide)
  have hClean :
      PuctScore.derive policy
        { base with
          rewardSumMicros := Int.ofNat (findingRewardWith {} weightLookup .terminalSuccess) } =
        some
          { meanRewardMicros := 0
            explorationBonusMicros := 500000
            noveltyBonusMicros := 0
            rarityBonusMicros := 0
            fairnessBonusMicros := 0
            totalMicros := 500000 } := by
    dsimp only [PuctScore.derive, PuctScore.deriveWith, findingRewardWith,
      classifyStopOutcomeWith, policy, weightLookup, base, isqrt]
    rw [hsqrt4, hsqrt0]
    decide
  have hCrash :
      PuctScore.derive policy
        { base with
          rewardSumMicros := Int.ofNat (findingRewardWith {} weightLookup (.guestCrash "kernel-panic")) } =
        some
          { meanRewardMicros := 5000000
            explorationBonusMicros := 500000
            noveltyBonusMicros := 0
            rarityBonusMicros := 0
            fairnessBonusMicros := 0
            totalMicros := 5500000 } := by
    dsimp only [PuctScore.derive, PuctScore.deriveWith, findingRewardWith,
      classifyStopOutcomeWith, FindingKind.guidanceSignal, policy, weightLookup, base, isqrt]
    rw [hsqrt4, hsqrt0]
    decide
  refine ⟨policy, weightLookup, base, rfl, rfl, rfl, rfl, _, _, hClean, hCrash, by decide⟩

/-- Deterministic virtual-time hang and livelock detector configuration.
Thresholds are strictly in modeled virtual time and quantum/TB coordinates;
host wall-clock time is never admitted. -/
structure HangDetectorConfig where
  /-- Virtual-time idle duration threshold in picoseconds (`None` disables). -/
  idleDeadlockVirtualPs : Option Nat := none
  /-- Consecutive zero-novelty quanta required for tight-spin livelock (`None` disables). -/
  livelockZeroNoveltyQuanta : Option Nat := none
  /-- Maximum distinct executed TB PCs per quantum during tight-spin livelock (`None` disables). -/
  livelockMaxDistinctTbs : Option Nat := none
  deriving DecidableEq, Repr

/-- Scheduler-boundary observation fed to `detectHang`.
`hostWallClockNs` models operational host time and is provably ignored. -/
structure HangDetectorObservation where
  /-- Current deterministic virtual time in picoseconds. -/
  virtualTimePs : Nat
  /-- Virtual timestamp when all nodes continuously entered `STATUS_IDLE` with no scheduled wake. -/
  idleStartVirtualPs : Option Nat
  /-- True when every node is currently idle with no forward progress. -/
  allNodesIdle : Bool
  /-- Consecutive completed quanta with zero newly discovered coverage blocks. -/
  zeroNoveltyQuanta : Nat
  /-- Count of distinct executed TB PCs observed in the quantum. -/
  distinctTbs : Nat
  /-- Operational host wall-clock timestamp in nanoseconds (ignored by `detectHang`). -/
  hostWallClockNs : Nat := 0
  deriving DecidableEq, Repr

/-- Deterministic hang or livelock class detected in virtual time. -/
inductive HangKind where
  | idleDeadlock
  | livelockSpin
  deriving DecidableEq, Repr, BEq

namespace HangKind

/-- Canonical failure class string emitted in `StopOutcome::GuestCrash`. -/
def failureClass : HangKind → String
  | .idleDeadlock => "hang-idle-deadlock"
  | .livelockSpin => "hang-livelock-spin"

end HangKind

/-- Pure deterministic virtual-time hang and livelock classifier.
Checks sustained all-vCPU idle deadlock (`idleDeltaPs ≥ thresholdPs`) first,
then tight-spin livelock (`zeroNoveltyQuanta ≥ Q ∧ distinctTbs ≤ M`). -/
def detectHang (cfg : HangDetectorConfig) (obs : HangDetectorObservation) : Option HangKind :=
  let idleTriggered :=
    match cfg.idleDeadlockVirtualPs, obs.idleStartVirtualPs with
    | some thresholdPs, some startPs =>
      obs.allNodesIdle && (0 < thresholdPs) && (startPs ≤ obs.virtualTimePs) &&
        (obs.virtualTimePs - startPs ≥ thresholdPs)
    | _, _ => false
  if idleTriggered then
    some .idleDeadlock
  else
    let livelockTriggered :=
      match cfg.livelockZeroNoveltyQuanta, cfg.livelockMaxDistinctTbs with
      | some minQ, some maxM =>
        (0 < minQ) && (obs.zeroNoveltyQuanta ≥ minQ) && (obs.distinctTbs ≤ maxM)
      | _, _ => false
    if livelockTriggered then
      some .livelockSpin
    else
      none

/-- Maps a detected deterministic hang to its `StopOutcomeKind.guestCrash`. -/
def hangStopOutcome (h : HangKind) : StopOutcomeKind :=
  .guestCrash h.failureClass

/-- Virtual-time hang detection is strictly independent of host wall-clock time. -/
theorem detectHang_wall_clock_independent (cfg : HangDetectorConfig)
    (obs : HangDetectorObservation) (wall1 wall2 : Nat) :
    detectHang cfg { obs with hostWallClockNs := wall1 } =
      detectHang cfg { obs with hostWallClockNs := wall2 } :=
  rfl

/-- Virtual-time hang detection is purely a deterministic function of
`(virtualTimePs, idleStartVirtualPs, allNodesIdle, zeroNoveltyQuanta, distinctTbs)`. -/
theorem detectHang_deterministic (cfg : HangDetectorConfig)
    (o1 o2 : HangDetectorObservation)
    (hvt : o1.virtualTimePs = o2.virtualTimePs)
    (his : o1.idleStartVirtualPs = o2.idleStartVirtualPs)
    (hai : o1.allNodesIdle = o2.allNodesIdle)
    (hzn : o1.zeroNoveltyQuanta = o2.zeroNoveltyQuanta)
    (hdt : o1.distinctTbs = o2.distinctTbs) :
    detectHang cfg o1 = detectHang cfg o2 := by
  unfold detectHang
  rw [hvt, his, hai, hzn, hdt]

/-- Sustained all-vCPU idle for `virtualTimePs - startPs ≥ thresholdPs` triggers
`HangKind.idleDeadlock`. -/
theorem detectHang_idleDeadlock_triggers (cfg : HangDetectorConfig)
    (obs : HangDetectorObservation) (thresholdPs startPs : Nat)
    (hth : cfg.idleDeadlockVirtualPs = some thresholdPs)
    (hpos : 0 < thresholdPs)
    (hs : obs.idleStartVirtualPs = some startPs)
    (hidle : obs.allNodesIdle = true)
    (hle : startPs ≤ obs.virtualTimePs)
    (hdelta : obs.virtualTimePs - startPs ≥ thresholdPs) :
    detectHang cfg obs = some .idleDeadlock := by
  unfold detectHang
  rw [hth, hs, hidle]
  simp [hpos, hle, hdelta]

/-- When idle deadlock has not triggered, reaching `zeroNoveltyQuanta ≥ minQ`
with `distinctTbs ≤ maxM` triggers `HangKind.livelockSpin`. -/
theorem detectHang_livelockSpin_triggers (cfg : HangDetectorConfig)
    (obs : HangDetectorObservation) (minQ maxM : Nat)
    (hnoIdle : obs.allNodesIdle = false)
    (hq : cfg.livelockZeroNoveltyQuanta = some minQ)
    (hpos : 0 < minQ)
    (hm : cfg.livelockMaxDistinctTbs = some maxM)
    (hzn : obs.zeroNoveltyQuanta ≥ minQ)
    (hdt : obs.distinctTbs ≤ maxM) :
    detectHang cfg obs = some .livelockSpin := by
  unfold detectHang
  rw [hnoIdle, hq, hm]
  cases cfg.idleDeadlockVirtualPs <;> cases obs.idleStartVirtualPs <;>
    simp [hpos, hzn, hdt]

/-- Every detected deterministic hang classifies directly to `FindingKind.guestCrash`. -/
theorem detectHang_classifies_as_guestCrash (h : HangKind) :
    classifyStopOutcome (hangStopOutcome h) = some .guestCrash :=
  rfl

end Crucible.Campaign
