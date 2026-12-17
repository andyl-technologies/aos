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

/-!
# Single-draw hazard resolution and `BranchOutcome` override soundness (`HazardSingleDraw`)

Formal specification of Crucible's single-draw `BindingMapping::Hazard` contract
across `crucible-engine` (`binding_runtime/mapping_helpers.rs`,
`binding_runtime/search_helpers.rs`, `binding_runtime/evaluation.rs`),
`crucible-qemu-host` (`storage_fault_resolver/helpers.rs`), and
`crucible-daemon` (`vm_lifecycle/network_faults/route/frame_action.rs`).

## Defect reproduced under `preFixDoubleDrawRules` (`doubleDrawAdapter = true`)

Previously, `FaultBindingRuntime` performed the primary hazard draw
(`exact_hazard_draw < probability`), allowed `BindingSearchPolicy::BranchOutcome`
to override `MappingDecision` to `Apply` or `NoAction`, and then emitted
`ResolvedMappingOutput::Hazard { probability_millionths }` without carrying the
authoritative resolved `fired : Bool`. Downstream storage and network adapters
then performed a **second independent RNG draw** against `probability_millionths`:

* `preFix_branchOutcome_apply_silently_suppressed`: a concrete `BranchOutcome::Apply`
  override with `probability = 50_000` (5%) is silently suppressed (`effectiveFired = false`)
  by the second adapter draw.
* `preFix_fixed_primary_success_silently_dropped`: under `Fixed`, a concrete
  opportunity whose primary draw succeeded (`primaryDraw = 12_345 < 50_000`) is
  silently dropped when `adapterDraw = 50_000 ≥ 50_000`.
* `preFix_fixed_double_draw_joint_condition`: for every `0 < p < 1_000_000`,
  `Fixed` requires **both** independent draws to succeed (`primaryDraw < p ∧ adapterDraw < p`),
  yielding an effective firing rate of `p²` instead of `p`.

## Positive theorems under `fixedRules` (`doubleDrawAdapter = false`)

When `ResolvedMappingOutput::Hazard { probability_millionths, fired }` carries
the authoritative boolean (`fired = (decision == .apply)`) and adapters honor
`fired` directly without drawing a second time:

* `branchOutcome_apply_always_fires`: forcing `BranchOutcome::Apply` yields
  `effectiveFired = true` for every probability `p` and every RNG draw state.
* `branchOutcome_noAction_never_fires`: forcing `BranchOutcome::NoAction` yields
  `effectiveFired = false` for every probability `p` and every RNG draw state.
* `fixed_hazard_single_draw_exact`: under `Fixed`,
  `effectiveFired = true ↔ primaryDraw < p` (exact single-draw semantics).
* `branchOutcome_none_single_draw_exact`: under `BranchOutcome` with no active
  override, `effectiveFired = true ↔ primaryDraw < p`.
* `fixed_adapter_independent_of_adapterDraw`: effective hazard firing under
  `fixedRules` is completely independent of any adapter-side RNG draw.
* `direct_adapter_obeys_authoritative_fired`: invoking an adapter directly on
  `ResolvedMappingOutput.hazard p fired` returns `fired` unconditionally.
* `direct_adapter_parameter_probability_single_draw`: non-hazard
  `MapParameter(Probability)` actions still perform their single adapter draw.
-/

namespace Crucible.Engine.FaultSignal.HazardSingleDraw

/-- Exact probability denominator (`1_000_000` millionths = 100%). -/
def MILLIONTHS_DENOM : Nat := 1_000_000

/-- Policy knob comparing the pre-fix double-drawing adapter (`doubleDrawAdapter = true`)
against the fixed single-draw adapter (`doubleDrawAdapter = false`). -/
structure Rules where
  /-- When `true`, the adapter ignores `ResolvedMappingOutput.hazard.fired` and
  performs a second independent RNG draw against `probabilityMillionths`. -/
  doubleDrawAdapter : Bool := false
  deriving DecidableEq, Repr, BEq

/-- Fixed production rules: adapters obey the authoritative `fired` outcome directly. -/
def fixedRules : Rules :=
  { doubleDrawAdapter := false }

/-- Pre-fix rules reproducing the adapter double-draw bug. -/
def preFixDoubleDrawRules : Rules :=
  { doubleDrawAdapter := true }

/-- Opportunity-level mapping decision produced by `map_binding` and optionally
overridden by `apply_search_policy`. -/
inductive MappingDecision where
  | noAction
  | apply
  deriving DecidableEq, Repr, BEq

/-- Search policy governing a `BindingMapping::Hazard` binding. -/
inductive SearchPolicy where
  /-- Fixed execution with no search override. -/
  | fixed
  /-- `BindingSearchPolicy::BranchOutcome` with an optional explorer override. -/
  | branchOutcome (override : Option MappingDecision)
  deriving DecidableEq, Repr, BEq

/-- Subset of `ResolvedMappingOutput` relevant to probabilistic adapter resolution. -/
inductive ResolvedMappingOutput where
  /-- Resolved `BindingMapping::Hazard` output carrying both provenance probability
  and the authoritative single-draw / `BranchOutcome`-resolved `fired` boolean. -/
  | hazard (probabilityMillionths : Nat) (fired : Bool)
  /-- Resolved `BindingMapping::MapParameter(Probability)` output, where no primary
  draw occurred in `FaultBindingRuntime` and the adapter performs the single draw. -/
  | parameterProbability (probabilityMillionths : Nat)
  deriving DecidableEq, Repr, BEq

/-- Inputs to one opportunity-level hazard evaluation across engine and adapter. -/
structure HazardOpportunityInput where
  /-- Admitted probability in millionths (`0..=1_000_000`). -/
  probabilityMillionths : Nat
  /-- Primary uniform draw in `[0, 1_000_000)` produced by `exact_hazard_draw`. -/
  primaryDraw : Nat
  /-- Adapter-side uniform draw in `[0, 1_000_000)` used by double-draw adapters or
  non-hazard `MapParameter(Probability)` effects. -/
  adapterDraw : Nat
  /-- Search policy and optional override applied to this opportunity. -/
  policy : SearchPolicy
  deriving DecidableEq, Repr, BEq

/-- Primary draw evaluation matching `mapping_helpers.rs::map_binding` (`draw < probability`). -/
def primaryHazardDecision (probabilityMillionths primaryDraw : Nat) : MappingDecision :=
  if primaryDraw < probabilityMillionths then .apply else .noAction

/-- Search-policy override matching `search_helpers.rs::apply_search_policy`. -/
def applySearchPolicy (policy : SearchPolicy) (initial : MappingDecision) : MappingDecision :=
  match policy with
  | .fixed => initial
  | .branchOutcome none => initial
  | .branchOutcome (some forced) => forced

/-- Constructs `ResolvedMappingOutput::Hazard` carrying the authoritative `fired` outcome. -/
def resolveHazardOutput (probabilityMillionths : Nat) (decision : MappingDecision) :
    ResolvedMappingOutput :=
  .hazard probabilityMillionths (decision == .apply)

/-- Adapter-side probability test matching `storage_fault_resolver/helpers.rs`
and `network_faults/route/random_and_selection.rs`. -/
def adapterDrawFires (probabilityMillionths adapterDraw : Nat) : Bool :=
  if probabilityMillionths == 0 then
    false
  else if probabilityMillionths >= MILLIONTHS_DENOM then
    true
  else
    adapterDraw < probabilityMillionths

/-- Adapter-side `probability_applies` decision for a resolved mapping output. -/
def adapterProbabilityApplies (rules : Rules) (output : ResolvedMappingOutput) (adapterDraw : Nat) :
    Bool :=
  match output with
  | .hazard p fired =>
    if rules.doubleDrawAdapter then
      adapterDrawFires p adapterDraw
    else
      fired
  | .parameterProbability p =>
    adapterDrawFires p adapterDraw

/-- Complete end-to-end effective firing outcome of a hazard opportunity across
`map_binding`, `apply_search_policy`, `apply_decision`, and adapter resolution. -/
def evaluateHazardEndToEnd (rules : Rules) (input : HazardOpportunityInput) : Bool :=
  let initial := primaryHazardDecision input.probabilityMillionths input.primaryDraw
  let decision := applySearchPolicy input.policy initial
  match decision with
  | .noAction => false
  | .apply =>
    let output := resolveHazardOutput input.probabilityMillionths decision
    adapterProbabilityApplies rules output input.adapterDraw

/-! ## Pre-fix negative counterexamples (`doubleDrawAdapter = true`) -/

/-- Pre-fix counterexample 1: under `doubleDrawAdapter = true`, forcing
`BranchOutcome::Apply` with `probability = 50_000` (5%) is silently suppressed
(`effectiveFired = false`) when the adapter's second RNG draw lands at or above
`50_000`. -/
theorem preFix_branchOutcome_apply_silently_suppressed :
    let input : HazardOpportunityInput :=
      { probabilityMillionths := 50_000
        primaryDraw := 750_000
        adapterDraw := 50_000
        policy := .branchOutcome (some .apply) }
    input.probabilityMillionths = 50_000 ∧
      input.policy = .branchOutcome (some .apply) ∧
      evaluateHazardEndToEnd preFixDoubleDrawRules input = false := by
  refine ⟨rfl, rfl, ?_⟩
  decide

/-- General pre-fix `BranchOutcome::Apply` suppression: for every interior
probability `0 < p < 1_000_000` and every `adapterDraw ≥ p`, the double-drawing
adapter silently suppresses the forced fault. -/
theorem preFix_branchOutcome_apply_suppressed_whenever_adapterDraw_ge
    (p primaryDraw adapterDraw : Nat)
    (hpPos : 0 < p) (hpLt : p < MILLIONTHS_DENOM) (hge : p ≤ adapterDraw) :
    evaluateHazardEndToEnd preFixDoubleDrawRules
      { probabilityMillionths := p
        primaryDraw := primaryDraw
        adapterDraw := adapterDraw
        policy := .branchOutcome (some .apply) } = false := by
  have hpNe0 : (p == 0) = false := by
    simp only [beq_eq_false_iff_ne]
    omega
  have hpNotGe : ¬ (p ≥ MILLIONTHS_DENOM) := by omega
  have hNotLt : ¬ (adapterDraw < p) := by omega
  simp [evaluateHazardEndToEnd, applySearchPolicy, resolveHazardOutput,
    adapterProbabilityApplies, preFixDoubleDrawRules, adapterDrawFires,
    hpNe0, hpNotGe, hNotLt]

/-- Pre-fix counterexample 2: under `doubleDrawAdapter = true` and `Fixed`, a
concrete opportunity whose primary draw succeeded (`primaryDraw = 12_345 < 50_000`)
is silently dropped when `adapterDraw = 50_000 ≥ 50_000`, demonstrating the `p²`
double-draw defect. -/
theorem preFix_fixed_primary_success_silently_dropped :
    let input : HazardOpportunityInput :=
      { probabilityMillionths := 50_000
        primaryDraw := 12_345
        adapterDraw := 50_000
        policy := .fixed }
    input.primaryDraw < input.probabilityMillionths ∧
      input.probabilityMillionths ≤ input.adapterDraw ∧
      evaluateHazardEndToEnd preFixDoubleDrawRules input = false := by
  decide

/-- General pre-fix `p²` characterization: under `doubleDrawAdapter = true` and
`Fixed`, an interior probability `0 < p < 1_000_000` fires iff **both**
`primaryDraw < p` and `adapterDraw < p` succeed independently. -/
theorem preFix_fixed_double_draw_joint_condition
    (p primaryDraw adapterDraw : Nat)
    (hpPos : 0 < p) (hpLt : p < MILLIONTHS_DENOM) :
    evaluateHazardEndToEnd preFixDoubleDrawRules
      { probabilityMillionths := p
        primaryDraw := primaryDraw
        adapterDraw := adapterDraw
        policy := .fixed } = true ↔
      primaryDraw < p ∧ adapterDraw < p := by
  have hpNe0 : (p == 0) = false := by
    simp only [beq_eq_false_iff_ne]
    omega
  have hpNotGe : ¬ (p ≥ MILLIONTHS_DENOM) := by omega
  unfold evaluateHazardEndToEnd primaryHazardDecision applySearchPolicy
  dsimp only
  cases Nat.decLt primaryDraw p with
  | isTrue hlt =>
    simp [resolveHazardOutput, adapterProbabilityApplies, preFixDoubleDrawRules,
      adapterDrawFires, hpNe0, hpNotGe, hlt]
  | isFalse hnlt =>
    simp [hnlt]

/-! ## Positive soundness theorems (`doubleDrawAdapter = false`) -/

/-- Under `fixedRules`, forcing `BranchOutcome::Apply` yields `effectiveFired = true`
for every probability `p` and every RNG draw state `(primaryDraw, adapterDraw)`. -/
theorem branchOutcome_apply_always_fires
    (p primaryDraw adapterDraw : Nat) :
    evaluateHazardEndToEnd fixedRules
      { probabilityMillionths := p
        primaryDraw := primaryDraw
        adapterDraw := adapterDraw
        policy := .branchOutcome (some .apply) } = true := by
  rfl

/-- Under `fixedRules`, forcing `BranchOutcome::NoAction` yields `effectiveFired = false`
for every probability `p` and every RNG draw state `(primaryDraw, adapterDraw)`. -/
theorem branchOutcome_noAction_never_fires
    (p primaryDraw adapterDraw : Nat) :
    evaluateHazardEndToEnd fixedRules
      { probabilityMillionths := p
        primaryDraw := primaryDraw
        adapterDraw := adapterDraw
        policy := .branchOutcome (some .noAction) } = false := by
  rfl

/-- Under `fixedRules` and `Fixed`, hazard resolution obeys exact single-draw
semantics: `effectiveFired = true ↔ primaryDraw < p`. -/
theorem fixed_hazard_single_draw_exact
    (p primaryDraw adapterDraw : Nat) :
    evaluateHazardEndToEnd fixedRules
      { probabilityMillionths := p
        primaryDraw := primaryDraw
        adapterDraw := adapterDraw
        policy := .fixed } = true ↔
      primaryDraw < p := by
  unfold evaluateHazardEndToEnd primaryHazardDecision applySearchPolicy
  dsimp only
  cases Nat.decLt primaryDraw p with
  | isTrue hlt =>
    simp [resolveHazardOutput, adapterProbabilityApplies, fixedRules, hlt]
    rfl
  | isFalse hnlt =>
    simp [hnlt]

/-- Under `fixedRules` and `BranchOutcome` with no active override (`none`),
hazard resolution likewise obeys exact single-draw semantics. -/
theorem branchOutcome_none_single_draw_exact
    (p primaryDraw adapterDraw : Nat) :
    evaluateHazardEndToEnd fixedRules
      { probabilityMillionths := p
        primaryDraw := primaryDraw
        adapterDraw := adapterDraw
        policy := .branchOutcome none } = true ↔
      primaryDraw < p := by
  unfold evaluateHazardEndToEnd primaryHazardDecision applySearchPolicy
  dsimp only
  cases Nat.decLt primaryDraw p with
  | isTrue hlt =>
    simp [resolveHazardOutput, adapterProbabilityApplies, fixedRules, hlt]
    rfl
  | isFalse hnlt =>
    simp [hnlt]

/-- Under `fixedRules`, effective hazard firing never depends on any adapter-side
RNG draw regardless of policy or probability. -/
theorem fixed_adapter_independent_of_adapterDraw
    (p primaryDraw adapterDraw₁ adapterDraw₂ : Nat) (policy : SearchPolicy) :
    evaluateHazardEndToEnd fixedRules
      { probabilityMillionths := p
        primaryDraw := primaryDraw
        adapterDraw := adapterDraw₁
        policy := policy } =
    evaluateHazardEndToEnd fixedRules
      { probabilityMillionths := p
        primaryDraw := primaryDraw
        adapterDraw := adapterDraw₂
        policy := policy } := by
  unfold evaluateHazardEndToEnd
  dsimp only
  cases applySearchPolicy policy (primaryHazardDecision p primaryDraw) <;> rfl

/-- Direct adapter invocation under `fixedRules` always obeys the authoritative
`fired` boolean carried by `ResolvedMappingOutput.hazard`, never performing a
second RNG draw. -/
theorem direct_adapter_obeys_authoritative_fired
    (p : Nat) (fired : Bool) (adapterDraw : Nat) :
    adapterProbabilityApplies fixedRules (.hazard p fired) adapterDraw = fired := by
  rfl

/-- Direct adapter invocation on a non-hazard `MapParameter(Probability)` output
still performs its single draw (`adapterDraw < p` for `0 < p < 1_000_000`). -/
theorem direct_adapter_parameter_probability_single_draw
    (p adapterDraw : Nat) (hpPos : 0 < p) (hpLt : p < MILLIONTHS_DENOM) :
    adapterProbabilityApplies fixedRules (.parameterProbability p) adapterDraw = true ↔
      adapterDraw < p := by
  have hpNe0 : (p == 0) = false := by
    simp only [beq_eq_false_iff_ne]
    omega
  have hpNotGe : ¬ (p ≥ MILLIONTHS_DENOM) := by omega
  simp [adapterProbabilityApplies, adapterDrawFires, hpNe0, hpNotGe]

end Crucible.Engine.FaultSignal.HazardSingleDraw
