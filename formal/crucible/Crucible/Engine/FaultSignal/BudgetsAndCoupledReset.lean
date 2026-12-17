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
# Per-path fault budgets, burst windows, and atomic coupled power-cycle cache loss (`BudgetsAndCoupledReset`)

Formal specification of three linked invariants across `crucible-engine`
(`binding/search.rs`, `binding_runtime/search_helpers.rs`,
`binding_runtime/evaluation.rs`, `binding_runtime/checkpoint_validation.rs`)
and `crucible-daemon` (`vm_lifecycle/quantum_loop/signal_fault_boundary.rs`,
`vm_lifecycle/network_faults/interceptor/boundary_eval.rs`,
`vm_lifecycle/storage_faults/block_coordinator/trait_impl.rs`):

1. **Per-path fault budgets** (`firesCommitted ≤ maxFiresPerPath` and
   plan-wide `totalFiresCommitted ≤ maxTotalFaultFiresPerPath`):
   * Pre-fix counterexamples: omitting the budget gate allows repeated
     opportunities to exceed `maxFiresPerPath`, and failing to checkpoint
     `firesCommitted` across hot-fork / checkpoint-restore resets the counter
     and allows logical paths to exceed their configured budget.
   * Positive theorems: under `fixedBudgetRules`, every step, every finite
     trace, and every checkpoint/restore round-trip preserves both per-binding
     and plan-wide budget invariants, and once either budget is exhausted the
     binding deterministically resolves to skip (`fired = false`).

2. **`BranchBurst { burstLengths }` burst windows**:
   * Selecting burst length `k > 0` fires for `min k remainingBudget`
     consecutive opportunities (starting with the selection opportunity itself)
     while maintaining `firesCommitted + burstRemaining ≤ maxFiresPerPath` and
     `totalFiresCommitted ≤ maxTotalFaultFiresPerPath`.
   * Checkpointing `burstRemaining` preserves exact mid-burst continuation
     across hot-fork / checkpoint-restore.

3. **Atomic coupled `PowerCycle + VolatileCacheLoss`**:
   * Pre-fix counterexample: uncoupled `PowerCycle` wipes guest RAM while
     leaving dirty uncommitted volatile block-cache entries intact, allowing
     a post-crash guest read to observe un-flushed data.
   * Positive theorems: atomic coupled `PowerCycle + VolatileCacheLoss` wipes
     guest RAM and all uncommitted volatile block-cache entries in one atomic
     boundary transition, guaranteeing post-crash reads observe only the
     durable frontier (`durable_frontier_only_after_coupled_power_cycle`),
     preserving flushed writes, and isolating peer nodes.
-/

namespace Crucible.Engine.FaultSignal.BudgetsAndCoupledReset

/-! ## Part 1: Per-path fault budgets and `BranchBurst` windows -/

/-- Policy knobs comparing pre-fix unbudgeted / uncheckpointed execution against
the fixed production budget and checkpoint contract. -/
structure BudgetRules where
  /-- Enforces per-binding and plan-wide fire budgets before admitting a fire. -/
  enforceBudgetGate : Bool := true
  /-- Retains `firesCommitted`, `totalFiresCommitted`, and `burstRemaining`
  inside the checkpoint image across checkpoint/restore (hot-fork). -/
  preserveCountersOnRestore : Bool := true
  deriving DecidableEq, Repr, BEq

/-- Fixed production rules: budgets enforced fail-closed and preserved across restore. -/
def fixedBudgetRules : BudgetRules :=
  { enforceBudgetGate := true
    preserveCountersOnRestore := true }

/-- Pre-fix rules with no budget gate enforcement. -/
def preFixNoGateRules : BudgetRules :=
  { enforceBudgetGate := false
    preserveCountersOnRestore := true }

/-- Pre-fix rules that enforce a gate locally but drop counters on checkpoint/restore. -/
def preFixResetOnRestoreRules : BudgetRules :=
  { enforceBudgetGate := true
    preserveCountersOnRestore := false }

/-- Immutable budget configuration for one binding inside a fault-signal plan. -/
structure BudgetConfig where
  /-- Optional per-binding fire budget along one execution path. -/
  maxFiresPerPath : Option Nat
  /-- Optional plan-wide fire budget summed across all bindings on one path. -/
  maxTotalFaultFiresPerPath : Option Nat
  deriving DecidableEq, Repr, BEq

/-- Runtime budget and burst continuation state for one binding along a path. -/
structure PathBudgetState where
  /-- Fires committed by this binding along the current path. -/
  firesCommitted : Nat := 0
  /-- Total fires committed across all bindings along the current path. -/
  totalFiresCommitted : Nat := 0
  /-- Remaining forced consecutive fires from an active `BranchBurst` window. -/
  burstRemaining : Nat := 0
  deriving DecidableEq, Repr, BEq

/-- Opaque checkpoint image capturing (or, under pre-fix rules, dropping) budget counters. -/
structure BudgetCheckpoint where
  firesCommitted : Nat
  totalFiresCommitted : Nat
  burstRemaining : Nat
  deriving DecidableEq, Repr, BEq

/-- Captures the budget and burst continuation state into a checkpoint. -/
def captureCheckpoint (rules : BudgetRules) (st : PathBudgetState) : BudgetCheckpoint :=
  if rules.preserveCountersOnRestore then
    { firesCommitted := st.firesCommitted
      totalFiresCommitted := st.totalFiresCommitted
      burstRemaining := st.burstRemaining }
  else
    { firesCommitted := 0
      totalFiresCommitted := 0
      burstRemaining := 0 }

/-- Restores the budget and burst continuation state from a checkpoint. -/
def restoreCheckpoint (cp : BudgetCheckpoint) : PathBudgetState :=
  { firesCommitted := cp.firesCommitted
    totalFiresCommitted := cp.totalFiresCommitted
    burstRemaining := cp.burstRemaining }

/-- Remaining fire capacity for one binding under `cfg` and `st`. -/
def bindingBudgetAllows (cfg : BudgetConfig) (st : PathBudgetState) : Bool :=
  match cfg.maxFiresPerPath with
  | none => true
  | some maxF => decide (st.firesCommitted < maxF)

/-- Remaining fire capacity for the entire plan under `cfg` and `st`. -/
def planBudgetAllows (cfg : BudgetConfig) (st : PathBudgetState) : Bool :=
  match cfg.maxTotalFaultFiresPerPath with
  | none => true
  | some maxTotal => decide (st.totalFiresCommitted < maxTotal)

/-- Both per-binding and plan-wide budgets still allow at least one more fire. -/
def budgetAllowsFire (cfg : BudgetConfig) (st : PathBudgetState) : Bool :=
  bindingBudgetAllows cfg st && planBudgetAllows cfg st

/-- Exact remaining fire budget along this path (returns `none` when both caps are `none`). -/
def remainingBudget (cfg : BudgetConfig) (st : PathBudgetState) : Option Nat :=
  match cfg.maxFiresPerPath, cfg.maxTotalFaultFiresPerPath with
  | none, none => none
  | some maxF, none => some (maxF - st.firesCommitted)
  | none, some maxTotal => some (maxTotal - st.totalFiresCommitted)
  | some maxF, some maxTotal =>
    some (Nat.min (maxF - st.firesCommitted) (maxTotal - st.totalFiresCommitted))

/-- Bounds a requested burst length `k` by the remaining path budget. -/
def boundBurstLength (cfg : BudgetConfig) (st : PathBudgetState) (requested : Nat) : Nat :=
  match remainingBudget cfg st with
  | none => requested
  | some rem => Nat.min requested rem

/-- Opportunity action requested by search or model evaluation at one step. -/
inductive OpportunityRequest where
  /-- Do not fire (skip / `NoAction`). -/
  | skip
  /-- Request a single fire (`BranchOutcome::Apply` or `Fixed` hazard hit). -/
  | fireOnce
  /-- Select a `BranchBurst` window of length `k` (only consulted when `burstRemaining = 0`). -/
  | selectBurst (length : Nat)
  /-- Another binding in the same plan commits one fire (consumes plan-wide budget only). -/
  | peerBindingFire
  deriving DecidableEq, Repr, BEq

/-- Result of one opportunity evaluation step. -/
structure StepResult where
  /-- Whether this binding fired at this opportunity. -/
  fired : Bool
  /-- Post-step runtime budget and burst state. -/
  nextState : PathBudgetState
  deriving DecidableEq, Repr, BEq

/-- Executes one budget-gated opportunity step for a binding (including `BranchBurst`). -/
def stepOpportunity (rules : BudgetRules) (cfg : BudgetConfig)
    (st : PathBudgetState) (req : OpportunityRequest) : StepResult :=
  match req with
  | .peerBindingFire =>
    let allowed := if rules.enforceBudgetGate then planBudgetAllows cfg st else true
    if allowed then
      { fired := false
        nextState := { st with totalFiresCommitted := st.totalFiresCommitted + 1 } }
    else
      { fired := false, nextState := st }
  | .skip =>
    if st.burstRemaining > 0 then
      let allowed := if rules.enforceBudgetGate then budgetAllowsFire cfg st else true
      if allowed then
        { fired := true
          nextState :=
            { firesCommitted := st.firesCommitted + 1
              totalFiresCommitted := st.totalFiresCommitted + 1
              burstRemaining := st.burstRemaining - 1 } }
      else
        { fired := false
          nextState := { st with burstRemaining := 0 } }
    else
      { fired := false, nextState := st }
  | .fireOnce =>
    if st.burstRemaining > 0 then
      let allowed := if rules.enforceBudgetGate then budgetAllowsFire cfg st else true
      if allowed then
        { fired := true
          nextState :=
            { firesCommitted := st.firesCommitted + 1
              totalFiresCommitted := st.totalFiresCommitted + 1
              burstRemaining := st.burstRemaining - 1 } }
      else
        { fired := false
          nextState := { st with burstRemaining := 0 } }
    else
      let allowed := if rules.enforceBudgetGate then budgetAllowsFire cfg st else true
      if allowed then
        { fired := true
          nextState :=
            { firesCommitted := st.firesCommitted + 1
              totalFiresCommitted := st.totalFiresCommitted + 1
              burstRemaining := 0 } }
      else
        { fired := false, nextState := st }
  | .selectBurst k =>
    if st.burstRemaining > 0 then
      let allowed := if rules.enforceBudgetGate then budgetAllowsFire cfg st else true
      if allowed then
        { fired := true
          nextState :=
            { firesCommitted := st.firesCommitted + 1
              totalFiresCommitted := st.totalFiresCommitted + 1
              burstRemaining := st.burstRemaining - 1 } }
      else
        { fired := false
          nextState := { st with burstRemaining := 0 } }
    else if k == 0 then
      { fired := false, nextState := { st with burstRemaining := 0 } }
    else
      let eff := if rules.enforceBudgetGate then boundBurstLength cfg st k else k
      if eff > 0 then
        { fired := true
          nextState :=
            { firesCommitted := st.firesCommitted + 1
              totalFiresCommitted := st.totalFiresCommitted + 1
              burstRemaining := eff - 1 } }
      else
        { fired := false, nextState := { st with burstRemaining := 0 } }

/-- Executes a trace of opportunity requests, returning `(firesInTrace, finalState)`. -/
def runTrace (rules : BudgetRules) (cfg : BudgetConfig)
    (st : PathBudgetState) : List OpportunityRequest → Nat × PathBudgetState
  | [] => (0, st)
  | req :: rest =>
    let res := stepOpportunity rules cfg st req
    let (tailFires, finalSt) := runTrace rules cfg res.nextState rest
    ((if res.fired then 1 else 0) + tailFires, finalSt)

/-- Core budget and burst accounting invariant for a path state under `cfg`. -/
def BudgetInv (cfg : BudgetConfig) (st : PathBudgetState) : Prop :=
  st.firesCommitted ≤ st.totalFiresCommitted ∧
  (match cfg.maxFiresPerPath with
   | none => True
   | some maxF => st.firesCommitted + st.burstRemaining ≤ maxF) ∧
  (match cfg.maxTotalFaultFiresPerPath with
   | none => True
   | some maxTotal => st.totalFiresCommitted ≤ maxTotal)

/-- The initial empty state satisfies `BudgetInv` for every budget configuration. -/
theorem initial_satisfies_BudgetInv (cfg : BudgetConfig) :
    BudgetInv cfg { firesCommitted := 0, totalFiresCommitted := 0, burstRemaining := 0 } := by
  refine ⟨Nat.le_refl 0, ?_, ?_⟩
  · cases cfg.maxFiresPerPath <;> simp
  · cases cfg.maxTotalFaultFiresPerPath <;> simp

/-! ### Pre-fix negative counterexamples for fault budgets -/

/-- Pre-fix counterexample 1: without a budget gate (`enforceBudgetGate = false`),
two consecutive `fireOnce` opportunities with `maxFiresPerPath = some 1` commit
`2` fires, violating the configured per-path cap `1`. -/
theorem preFix_noBudgetGate_exceeds_maxFires :
    let cfg : BudgetConfig := { maxFiresPerPath := some 1, maxTotalFaultFiresPerPath := none }
    let (fires, finalSt) := runTrace preFixNoGateRules cfg {} [.fireOnce, .fireOnce]
    fires = 2 ∧ finalSt.firesCommitted = 2 ∧ finalSt.firesCommitted > 1 := by
  decide

/-- Pre-fix counterexample 2: when checkpoint/restore drops fire counters
(`preserveCountersOnRestore = false`), firing once before checkpoint and once
after restore commits `2` logical path fires despite `maxFiresPerPath = some 1`. -/
theorem preFix_checkpointRestore_resets_counter_and_exceeds_budget :
    let cfg : BudgetConfig := { maxFiresPerPath := some 1, maxTotalFaultFiresPerPath := none }
    let step1 := stepOpportunity preFixResetOnRestoreRules cfg {} .fireOnce
    let cp := captureCheckpoint preFixResetOnRestoreRules step1.nextState
    let restored := restoreCheckpoint cp
    let step2 := stepOpportunity preFixResetOnRestoreRules cfg restored .fireOnce
    let logicalPathFires := (if step1.fired then 1 else 0) + (if step2.fired then 1 else 0)
    step1.fired = true ∧ step2.fired = true ∧ logicalPathFires = 2 ∧ logicalPathFires > 1 := by
  decide

/-! ### Positive theorems for per-path budgets and `BranchBurst` -/

/-- Helper lemma: `bindingBudgetAllows = true` implies `firesCommitted < maxF` when capped. -/
private theorem bindingBudgetAllows_spec (cfg : BudgetConfig) (st : PathBudgetState)
    (h : bindingBudgetAllows cfg st = true) :
    match cfg.maxFiresPerPath with
    | none => True
    | some maxF => st.firesCommitted < maxF := by
  unfold bindingBudgetAllows at h
  cases hmax : cfg.maxFiresPerPath with
  | none => trivial
  | some maxF =>
    rw [hmax] at h
    exact of_decide_eq_true h

/-- Helper lemma: `planBudgetAllows = true` implies `totalFiresCommitted < maxTotal` when capped. -/
private theorem planBudgetAllows_spec (cfg : BudgetConfig) (st : PathBudgetState)
    (h : planBudgetAllows cfg st = true) :
    match cfg.maxTotalFaultFiresPerPath with
    | none => True
    | some maxTotal => st.totalFiresCommitted < maxTotal := by
  unfold planBudgetAllows at h
  cases hmax : cfg.maxTotalFaultFiresPerPath with
  | none => trivial
  | some maxTotal =>
    rw [hmax] at h
    exact of_decide_eq_true h

/-- Helper lemma: `boundBurstLength` never exceeds remaining binding or plan budget. -/
private theorem boundBurstLength_le_binding (cfg : BudgetConfig) (st : PathBudgetState) (k maxF : Nat)
    (hmax : cfg.maxFiresPerPath = some maxF) :
    boundBurstLength cfg st k ≤ maxF - st.firesCommitted := by
  unfold boundBurstLength remainingBudget
  rw [hmax]
  cases cfg.maxTotalFaultFiresPerPath with
  | none => exact Nat.min_le_right k (maxF - st.firesCommitted)
  | some maxTotal =>
    exact Nat.le_trans (Nat.min_le_right k _) (Nat.min_le_left _ _)

/-- Helper lemma: `boundBurstLength` never exceeds remaining plan budget. -/
private theorem boundBurstLength_le_plan (cfg : BudgetConfig) (st : PathBudgetState) (k maxTotal : Nat)
    (hmax : cfg.maxTotalFaultFiresPerPath = some maxTotal) :
    boundBurstLength cfg st k ≤ maxTotal - st.totalFiresCommitted := by
  unfold boundBurstLength remainingBudget
  rw [hmax]
  cases cfg.maxFiresPerPath with
  | none => exact Nat.min_le_right k (maxTotal - st.totalFiresCommitted)
  | some maxF =>
    exact Nat.le_trans (Nat.min_le_right k _) (Nat.min_le_right _ _)

/-- Every single step under `fixedBudgetRules` preserves `BudgetInv`. -/
theorem budget_invariant_preserved_by_step (cfg : BudgetConfig) (st : PathBudgetState)
    (req : OpportunityRequest) (hinv : BudgetInv cfg st) :
    BudgetInv cfg (stepOpportunity fixedBudgetRules cfg st req).nextState := by
  rcases hinv with ⟨hle, hbind, hplan⟩
  cases req with
  | peerBindingFire =>
    simp only [stepOpportunity, fixedBudgetRules, ite_true]
    cases hallow : planBudgetAllows cfg st with
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      exact ⟨hle, hbind, hplan⟩
    | true =>
      simp only [ite_true]
      have hp := planBudgetAllows_spec cfg st hallow
      refine ⟨by dsimp only; omega, hbind, ?_⟩
      cases hmax : cfg.maxTotalFaultFiresPerPath with
      | none => trivial
      | some maxTotal =>
        rw [hmax] at hp
        dsimp only; omega
  | skip =>
    simp only [stepOpportunity, fixedBudgetRules, ite_true]
    by_cases hburst : st.burstRemaining > 0
    · simp only [hburst, ite_true]
      cases hallow : budgetAllowsFire cfg st with
      | false =>
        simp only [Bool.false_eq_true, ite_false]
        refine ⟨hle, ?_, hplan⟩
        cases hmax : cfg.maxFiresPerPath with
        | none => trivial
        | some maxF =>
          rw [hmax] at hbind
          dsimp only; omega
      | true =>
        simp only [ite_true]
        have hba : bindingBudgetAllows cfg st = true := (Bool.and_eq_true _ _ |>.mp hallow).1
        have hpa : planBudgetAllows cfg st = true := (Bool.and_eq_true _ _ |>.mp hallow).2
        have hb := bindingBudgetAllows_spec cfg st hba
        have hp := planBudgetAllows_spec cfg st hpa
        refine ⟨by dsimp only; omega, ?_, ?_⟩
        · cases hmax : cfg.maxFiresPerPath with
          | none => trivial
          | some maxF =>
            rw [hmax] at hbind hb
            dsimp only; omega
        · cases hmax : cfg.maxTotalFaultFiresPerPath with
          | none => trivial
          | some maxTotal =>
            rw [hmax] at hp
            dsimp only; omega
    · simp only [hburst, ite_false]
      exact ⟨hle, hbind, hplan⟩
  | fireOnce =>
    simp only [stepOpportunity, fixedBudgetRules, ite_true]
    by_cases hburst : st.burstRemaining > 0
    · simp only [hburst, ite_true]
      cases hallow : budgetAllowsFire cfg st with
      | false =>
        simp only [Bool.false_eq_true, ite_false]
        refine ⟨hle, ?_, hplan⟩
        cases hmax : cfg.maxFiresPerPath with
        | none => trivial
        | some maxF =>
          rw [hmax] at hbind
          dsimp only; omega
      | true =>
        simp only [ite_true]
        have hba : bindingBudgetAllows cfg st = true := (Bool.and_eq_true _ _ |>.mp hallow).1
        have hpa : planBudgetAllows cfg st = true := (Bool.and_eq_true _ _ |>.mp hallow).2
        have hb := bindingBudgetAllows_spec cfg st hba
        have hp := planBudgetAllows_spec cfg st hpa
        refine ⟨by dsimp only; omega, ?_, ?_⟩
        · cases hmax : cfg.maxFiresPerPath with
          | none => trivial
          | some maxF =>
            rw [hmax] at hbind hb
            dsimp only; omega
        · cases hmax : cfg.maxTotalFaultFiresPerPath with
          | none => trivial
          | some maxTotal =>
            rw [hmax] at hp
            dsimp only; omega
    · simp only [hburst, ite_false]
      cases hallow : budgetAllowsFire cfg st with
      | false =>
        simp only [Bool.false_eq_true, ite_false]
        exact ⟨hle, hbind, hplan⟩
      | true =>
        simp only [ite_true]
        have hba : bindingBudgetAllows cfg st = true := (Bool.and_eq_true _ _ |>.mp hallow).1
        have hpa : planBudgetAllows cfg st = true := (Bool.and_eq_true _ _ |>.mp hallow).2
        have hb := bindingBudgetAllows_spec cfg st hba
        have hp := planBudgetAllows_spec cfg st hpa
        refine ⟨by dsimp only; omega, ?_, ?_⟩
        · cases hmax : cfg.maxFiresPerPath with
          | none => trivial
          | some maxF =>
            rw [hmax] at hb
            dsimp only; omega
        · cases hmax : cfg.maxTotalFaultFiresPerPath with
          | none => trivial
          | some maxTotal =>
            rw [hmax] at hp
            dsimp only; omega
  | selectBurst k =>
    simp only [stepOpportunity, fixedBudgetRules, ite_true]
    by_cases hburst : st.burstRemaining > 0
    · simp only [hburst, ite_true]
      cases hallow : budgetAllowsFire cfg st with
      | false =>
        simp only [Bool.false_eq_true, ite_false]
        refine ⟨hle, ?_, hplan⟩
        cases hmax : cfg.maxFiresPerPath with
        | none => trivial
        | some maxF =>
          rw [hmax] at hbind
          dsimp only; omega
      | true =>
        simp only [ite_true]
        have hba : bindingBudgetAllows cfg st = true := (Bool.and_eq_true _ _ |>.mp hallow).1
        have hpa : planBudgetAllows cfg st = true := (Bool.and_eq_true _ _ |>.mp hallow).2
        have hb := bindingBudgetAllows_spec cfg st hba
        have hp := planBudgetAllows_spec cfg st hpa
        refine ⟨by dsimp only; omega, ?_, ?_⟩
        · cases hmax : cfg.maxFiresPerPath with
          | none => trivial
          | some maxF =>
            rw [hmax] at hbind hb
            dsimp only; omega
        · cases hmax : cfg.maxTotalFaultFiresPerPath with
          | none => trivial
          | some maxTotal =>
            rw [hmax] at hp
            dsimp only; omega
    · simp only [hburst, ite_false]
      cases hk0 : (k == 0) with
      | true =>
        simp only [ite_true]
        refine ⟨hle, ?_, hplan⟩
        cases hmax : cfg.maxFiresPerPath with
        | none => trivial
        | some maxF =>
          rw [hmax] at hbind
          dsimp only; omega
      | false =>
        simp only [Bool.false_eq_true, ite_false]
        by_cases heff : boundBurstLength cfg st k > 0
        · simp only [heff, ite_true]
          refine ⟨by dsimp only; omega, ?_, ?_⟩
          · cases hmax : cfg.maxFiresPerPath with
            | none => trivial
            | some maxF =>
              have hbound := boundBurstLength_le_binding cfg st k maxF hmax
              rw [hmax] at hbind
              dsimp only; omega
          · cases hmax : cfg.maxTotalFaultFiresPerPath with
            | none => trivial
            | some maxTotal =>
              have hbound := boundBurstLength_le_plan cfg st k maxTotal hmax
              rw [hmax] at hplan
              dsimp only; omega
        · simp only [heff, ite_false]
          refine ⟨hle, ?_, hplan⟩
          cases hmax : cfg.maxFiresPerPath with
          | none => trivial
          | some maxF =>
            rw [hmax] at hbind
            dsimp only; omega

/-- Any finite sequence of steps under `fixedBudgetRules` preserves `BudgetInv`. -/
theorem budget_invariant_preserved_by_trace (cfg : BudgetConfig) (st : PathBudgetState)
    (reqs : List OpportunityRequest) (hinv : BudgetInv cfg st) :
    BudgetInv cfg (runTrace fixedBudgetRules cfg st reqs).2 := by
  induction reqs generalizing st with
  | nil => exact hinv
  | cons req rest ih =>
    simp only [runTrace]
    exact ih (stepOpportunity fixedBudgetRules cfg st req).nextState
      (budget_invariant_preserved_by_step cfg st req hinv)

/-- Under `fixedBudgetRules`, checkpoint/restore is an exact identity on budget
and burst state, preserving `firesCommitted`, `totalFiresCommitted`, and
`burstRemaining` across hot-fork. -/
theorem checkpoint_restore_preserves_state (st : PathBudgetState) :
    restoreCheckpoint (captureCheckpoint fixedBudgetRules st) = st := by
  rfl

/-- Under `fixedBudgetRules`, `BudgetInv` is preserved across checkpoint/restore. -/
theorem budget_invariant_preserved_across_checkpoint_restore (cfg : BudgetConfig)
    (st : PathBudgetState) (hinv : BudgetInv cfg st) :
    BudgetInv cfg (restoreCheckpoint (captureCheckpoint fixedBudgetRules st)) :=
  hinv

/-- Once the per-binding budget is exhausted (`st.firesCommitted ≥ maxF`), every
opportunity request deterministically resolves to skip (`fired = false`) and
never increments `firesCommitted`. -/
theorem exhausted_binding_budget_resolves_to_skip (cfg : BudgetConfig) (st : PathBudgetState)
    (req : OpportunityRequest) (maxF : Nat)
    (hmax : cfg.maxFiresPerPath = some maxF)
    (hexhausted : maxF ≤ st.firesCommitted) :
    (stepOpportunity fixedBudgetRules cfg st req).fired = false ∧
    (stepOpportunity fixedBudgetRules cfg st req).nextState.firesCommitted = st.firesCommitted := by
  have hba : bindingBudgetAllows cfg st = false := by
    unfold bindingBudgetAllows
    rw [hmax]
    exact decide_eq_false (by omega)
  have hallows : budgetAllowsFire cfg st = false := by
    unfold budgetAllowsFire
    rw [hba]
    rfl
  have hbound0 : ∀ k, boundBurstLength cfg st k = 0 := by
    intro k
    have hle := boundBurstLength_le_binding cfg st k maxF hmax
    omega
  cases req with
  | peerBindingFire =>
    simp [stepOpportunity, fixedBudgetRules]
    cases planBudgetAllows cfg st <;> simp
  | skip =>
    by_cases hburst : st.burstRemaining > 0 <;>
      simp [stepOpportunity, fixedBudgetRules, hburst, hallows]
  | fireOnce =>
    by_cases hburst : st.burstRemaining > 0 <;>
      simp [stepOpportunity, fixedBudgetRules, hburst, hallows]
  | selectBurst k =>
    by_cases hburst : st.burstRemaining > 0
    · simp [stepOpportunity, fixedBudgetRules, hburst, hallows]
    · by_cases hk0 : (k == 0) = true
      · simp [stepOpportunity, hburst, hk0]
      · simp [stepOpportunity, fixedBudgetRules, hburst, hk0, hbound0 k]

/-- Once the plan-wide budget is exhausted (`st.totalFiresCommitted ≥ maxTotal`),
every opportunity request deterministically resolves to skip (`fired = false`)
and never increments `totalFiresCommitted`. -/
theorem exhausted_plan_budget_resolves_to_skip (cfg : BudgetConfig) (st : PathBudgetState)
    (req : OpportunityRequest) (maxTotal : Nat)
    (hmax : cfg.maxTotalFaultFiresPerPath = some maxTotal)
    (hexhausted : maxTotal ≤ st.totalFiresCommitted) :
    (stepOpportunity fixedBudgetRules cfg st req).fired = false ∧
    (stepOpportunity fixedBudgetRules cfg st req).nextState.totalFiresCommitted =
      st.totalFiresCommitted := by
  have hpa : planBudgetAllows cfg st = false := by
    unfold planBudgetAllows
    rw [hmax]
    exact decide_eq_false (by omega)
  have hallows : budgetAllowsFire cfg st = false := by
    unfold budgetAllowsFire
    rw [hpa]
    simp
  have hbound0 : ∀ k, boundBurstLength cfg st k = 0 := by
    intro k
    have hle := boundBurstLength_le_plan cfg st k maxTotal hmax
    omega
  cases req with
  | peerBindingFire =>
    simp [stepOpportunity, fixedBudgetRules, hpa]
  | skip =>
    by_cases hburst : st.burstRemaining > 0 <;>
      simp [stepOpportunity, fixedBudgetRules, hburst, hallows]
  | fireOnce =>
    by_cases hburst : st.burstRemaining > 0 <;>
      simp [stepOpportunity, fixedBudgetRules, hburst, hallows]
  | selectBurst k =>
    by_cases hburst : st.burstRemaining > 0
    · simp [stepOpportunity, fixedBudgetRules, hburst, hallows]
    · by_cases hk0 : (k == 0) = true
      · simp [stepOpportunity, hburst, hk0]
      · simp [stepOpportunity, fixedBudgetRules, hburst, hk0, hbound0 k]

/-- Helper: `n` continuation steps starting from `burstRemaining = n` with
sufficient remaining budget fire on all `n` consecutive opportunities and drain
`burstRemaining` to `0`. -/
theorem burst_continuation_fires_exact (cfg : BudgetConfig) (n : Nat) (st : PathBudgetState)
    (hrem : st.burstRemaining = n)
    (hbind : match cfg.maxFiresPerPath with | none => True | some maxF => st.firesCommitted + n ≤ maxF)
    (hplan : match cfg.maxTotalFaultFiresPerPath with | none => True | some maxTotal => st.totalFiresCommitted + n ≤ maxTotal) :
    let (fires, finalSt) := runTrace fixedBudgetRules cfg st (List.replicate n .skip)
    fires = n ∧
      finalSt.firesCommitted = st.firesCommitted + n ∧
      finalSt.totalFiresCommitted = st.totalFiresCommitted + n ∧
      finalSt.burstRemaining = 0 := by
  induction n generalizing st with
  | zero =>
    simp [runTrace, hrem]
  | succ m ih =>
    have hba : bindingBudgetAllows cfg st = true := by
      unfold bindingBudgetAllows
      cases hmax : cfg.maxFiresPerPath with
      | none => rfl
      | some maxF =>
        rw [hmax] at hbind
        exact decide_eq_true (by omega)
    have hpa : planBudgetAllows cfg st = true := by
      unfold planBudgetAllows
      cases hmax : cfg.maxTotalFaultFiresPerPath with
      | none => rfl
      | some maxTotal =>
        rw [hmax] at hplan
        exact decide_eq_true (by omega)
    have hallows : budgetAllowsFire cfg st = true := by
      unfold budgetAllowsFire
      rw [hba, hpa]
      rfl
    have hstep : stepOpportunity fixedBudgetRules cfg st .skip =
        { fired := true
          nextState :=
            { firesCommitted := st.firesCommitted + 1
              totalFiresCommitted := st.totalFiresCommitted + 1
              burstRemaining := m } } := by
      simp [stepOpportunity, fixedBudgetRules, hrem, hallows]
    simp only [List.replicate_succ, runTrace, hstep, ite_true]
    have hih := ih
      { firesCommitted := st.firesCommitted + 1
        totalFiresCommitted := st.totalFiresCommitted + 1
        burstRemaining := m }
      rfl
      (by
        cases hmax : cfg.maxFiresPerPath with
        | none => trivial
        | some maxF =>
          rw [hmax] at hbind
          dsimp only; omega)
      (by
        cases hmax : cfg.maxTotalFaultFiresPerPath with
        | none => trivial
        | some maxTotal =>
          rw [hmax] at hplan
          dsimp only; omega)
    dsimp only at hih
    rcases hih with ⟨hf, hfc, htc, hbr⟩
    refine ⟨by omega, by omega, by omega, hbr⟩

/-- Choosing burst length `k > 0` when `burstRemaining = 0` fires for exactly
`eff = boundBurstLength cfg st k` consecutive opportunities (bounded by
remaining budget) and ends with `burstRemaining = 0`. -/
theorem branchBurst_fires_bounded_consecutive_opportunities
    (cfg : BudgetConfig) (st : PathBudgetState) (k : Nat)
    (hbr0 : st.burstRemaining = 0)
    (hkPos : 0 < k)
    (heffPos : 0 < boundBurstLength cfg st k) :
    let eff := boundBurstLength cfg st k
    let (fires, finalSt) :=
      runTrace fixedBudgetRules cfg st (.selectBurst k :: List.replicate (eff - 1) .skip)
    fires = eff ∧
      finalSt.firesCommitted = st.firesCommitted + eff ∧
      finalSt.totalFiresCommitted = st.totalFiresCommitted + eff ∧
      finalSt.burstRemaining = 0 := by
  have hkNe0 : (k == 0) = false := by
    simp only [beq_eq_false_iff_ne]
    omega
  have hfirst : stepOpportunity fixedBudgetRules cfg st (.selectBurst k) =
      { fired := true
        nextState :=
          { firesCommitted := st.firesCommitted + 1
            totalFiresCommitted := st.totalFiresCommitted + 1
            burstRemaining := boundBurstLength cfg st k - 1 } } := by
    simp [stepOpportunity, fixedBudgetRules, hbr0, hkNe0, heffPos]
  simp only [runTrace, hfirst, ite_true]
  have hcont := burst_continuation_fires_exact cfg (boundBurstLength cfg st k - 1)
    { firesCommitted := st.firesCommitted + 1
      totalFiresCommitted := st.totalFiresCommitted + 1
      burstRemaining := boundBurstLength cfg st k - 1 }
    rfl
    (by
      cases hmax : cfg.maxFiresPerPath with
      | none => trivial
      | some maxF =>
        have hle := boundBurstLength_le_binding cfg st k maxF hmax
        dsimp only; omega)
    (by
      cases hmax : cfg.maxTotalFaultFiresPerPath with
      | none => trivial
      | some maxTotal =>
        have hle := boundBurstLength_le_plan cfg st k maxTotal hmax
        dsimp only; omega)
  dsimp only at hcont
  rcases hcont with ⟨hf, hfc, htc, hbr⟩
  refine ⟨by omega, by omega, by omega, hbr⟩

/-- Mid-burst checkpoint/restore preserves the exact remaining burst count so
resuming after hot-fork completes the exact remaining consecutive fires. -/
theorem branchBurst_mid_burst_checkpoint_restore_exact
    (cfg : BudgetConfig) (st : PathBudgetState) (k : Nat)
    (hbr0 : st.burstRemaining = 0)
    (hkPos : 0 < k)
    (heffPos : 0 < boundBurstLength cfg st k) :
    let eff := boundBurstLength cfg st k
    let step1 := stepOpportunity fixedBudgetRules cfg st (.selectBurst k)
    let restored := restoreCheckpoint (captureCheckpoint fixedBudgetRules step1.nextState)
    let (tailFires, finalSt) :=
      runTrace fixedBudgetRules cfg restored (List.replicate (eff - 1) .skip)
    step1.fired = true ∧
      restored.burstRemaining = eff - 1 ∧
      (1 + tailFires) = eff ∧
      finalSt.burstRemaining = 0 := by
  have hkNe0 : (k == 0) = false := by
    simp only [beq_eq_false_iff_ne]
    omega
  have hfirst : stepOpportunity fixedBudgetRules cfg st (.selectBurst k) =
      { fired := true
        nextState :=
          { firesCommitted := st.firesCommitted + 1
            totalFiresCommitted := st.totalFiresCommitted + 1
            burstRemaining := boundBurstLength cfg st k - 1 } } := by
    simp [stepOpportunity, fixedBudgetRules, hbr0, hkNe0, heffPos]
  have hcont := burst_continuation_fires_exact cfg (boundBurstLength cfg st k - 1)
    { firesCommitted := st.firesCommitted + 1
      totalFiresCommitted := st.totalFiresCommitted + 1
      burstRemaining := boundBurstLength cfg st k - 1 }
    rfl
    (by
      cases hmax : cfg.maxFiresPerPath with
      | none => trivial
      | some maxF =>
        have hle := boundBurstLength_le_binding cfg st k maxF hmax
        dsimp only; omega)
    (by
      cases hmax : cfg.maxTotalFaultFiresPerPath with
      | none => trivial
      | some maxTotal =>
        have hle := boundBurstLength_le_plan cfg st k maxTotal hmax
        dsimp only; omega)
  dsimp only at hcont
  rcases hcont with ⟨hf, _, _, hbr⟩
  dsimp only
  rw [checkpoint_restore_preserves_state, hfirst]
  dsimp only
  refine ⟨rfl, rfl, by omega, hbr⟩

/-! ## Part 2: Atomic coupled `PowerCycle + VolatileCacheLoss` -/

/-- Policy knob comparing uncoupled `PowerCycle` (which leaves dirty volatile
block cache intact across power loss) against atomic coupled
`PowerCycle + VolatileCacheLoss`. -/
structure PowerCycleRules where
  /-- When `true`, `PowerCycle` / `Crash` / `PowerOff` atomically discards
  uncommitted volatile block-cache entries alongside wiping guest RAM. -/
  coupledVolatileCacheLoss : Bool := true
  deriving DecidableEq, Repr, BEq

/-- Fixed production rules with atomic coupled volatile cache loss. -/
def coupledPowerCycleRules : PowerCycleRules :=
  { coupledVolatileCacheLoss := true }

/-- Pre-fix / uncoupled rules where `PowerCycle` wipes RAM but leaves volatile cache alive. -/
def preFixUncoupledPowerCycleRules : PowerCycleRules :=
  { coupledVolatileCacheLoss := false }

/-- Node state combining volatile guest RAM, durable disk blocks, and an
uncommitted volatile write-back block cache. -/
structure NodeStorageState where
  /-- Volatile guest RAM state (zeroed on power cycle). -/
  guestRam : Nat
  /-- Durable block-device frontier persisted by flushes. -/
  durableBlocks : Nat → Nat
  /-- Uncommitted dirty volatile block-cache entries shadowing `durableBlocks`. -/
  volatileCache : Nat → Option Nat

/-- Guest-visible block read: volatile cache shadows durable storage until flushed or lost. -/
def guestRead (node : NodeStorageState) (addr : Nat) : Nat :=
  match node.volatileCache addr with
  | some dirty => dirty
  | none => node.durableBlocks addr

/-- Guest writes `val` to `addr`, staging it in the volatile block cache (not yet durable). -/
def dirtyWrite (node : NodeStorageState) (addr val : Nat) : NodeStorageState :=
  { node with
    volatileCache := fun a => if a = addr then some val else node.volatileCache a }

/-- Guest flushes the volatile block cache into the durable frontier. -/
def flushCache (node : NodeStorageState) : NodeStorageState :=
  { node with
    durableBlocks := fun a => guestRead node a
    volatileCache := fun _ => none }

/-- Single atomic boundary precommit transition for `PowerCycle`. -/
def applyPowerCycle (rules : PowerCycleRules) (node : NodeStorageState) : NodeStorageState :=
  if rules.coupledVolatileCacheLoss then
    { guestRam := 0
      durableBlocks := node.durableBlocks
      volatileCache := fun _ => none }
  else
    { guestRam := 0
      durableBlocks := node.durableBlocks
      volatileCache := node.volatileCache }

/-! ### Pre-fix counterexample: uncoupled `PowerCycle` leaks dirty volatile cache -/

/-- Pre-fix counterexample: under uncoupled `PowerCycle` (`coupledVolatileCacheLoss = false`),
an un-flushed dirty write (`42`) written over a durable block (`1`) remains
readable by the guest after `PowerCycle`, violating crash-durability semantics. -/
theorem preFix_uncoupled_powerCycle_exposes_dirty_volatile_cache :
    let initial : NodeStorageState :=
      { guestRam := 99
        durableBlocks := fun _ => 1
        volatileCache := fun _ => none }
    let afterDirtyWrite := dirtyWrite initial 0 42
    let afterCrash := applyPowerCycle preFixUncoupledPowerCycleRules afterDirtyWrite
    afterCrash.guestRam = 0 ∧
      afterCrash.durableBlocks 0 = 1 ∧
      guestRead afterCrash 0 = 42 ∧
      guestRead afterCrash 0 ≠ afterCrash.durableBlocks 0 := by
  decide

/-! ### Positive theorems: atomic coupled `PowerCycle + VolatileCacheLoss` -/

/-- Atomic coupled `PowerCycle + VolatileCacheLoss` wipes guest RAM and all
uncommitted volatile block-cache entries in one atomic precommit transition,
guaranteeing every post-crash read observes strictly the durable frontier. -/
theorem durable_frontier_only_after_coupled_power_cycle
    (node : NodeStorageState) (addr : Nat) :
    let post := applyPowerCycle coupledPowerCycleRules node
    post.guestRam = 0 ∧
      post.volatileCache addr = none ∧
      post.durableBlocks addr = node.durableBlocks addr ∧
      guestRead post addr = node.durableBlocks addr := by
  simp [applyPowerCycle, coupledPowerCycleRules, guestRead]

/-- A flushed write enters the durable frontier and survives coupled `PowerCycle`,
while a subsequent un-flushed dirty write to the same address is atomically
discarded back to the flushed value. -/
theorem flush_survives_and_post_flush_dirty_write_lost
    (node : NodeStorageState) (addr flushedVal dirtyVal : Nat) :
    let afterFlush := flushCache (dirtyWrite node addr flushedVal)
    let afterDirty := dirtyWrite afterFlush addr dirtyVal
    let post := applyPowerCycle coupledPowerCycleRules afterDirty
    guestRead post addr = flushedVal := by
  simp [applyPowerCycle, coupledPowerCycleRules, flushCache, dirtyWrite, guestRead]

/-- Two-node cluster model proving coupled `PowerCycle + VolatileCacheLoss` on
one node wipes only that node's RAM and attached volatile cache without
perturbing peer nodes. -/
structure TwoNodeCluster where
  nodeA : NodeStorageState
  nodeB : NodeStorageState

/-- Applies `PowerCycle` to `nodeA` only. -/
def powerCycleNodeA (rules : PowerCycleRules) (cluster : TwoNodeCluster) : TwoNodeCluster :=
  { nodeA := applyPowerCycle rules cluster.nodeA
    nodeB := cluster.nodeB }

/-- Coupled `PowerCycle + VolatileCacheLoss` on `nodeA` wipes `nodeA` back to
its durable frontier while leaving `nodeB` completely untouched. -/
theorem coupled_power_cycle_is_node_isolated (cluster : TwoNodeCluster) (addr : Nat) :
    let post := powerCycleNodeA coupledPowerCycleRules cluster
    guestRead post.nodeA addr = cluster.nodeA.durableBlocks addr ∧
      post.nodeB = cluster.nodeB := by
  simp [powerCycleNodeA, applyPowerCycle, coupledPowerCycleRules, guestRead]

end Crucible.Engine.FaultSignal.BudgetsAndCoupledReset
