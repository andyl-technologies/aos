/-!
# Hot-fork future `SearchOverride` splicing and cold-genesis equivalence

Formal model of `OwnedFaultExecutionRuntime::install_future_search_overrides`
and `validate_restored_fault_replay_alignment` across hot-fork checkpoint
restoration, matching:
- `crates/crucible/crucible-engine/src/model/fault_signal/execution_runtime/owned.rs`
- `crates/crucible/crucible-daemon/src/vm_lifecycle/construction/hydration.rs`
- `crates/crucible/crucible-daemon/src/vm_lifecycle/construction/scheduler_and_faults.rs`

## Theorems

* `hotFork_retroactiveOverride_breaks_coldGenesis_equiv`: pre-fix counterexample
  showing that installing a retroactive override targeting an already-passed
  opportunity (`≤ T_anchor`) without fail-closed prefix validation diverges from
  cold genesis execution, whereas `installFutureOverrides` and
  `validateAndSpliceRestored` reject it fail-closed.
* `hotFork_consumedCollision_breaks_coldGenesis_equiv`: pre-fix counterexample
  showing that mutating an already-consumed override in `consumed_search_overrides`
  diverges from cold genesis execution, whereas `installFutureOverrides` rejects
  it with `.collidesWithConsumed` and `validateAndSpliceRestored` rejects it with
  `.prefixMismatch`.
* `hotFork_installFutureOverrides_equiv_coldGenesis`: positive invariant theorem
  proving that restoring a valid hot-fork anchor `(C_anchor, T_anchor)` with
  consumed prefix `A` and splicing strictly future overrides `F` (`> T_anchor`)
  invalidates `cached_checkpoint`, preserves `consumed_search_overrides`, and
  produces execution bit-identical to running `S = A ++ F` cold from genesis.
* `validateAndSpliceRestored_equiv_coldGenesis`: end-to-end equivalence for
  prefix alignment validation plus future override splicing on a full target
  schedule `S = A ++ F`.
* Fail-closed refusal theorems for poisoned runtimes, duplicate choice IDs,
  consumed-override collisions, retroactive frontiers, and resource limits.
-/

namespace Crucible.Engine.FaultSignal.FutureOverrides

/-! ## Part 1: Override table, opportunity stream, and runtime state -/

/-- One finite explorer override entry pinned to a choice ID and virtual frontier. -/
structure OverrideEntry where
  /-- Canonical choice identity (`SearchChoiceId`). -/
  choiceId : Nat
  /-- Selected candidate index (`SearchOverride.candidate_index`). -/
  candidate : Nat
  /-- Exact virtual-time frontier at which this choice occurs. -/
  frontier : Nat
  deriving DecidableEq, Repr

/-- One deterministic opportunity evaluated during execution. -/
structure OpportunityStep where
  /-- Canonical choice identity reached at this step. -/
  choiceId : Nat
  /-- Model-selected default candidate when no override applies. -/
  defaultCandidate : Nat
  /-- Virtual-time frontier at which the opportunity is evaluated. -/
  frontier : Nat
  deriving DecidableEq, Repr

/-- Look up the first override matching `choiceId`. -/
def lookupOverride : List OverrideEntry → Nat → Option Nat
  | [], _ => none
  | e :: rest, cid => if e.choiceId == cid then some e.candidate else lookupOverride rest cid

/-- Return `true` iff any `choiceId` appears more than once in `entries`. -/
def hasDuplicateIds : List OverrideEntry → Bool
  | [] => false
  | e :: rest => rest.any (fun other => other.choiceId == e.choiceId) || hasDuplicateIds rest

/-- Modeled owned fault-execution runtime state across checkpoint and hot-fork restore. -/
structure RuntimeState where
  /-- Current virtual-time frontier (`T_anchor` at checkpoint capture). -/
  frontier : Nat
  /-- Active finite explorer overrides (`search_overrides`). -/
  overrides : List OverrideEntry
  /-- Consumed override identities (`consumed_search_overrides`). -/
  consumed : List Nat
  /-- Observable execution trace of `(choiceId, resolvedCandidate)` decisions. -/
  trace : List (Nat × Nat)
  /-- Whether ambiguous external visibility permanently poisoned the runtime. -/
  poisoned : Bool
  /-- Whether the lazy `cached_checkpoint` reflects the current live state. -/
  cachedCheckpointValid : Bool
  /-- Configured resource bound (`resource_limits.search_choices_per_state`). -/
  maxOverrides : Nat
  deriving DecidableEq, Repr

/-- Initial genesis runtime state with `maxOverrides` budget and `overrides` installed. -/
def RuntimeState.init (maxOverrides : Nat) (overrides : List OverrideEntry) : RuntimeState where
  frontier := 0
  overrides := overrides
  consumed := []
  trace := []
  poisoned := false
  cachedCheckpointValid := false
  maxOverrides := maxOverrides

/-- Materialize a checkpoint snapshot (populates `cached_checkpoint`). -/
def snapshot (s : RuntimeState) : RuntimeState :=
  { s with cachedCheckpointValid := true }

/-- Restore a runtime from a hot-fork checkpoint (populates `cached_checkpoint`). -/
def restore (c : RuntimeState) : RuntimeState :=
  { c with cachedCheckpointValid := true }

/-- Evaluate one deterministic opportunity step. -/
def evalStep (s : RuntimeState) (op : OpportunityStep) : RuntimeState :=
  if s.poisoned then s
  else
    match lookupOverride s.overrides op.choiceId with
    | some cand =>
      if s.consumed.contains op.choiceId then
        { s with
          frontier := max s.frontier op.frontier
          trace := s.trace ++ [(op.choiceId, op.defaultCandidate)]
          cachedCheckpointValid := false }
      else
        { s with
          frontier := max s.frontier op.frontier
          consumed := s.consumed ++ [op.choiceId]
          trace := s.trace ++ [(op.choiceId, cand)]
          cachedCheckpointValid := false }
    | none =>
      { s with
        frontier := max s.frontier op.frontier
        trace := s.trace ++ [(op.choiceId, op.defaultCandidate)]
        cachedCheckpointValid := false }

/-- Execute a sequence of opportunity steps from `s`. -/
def runFrom (s : RuntimeState) (ops : List OpportunityStep) : RuntimeState :=
  ops.foldl evalStep s

/-- Execute a complete run cold from genesis with schedule `overrides`. -/
def runColdGenesis (maxOverrides : Nat) (overrides : List OverrideEntry)
    (ops : List OpportunityStep) : RuntimeState :=
  runFrom (RuntimeState.init maxOverrides overrides) ops

/-! ## Part 2: Fail-closed future override splicing and prefix alignment -/

/-- Structured fail-closed refusal reasons for future override splicing. -/
inductive SpliceRefusal where
  /-- Runtime is terminally poisoned. -/
  | poisoned
  /-- Supplied future overrides repeat one choice identity. -/
  | duplicateChoiceId
  /-- A supplied future override collides with `consumed_search_overrides`. -/
  | collidesWithConsumed
  /-- A supplied override targets an already-passed frontier (`≤ T_anchor`). -/
  | retroactiveFrontier
  /-- Combined retained consumed + future overrides exceed `resource_limits`. -/
  | resourceLimitExceeded
  /-- Restored consumed prefix disagrees with the requested replay schedule on `≤ T_anchor`. -/
  | prefixMismatch
  deriving DecidableEq, Repr, BEq

/-- Fail-closed splicing of strictly future overrides into a restored runtime.

Mirrors `OwnedFaultExecutionRuntime::install_future_search_overrides`:
1. Rejects poisoned runtimes.
2. Rejects duplicate choice IDs in `future`.
3. Rejects any choice ID already in `s.consumed` (`consumed_search_overrides`).
4. Rejects any override with `frontier ≤ s.frontier` (retroactive target).
5. Retains only consumed entries from `s.overrides`, appends `future`, and
   enforces `merged.length ≤ s.maxOverrides`.
6. Keeps `s.consumed` intact and invalidates `cachedCheckpointValid := false`. -/
def installFutureOverrides (s : RuntimeState) (future : List OverrideEntry) :
    Except SpliceRefusal RuntimeState :=
  if s.poisoned then
    .error .poisoned
  else if hasDuplicateIds future then
    .error .duplicateChoiceId
  else if future.any (fun e => s.consumed.contains e.choiceId) then
    .error .collidesWithConsumed
  else if future.any (fun e => decide (e.frontier ≤ s.frontier)) then
    .error .retroactiveFrontier
  else
    let retained := s.overrides.filter (fun e => s.consumed.contains e.choiceId)
    let merged := retained ++ future
    if merged.length > s.maxOverrides then
      .error .resourceLimitExceeded
    else
      .ok { s with
        overrides := merged
        cachedCheckpointValid := false }

/-- Check that every consumed override in `anchor` matches `past` and every entry in
`past` was consumed in `anchor` with identical `(choiceId, candidate)`. -/
def prefixAligned (anchor : RuntimeState) (past : List OverrideEntry) : Bool :=
  let consumedEntries := anchor.overrides.filter (fun e => anchor.consumed.contains e.choiceId)
  let pastMatchesAnchor :=
    past.all (fun e =>
      anchor.consumed.contains e.choiceId &&
      lookupOverride anchor.overrides e.choiceId == some e.candidate)
  let anchorMatchesPast :=
    consumedEntries.all (fun e =>
      lookupOverride past e.choiceId == some e.candidate)
  pastMatchesAnchor && anchorMatchesPast

/-- Authenticate restored prefix alignment and splice strictly future overrides.

Mirrors `validate_restored_fault_replay_alignment` followed by
`install_future_search_overrides`. -/
def validateAndSpliceRestored (anchor : RuntimeState) (targetSchedule : List OverrideEntry) :
    Except SpliceRefusal RuntimeState :=
  if anchor.poisoned then
    .error .poisoned
  else if hasDuplicateIds targetSchedule then
    .error .duplicateChoiceId
  else
    let past := targetSchedule.filter (fun e => decide (e.frontier ≤ anchor.frontier))
    let future := targetSchedule.filter (fun e => !decide (e.frontier ≤ anchor.frontier))
    if !prefixAligned anchor past then
      .error .prefixMismatch
    else
      installFutureOverrides anchor future

/-- Weakened (pre-fix) splicing that overwrites `overrides` without validating
consumed prefix alignment or retroactive frontiers. -/
def installOverridesUnchecked (s : RuntimeState) (targetSchedule : List OverrideEntry) :
    RuntimeState :=
  { s with
    overrides := targetSchedule
    cachedCheckpointValid := false }

/-! ## Part 3: Helper lemmas -/

private theorem lookupOverride_none_of_forall_ne {entries : List OverrideEntry} {cid : Nat}
    (h : ∀ e ∈ entries, e.choiceId ≠ cid) :
    lookupOverride entries cid = none := by
  induction entries with
  | nil => rfl
  | cons e rest ih =>
    simp only [lookupOverride]
    have hne : e.choiceId ≠ cid := h e (List.mem_cons_self ..)
    have hbeq : (e.choiceId == cid) = false := beq_false_of_ne hne
    rw [hbeq]
    exact ih (fun x hx => h x (List.mem_cons_of_mem e hx))

private theorem lookupOverride_append_right_none (lhs rhs : List OverrideEntry) (cid : Nat)
    (hnone : ∀ e ∈ rhs, e.choiceId ≠ cid) :
    lookupOverride (lhs ++ rhs) cid = lookupOverride lhs cid := by
  induction lhs with
  | nil =>
    simp only [List.nil_append, lookupOverride]
    exact lookupOverride_none_of_forall_ne hnone
  | cons e rest ih =>
    simp only [List.cons_append, lookupOverride]
    by_cases h : (e.choiceId == cid) = true
    · simp [h]
    · simp [h, ih]

private theorem runFrom_append (s : RuntimeState) (ops₁ ops₂ : List OpportunityStep) :
    runFrom s (ops₁ ++ ops₂) = runFrom (runFrom s ops₁) ops₂ := by
  simp [runFrom, List.foldl_append]

private theorem evalStep_preserves_invariant_fields (s : RuntimeState) (op : OpportunityStep) :
    (evalStep s op).overrides = s.overrides ∧
    (evalStep s op).poisoned = s.poisoned ∧
    (evalStep s op).maxOverrides = s.maxOverrides := by
  unfold evalStep
  cases hp : s.poisoned with
  | true => simp [hp]
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    cases hl : lookupOverride s.overrides op.choiceId with
    | none => exact ⟨rfl, rfl, rfl⟩
    | some cand =>
      cases hc : s.consumed.contains op.choiceId <;> simp

private theorem runFrom_preserves_invariant_fields (s : RuntimeState) (ops : List OpportunityStep) :
    (runFrom s ops).overrides = s.overrides ∧
    (runFrom s ops).poisoned = s.poisoned ∧
    (runFrom s ops).maxOverrides = s.maxOverrides := by
  induction ops generalizing s with
  | nil => exact ⟨rfl, rfl, rfl⟩
  | cons op rest ih =>
    simp only [runFrom, List.foldl_cons]
    have hstep := evalStep_preserves_invariant_fields s op
    have hrest := ih (evalStep s op)
    exact ⟨hrest.1.trans hstep.1, hrest.2.1.trans hstep.2.1, hrest.2.2.trans hstep.2.2⟩

private theorem evalStep_frontier_le {s : RuntimeState} {op : OpportunityStep} {t : Nat}
    (hs : s.frontier ≤ t) (hop : op.frontier ≤ t) :
    (evalStep s op).frontier ≤ t := by
  unfold evalStep
  cases hp : s.poisoned with
  | true => simpa [hp] using hs
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    cases hl : lookupOverride s.overrides op.choiceId with
    | none => exact Nat.max_le.mpr ⟨hs, hop⟩
    | some cand =>
      cases hc : s.consumed.contains op.choiceId <;>
        simp only [Bool.false_eq_true, ↓reduceIte] <;>
        exact Nat.max_le.mpr ⟨hs, hop⟩

private theorem runFrom_frontier_le {s : RuntimeState} {ops : List OpportunityStep} {t : Nat}
    (hs : s.frontier ≤ t) (hops : ∀ op ∈ ops, op.frontier ≤ t) :
    (runFrom s ops).frontier ≤ t := by
  induction ops generalizing s with
  | nil => exact hs
  | cons op rest ih =>
    simp only [runFrom, List.foldl_cons]
    exact ih
      (evalStep_frontier_le hs (hops op (List.mem_cons_self ..)))
      (fun x hx => hops x (List.mem_cons_of_mem op hx))

private theorem evalStep_eq_of_lookup_eq {s₁ s₂ : RuntimeState} {op : OpportunityStep}
    (hfront : s₁.frontier = s₂.frontier)
    (hcons : s₁.consumed = s₂.consumed)
    (htrace : s₁.trace = s₂.trace)
    (hpois : s₁.poisoned = s₂.poisoned)
    (hmax : s₁.maxOverrides = s₂.maxOverrides)
    (hcache : s₁.cachedCheckpointValid = s₂.cachedCheckpointValid)
    (hlookup : lookupOverride s₁.overrides op.choiceId = lookupOverride s₂.overrides op.choiceId) :
    let r₁ := evalStep s₁ op
    let r₂ := evalStep s₂ op
    r₁.frontier = r₂.frontier ∧
    r₁.consumed = r₂.consumed ∧
    r₁.trace = r₂.trace ∧
    r₁.poisoned = r₂.poisoned ∧
    r₁.maxOverrides = r₂.maxOverrides ∧
    r₁.cachedCheckpointValid = r₂.cachedCheckpointValid := by
  dsimp only
  unfold evalStep
  rw [hpois, hlookup, hcons, hfront, htrace]
  cases hp : s₂.poisoned with
  | true =>
    simp only [↓reduceIte]
    exact ⟨hfront, hcons, htrace, hpois, hmax, hcache⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    cases hl : lookupOverride s₂.overrides op.choiceId with
    | none => exact ⟨rfl, rfl, rfl, rfl, hmax, rfl⟩
    | some cand =>
      cases hc : s₂.consumed.contains op.choiceId <;> simp [hmax]

private theorem runFrom_eq_of_lookup_eq {s₁ s₂ : RuntimeState} {ops : List OpportunityStep}
    (hfront : s₁.frontier = s₂.frontier)
    (hcons : s₁.consumed = s₂.consumed)
    (htrace : s₁.trace = s₂.trace)
    (hpois : s₁.poisoned = s₂.poisoned)
    (hmax : s₁.maxOverrides = s₂.maxOverrides)
    (hcache : s₁.cachedCheckpointValid = s₂.cachedCheckpointValid)
    (hlookup : ∀ op ∈ ops,
      lookupOverride s₁.overrides op.choiceId = lookupOverride s₂.overrides op.choiceId) :
    let r₁ := runFrom s₁ ops
    let r₂ := runFrom s₂ ops
    r₁.frontier = r₂.frontier ∧
    r₁.consumed = r₂.consumed ∧
    r₁.trace = r₂.trace ∧
    r₁.poisoned = r₂.poisoned ∧
    r₁.maxOverrides = r₂.maxOverrides ∧
    r₁.cachedCheckpointValid = r₂.cachedCheckpointValid := by
  induction ops generalizing s₁ s₂ with
  | nil => exact ⟨hfront, hcons, htrace, hpois, hmax, hcache⟩
  | cons op rest ih =>
    simp only [runFrom, List.foldl_cons]
    have hstep := evalStep_eq_of_lookup_eq hfront hcons htrace hpois hmax hcache
      (hlookup op (List.mem_cons_self ..))
    have ho₁ := (evalStep_preserves_invariant_fields s₁ op).1
    have ho₂ := (evalStep_preserves_invariant_fields s₂ op).1
    exact ih hstep.1 hstep.2.1 hstep.2.2.1 hstep.2.2.2.1 hstep.2.2.2.2.1 hstep.2.2.2.2.2
      (fun x hx => by
        rw [ho₁, ho₂]
        exact hlookup x (List.mem_cons_of_mem op hx))

private theorem list_filter_eq_self {α : Type} (p : α → Bool) (xs : List α)
    (h : ∀ x ∈ xs, p x = true) : xs.filter p = xs := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
    simp only [List.filter_cons, h x (List.mem_cons_self ..), ↓reduceIte]
    exact congrArg (x :: ·) (ih (fun y hy => h y (List.mem_cons_of_mem x hy)))

private theorem list_filter_eq_nil {α : Type} (p : α → Bool) (xs : List α)
    (h : ∀ x ∈ xs, p x = false) : xs.filter p = [] := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
    simp only [List.filter_cons, h x (List.mem_cons_self ..), Bool.false_eq_true, ↓reduceIte]
    exact ih (fun y hy => h y (List.mem_cons_of_mem x hy))

private theorem list_any_eq_false {α : Type} (p : α → Bool) (xs : List α)
    (h : ∀ x ∈ xs, p x = false) : xs.any p = false := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
    simp only [List.any_cons, h x (List.mem_cons_self ..), Bool.false_or]
    exact ih (fun y hy => h y (List.mem_cons_of_mem x hy))

private theorem hasDuplicateIds_append_left {A B : List OverrideEntry}
    (h : hasDuplicateIds (A ++ B) = false) : hasDuplicateIds A = false := by
  induction A with
  | nil => rfl
  | cons e rest ih =>
    simp only [List.cons_append, hasDuplicateIds, Bool.or_eq_false_iff, List.any_append] at h
    rcases h with ⟨⟨h1, _⟩, h2⟩
    simp only [hasDuplicateIds, Bool.or_eq_false_iff]
    exact ⟨h1, ih h2⟩

private theorem hasDuplicateIds_append_right {A B : List OverrideEntry}
    (h : hasDuplicateIds (A ++ B) = false) : hasDuplicateIds B = false := by
  induction A with
  | nil => simpa using h
  | cons e rest ih =>
    simp only [List.cons_append, hasDuplicateIds, Bool.or_eq_false_iff] at h
    exact ih h.2

private theorem lookupOverride_unique_mem {entries : List OverrideEntry}
    (hnodup : hasDuplicateIds entries = false) {e : OverrideEntry} (hmem : e ∈ entries) :
    lookupOverride entries e.choiceId = some e.candidate := by
  induction entries with
  | nil => cases hmem
  | cons head rest ih =>
    simp only [hasDuplicateIds, Bool.or_eq_false_iff] at hnodup
    rcases hnodup with ⟨hnotInRest, hnodupRest⟩
    simp only [lookupOverride]
    cases hmem with
    | head =>
      simp
    | tail _ hmemRest =>
      have hne : head.choiceId ≠ e.choiceId := by
        intro heq
        have hany : rest.any (fun other => other.choiceId == head.choiceId) = true :=
          List.any_eq_true.mpr ⟨e, hmemRest, by simp [heq]⟩
        rw [hany] at hnotInRest
        cases hnotInRest
      have hbeq : (head.choiceId == e.choiceId) = false := beq_false_of_ne hne
      rw [hbeq]
      exact ih hnodupRest hmemRest

/-! ## Part 4: Fail-closed safety theorems -/

/-- Poisoned runtimes always fail closed on `installFutureOverrides`. -/
theorem installFutureOverrides_rejects_poisoned (s : RuntimeState) (future : List OverrideEntry)
    (hpois : s.poisoned = true) :
    installFutureOverrides s future = .error .poisoned := by
  unfold installFutureOverrides
  simp only [hpois, ↓reduceIte]

/-- Duplicate choice IDs in `future` are rejected fail-closed. -/
theorem installFutureOverrides_rejects_duplicate_ids (s : RuntimeState)
    (future : List OverrideEntry) (hnotPois : s.poisoned = false)
    (hdup : hasDuplicateIds future = true) :
    installFutureOverrides s future = .error .duplicateChoiceId := by
  unfold installFutureOverrides
  simp only [hnotPois, Bool.false_eq_true, ↓reduceIte, hdup]

/-- Any override colliding with `consumed_search_overrides` is rejected fail-closed. -/
theorem installFutureOverrides_rejects_consumed_collision (s : RuntimeState)
    (future : List OverrideEntry) (hnotPois : s.poisoned = false)
    (hnodup : hasDuplicateIds future = false)
    (hcoll : ∃ e ∈ future, s.consumed.contains e.choiceId = true) :
    installFutureOverrides s future = .error .collidesWithConsumed := by
  have hany : future.any (fun e => s.consumed.contains e.choiceId) = true :=
    List.any_eq_true.mpr hcoll
  unfold installFutureOverrides
  simp only [hnotPois, Bool.false_eq_true, ↓reduceIte, hnodup, hany]

/-- Any override targeting a frontier `≤ T_anchor` is rejected fail-closed. -/
theorem installFutureOverrides_rejects_retroactive_frontier (s : RuntimeState)
    (future : List OverrideEntry) (hnotPois : s.poisoned = false)
    (hnodup : hasDuplicateIds future = false)
    (hnoColl : future.any (fun e => s.consumed.contains e.choiceId) = false)
    (hretro : ∃ e ∈ future, e.frontier ≤ s.frontier) :
    installFutureOverrides s future = .error .retroactiveFrontier := by
  have hany : future.any (fun e => decide (e.frontier ≤ s.frontier)) = true :=
    List.any_eq_true.mpr (by
      rcases hretro with ⟨e, he, hle⟩
      exact ⟨e, he, decide_eq_true hle⟩)
  unfold installFutureOverrides
  simp only [hnotPois, Bool.false_eq_true, ↓reduceIte, hnodup, hnoColl, hany]

/-- Exceeding `resource_limits` (`maxOverrides`) is rejected fail-closed. -/
theorem installFutureOverrides_rejects_resource_limit (s : RuntimeState)
    (future : List OverrideEntry) (hnotPois : s.poisoned = false)
    (hnodup : hasDuplicateIds future = false)
    (hnoColl : future.any (fun e => s.consumed.contains e.choiceId) = false)
    (hnoRetro : future.any (fun e => decide (e.frontier ≤ s.frontier)) = false)
    (hlimit : (s.overrides.filter (fun e => s.consumed.contains e.choiceId) ++ future).length >
      s.maxOverrides) :
    installFutureOverrides s future = .error .resourceLimitExceeded := by
  unfold installFutureOverrides
  simp only [hnotPois, Bool.false_eq_true, ↓reduceIte, hnodup, hnoColl, hnoRetro, hlimit]

/-- Every successful `installFutureOverrides` invalidates `cached_checkpoint` and
preserves `consumed_search_overrides` intact. -/
theorem installFutureOverrides_invalidates_cache_and_preserves_consumed
    {s next : RuntimeState} {future : List OverrideEntry}
    (hok : installFutureOverrides s future = .ok next) :
    next.cachedCheckpointValid = false ∧ next.consumed = s.consumed ∧ next.frontier = s.frontier := by
  unfold installFutureOverrides at hok
  split at hok
  · cases hok
  · split at hok
    · cases hok
    · split at hok
      · cases hok
      · split at hok
        · cases hok
        · dsimp only at hok
          split at hok
          · cases hok
          · cases hok
            exact ⟨rfl, rfl, rfl⟩

/-! ## Part 5: Positive invariant theorem (cold-genesis equivalence) -/

/-- Positive invariant theorem: restoring a valid hot-fork anchor `(C_anchor, T_anchor)`
with consumed prefix `A` and splicing strictly future overrides `F` (`> T_anchor`)
invalidates `cached_checkpoint`, preserves `consumed_search_overrides`, and produces
execution bit-identical to running `S = A ++ F` cold from genesis. -/
theorem hotFork_installFutureOverrides_equiv_coldGenesis
    (maxOverrides tAnchor : Nat)
    (A F : List OverrideEntry)
    (prefixOps suffixOps : List OpportunityStep)
    (hPrefixFrontier : ∀ op ∈ prefixOps, op.frontier ≤ tAnchor)
    (hPrefixDisjointF : ∀ op ∈ prefixOps, ∀ e ∈ F, e.choiceId ≠ op.choiceId)
    (hAConsumed : ∀ e ∈ A, (runColdGenesis maxOverrides A prefixOps).consumed.contains e.choiceId = true)
    (hFNoDup : hasDuplicateIds F = false)
    (hFStrictFuture : ∀ e ∈ F, tAnchor < e.frontier)
    (hFNotConsumed : ∀ e ∈ F,
      (runColdGenesis maxOverrides A prefixOps).consumed.contains e.choiceId = false)
    (hBudget : (A ++ F).length ≤ maxOverrides) :
    let anchor := snapshot (runColdGenesis maxOverrides A prefixOps)
    ∃ spliced : RuntimeState,
      installFutureOverrides (restore anchor) F = .ok spliced ∧
      spliced.cachedCheckpointValid = false ∧
      spliced.consumed = anchor.consumed ∧
      runFrom spliced suffixOps = runColdGenesis maxOverrides (A ++ F) (prefixOps ++ suffixOps) := by
  intro anchor
  let midA := runColdGenesis maxOverrides A prefixOps
  let midS := runColdGenesis maxOverrides (A ++ F) prefixOps
  have hmidA_fields := runFrom_preserves_invariant_fields (RuntimeState.init maxOverrides A) prefixOps
  have hmidS_fields :=
    runFrom_preserves_invariant_fields (RuntimeState.init maxOverrides (A ++ F)) prefixOps
  have hmidA_front : midA.frontier ≤ tAnchor :=
    runFrom_frontier_le (Nat.zero_le tAnchor) hPrefixFrontier
  have hmidEq :
      midA.frontier = midS.frontier ∧
      midA.consumed = midS.consumed ∧
      midA.trace = midS.trace ∧
      midA.poisoned = midS.poisoned ∧
      midA.maxOverrides = midS.maxOverrides ∧
      midA.cachedCheckpointValid = midS.cachedCheckpointValid := by
    apply @runFrom_eq_of_lookup_eq
      (RuntimeState.init maxOverrides A)
      (RuntimeState.init maxOverrides (A ++ F))
      prefixOps rfl rfl rfl rfl rfl rfl
    intro op hop
    symm
    exact lookupOverride_append_right_none A F op.choiceId (hPrefixDisjointF op hop)
  have hnotPois : (restore anchor).poisoned = false := hmidA_fields.2.1
  have hnoColl : F.any (fun e => (restore anchor).consumed.contains e.choiceId) = false :=
    list_any_eq_false _ F hFNotConsumed
  have hnoRetro : F.any (fun e => decide (e.frontier ≤ (restore anchor).frontier)) = false := by
    apply list_any_eq_false
    intro e he
    have hgt : tAnchor < e.frontier := hFStrictFuture e he
    have hanchorFront : (restore anchor).frontier = midA.frontier := rfl
    rw [hanchorFront]
    exact decide_eq_false (Nat.not_le.mpr (Nat.lt_of_le_of_lt hmidA_front hgt))
  have hretained :
      (restore anchor).overrides.filter (fun e => (restore anchor).consumed.contains e.choiceId) = A := by
    have hro : (restore anchor).overrides = A := hmidA_fields.1
    rw [hro]
    exact list_filter_eq_self _ A hAConsumed
  have hmaxEq : (restore anchor).maxOverrides = maxOverrides := hmidA_fields.2.2
  have hnotOver : ¬ ((A ++ F).length > (restore anchor).maxOverrides) := by
    rw [hmaxEq]
    exact Nat.not_lt.mpr hBudget
  have hok :
      installFutureOverrides (restore anchor) F =
        .ok { restore anchor with overrides := A ++ F, cachedCheckpointValid := false } := by
    unfold installFutureOverrides
    simp only [hnotPois, Bool.false_eq_true, ↓reduceIte, hFNoDup, hnoColl, hnoRetro, hretained,
      hnotOver]
  refine ⟨{ restore anchor with overrides := A ++ F, cachedCheckpointValid := false },
    hok, rfl, rfl, ?_⟩
  have hmidS_cache_eq :
      runFrom { restore anchor with overrides := A ++ F, cachedCheckpointValid := false } suffixOps =
        runFrom midS suffixOps := by
    have hmidA_eq_midS :
        { restore anchor with overrides := A ++ F, cachedCheckpointValid := false } = midS := by
      cases hms : midS with
      | mk fr ov co tr po cc mx =>
        have hfr : (restore anchor).frontier = fr := by
          simpa [restore, anchor, snapshot, midA, hms] using hmidEq.1
        have hov : A ++ F = ov := by
          have h := hmidS_fields.1
          change (runFrom (RuntimeState.init maxOverrides (A ++ F)) prefixOps) = _ at hms
          rw [hms] at h
          exact h.symm
        have hco : (restore anchor).consumed = co := by
          simpa [restore, anchor, snapshot, midA, hms] using hmidEq.2.1
        have htr : (restore anchor).trace = tr := by
          simpa [restore, anchor, snapshot, midA, hms] using hmidEq.2.2.1
        have hpo : (restore anchor).poisoned = po := by
          simpa [restore, anchor, snapshot, midA, hms] using hmidEq.2.2.2.1
        have hmx : (restore anchor).maxOverrides = mx := by
          simpa [restore, anchor, snapshot, midA, hms] using hmidEq.2.2.2.2.1
        have hcc : false = cc := by
          cases prefixOps with
          | nil =>
            simp [midS, runColdGenesis, runFrom, RuntimeState.init] at hms
            exact hms.2.2.2.2.2.1.symm
          | cons op rest =>
            have hstep_cc : ∀ (st : RuntimeState) (x : OpportunityStep) (xs : List OpportunityStep),
                st.poisoned = false → (runFrom st (x :: xs)).cachedCheckpointValid = false := by
              intro st x xs hp
              induction xs generalizing st x with
              | nil =>
                simp only [runFrom, List.foldl_cons, List.foldl_nil, evalStep, hp,
                  Bool.false_eq_true, ↓reduceIte]
                cases hl : lookupOverride st.overrides x.choiceId with
                | none => rfl
                | some _ =>
                  cases hc : st.consumed.contains x.choiceId <;> simp
              | cons y ys ihy =>
                simp only [runFrom, List.foldl_cons]
                have hp' : (evalStep st x).poisoned = false := by
                  rw [(evalStep_preserves_invariant_fields st x).2.1]
                  exact hp
                exact ihy (evalStep st x) y hp'
            have hmidS_cc := hstep_cc (RuntimeState.init maxOverrides (A ++ F)) op rest rfl
            change (runFrom (RuntimeState.init maxOverrides (A ++ F)) (op :: rest)) = _ at hms
            rw [hms] at hmidS_cc
            exact hmidS_cc.symm
        simp only [restore, anchor, snapshot] at hfr hco htr hpo hmx ⊢
        simp only [hfr, hov, hco, htr, hpo, hcc, hmx]
    rw [hmidA_eq_midS]
  rw [hmidS_cache_eq]
  unfold runColdGenesis
  rw [runFrom_append]
  rfl

/-- Full schedule validation + future splicing (`validateAndSpliceRestored`) produces
execution bit-identical to cold genesis for any schedule `S = A ++ F` whose prefix
`A` on `≤ T_anchor` matches the anchor's consumed prefix and whose suffix `F` lies
strictly after `T_anchor`. -/
theorem validateAndSpliceRestored_equiv_coldGenesis
    (maxOverrides tAnchor : Nat)
    (A F : List OverrideEntry)
    (prefixOps suffixOps : List OpportunityStep)
    (hPrefixFrontier : ∀ op ∈ prefixOps, op.frontier ≤ tAnchor)
    (hPrefixDisjointF : ∀ op ∈ prefixOps, ∀ e ∈ F, e.choiceId ≠ op.choiceId)
    (hAFrontier : ∀ e ∈ A, e.frontier ≤ (runColdGenesis maxOverrides A prefixOps).frontier)
    (hAConsumed : ∀ e ∈ A, (runColdGenesis maxOverrides A prefixOps).consumed.contains e.choiceId = true)
    (hSNoDup : hasDuplicateIds (A ++ F) = false)
    (hFStrictFuture : ∀ e ∈ F, tAnchor < e.frontier)
    (hFNotConsumed : ∀ e ∈ F,
      (runColdGenesis maxOverrides A prefixOps).consumed.contains e.choiceId = false)
    (hBudget : (A ++ F).length ≤ maxOverrides) :
    let anchor := snapshot (runColdGenesis maxOverrides A prefixOps)
    ∃ spliced : RuntimeState,
      validateAndSpliceRestored (restore anchor) (A ++ F) = .ok spliced ∧
      runFrom spliced suffixOps = runColdGenesis maxOverrides (A ++ F) (prefixOps ++ suffixOps) := by
  intro anchor
  let midA := runColdGenesis maxOverrides A prefixOps
  have hmidA_fields := runFrom_preserves_invariant_fields (RuntimeState.init maxOverrides A) prefixOps
  have hmidA_front : midA.frontier ≤ tAnchor :=
    runFrom_frontier_le (Nat.zero_le tAnchor) hPrefixFrontier
  have hANoDup : hasDuplicateIds A = false := hasDuplicateIds_append_left hSNoDup
  have hFNoDup : hasDuplicateIds F = false := hasDuplicateIds_append_right hSNoDup
  have hPositive :=
    hotFork_installFutureOverrides_equiv_coldGenesis maxOverrides tAnchor A F prefixOps suffixOps
      hPrefixFrontier hPrefixDisjointF hAConsumed hFNoDup hFStrictFuture hFNotConsumed hBudget
  rcases hPositive with ⟨spliced, hSpliceOk, _, _, hRunEq⟩
  have hnotPois : (restore anchor).poisoned = false := hmidA_fields.2.1
  have hPastFilter :
      (A ++ F).filter (fun e => decide (e.frontier ≤ (restore anchor).frontier)) = A := by
    rw [List.filter_append]
    have hA : A.filter (fun e => decide (e.frontier ≤ (restore anchor).frontier)) = A :=
      list_filter_eq_self _ A (fun e he => decide_eq_true (hAFrontier e he))
    have hF : F.filter (fun e => decide (e.frontier ≤ (restore anchor).frontier)) = [] :=
      list_filter_eq_nil _ F (fun e he =>
        decide_eq_false (Nat.not_le.mpr (Nat.lt_of_le_of_lt hmidA_front (hFStrictFuture e he))))
    rw [hA, hF, List.append_nil]
  have hFutureFilter :
      (A ++ F).filter (fun e => !decide (e.frontier ≤ (restore anchor).frontier)) = F := by
    rw [List.filter_append]
    have hA : A.filter (fun e => !decide (e.frontier ≤ (restore anchor).frontier)) = [] :=
      list_filter_eq_nil _ A (fun e he => by
        have hle : e.frontier ≤ (restore anchor).frontier := hAFrontier e he
        simp [hle])
    have hF : F.filter (fun e => !decide (e.frontier ≤ (restore anchor).frontier)) = F :=
      list_filter_eq_self _ F (fun e he => by
        have hlt : (restore anchor).frontier < e.frontier :=
          Nat.lt_of_le_of_lt hmidA_front (hFStrictFuture e he)
        simp [Nat.not_le.mpr hlt])
    rw [hA, hF, List.nil_append]
  have hAligned : prefixAligned (restore anchor) A = true := by
    unfold prefixAligned
    have hro : (restore anchor).overrides = A := hmidA_fields.1
    rw [hro]
    have hfilt : A.filter (fun e => (restore anchor).consumed.contains e.choiceId) = A :=
      list_filter_eq_self _ A hAConsumed
    rw [hfilt, Bool.and_eq_true]
    constructor
    · exact List.all_eq_true.mpr (fun e he => by
        have hcons : (restore anchor).consumed.contains e.choiceId = true := hAConsumed e he
        simp only [hcons, lookupOverride_unique_mem hANoDup he, beq_self_eq_true, Bool.and_self])
    · exact List.all_eq_true.mpr (fun e he => by
        simp [lookupOverride_unique_mem hANoDup he])
  refine ⟨spliced, ?_, hRunEq⟩
  unfold validateAndSpliceRestored
  simp only [hnotPois, Bool.false_eq_true, ↓reduceIte, hSNoDup, hPastFilter, hFutureFilter,
    hAligned, Bool.not_true]
  exact hSpliceOk

/-! ## Part 6: Pre-fix counterexample theorems -/

/-- Pre-fix counterexample 1: installing a retroactive override targeting an
already-passed opportunity (`frontier = 10 ≤ T_anchor = 10`) without fail-closed
prefix validation produces a trace that diverges from cold genesis execution.
Both `installFutureOverrides` and `validateAndSpliceRestored` reject this
fail-closed. -/
theorem hotFork_retroactiveOverride_breaks_coldGenesis_equiv :
    let maxOverrides : Nat := 8
    let prefixOps : List OpportunityStep :=
      [{ choiceId := 1, defaultCandidate := 0, frontier := 10 }]
    let suffixOps : List OpportunityStep :=
      [{ choiceId := 2, defaultCandidate := 0, frontier := 20 }]
    let anchorSchedule : List OverrideEntry := []
    let targetSchedule : List OverrideEntry :=
      [{ choiceId := 1, candidate := 1, frontier := 10 }]
    let anchor := snapshot (runColdGenesis maxOverrides anchorSchedule prefixOps)
    let uncheckedRestored :=
      runFrom (installOverridesUnchecked (restore anchor) targetSchedule) suffixOps
    let coldRun :=
      runColdGenesis maxOverrides targetSchedule (prefixOps ++ suffixOps)
    uncheckedRestored.trace ≠ coldRun.trace ∧
    installFutureOverrides (restore anchor) targetSchedule = .error .retroactiveFrontier ∧
    validateAndSpliceRestored (restore anchor) targetSchedule = .error .prefixMismatch := by
  refine ⟨?_, rfl, rfl⟩
  decide

/-- Pre-fix counterexample 2: attempting to replace an already-consumed override
at `T_anchor = 10` (`candidate 1` → `candidate 2`) diverges from cold genesis
under unchecked splicing, whereas `installFutureOverrides` fails closed with
`.collidesWithConsumed` and `validateAndSpliceRestored` fails closed with
`.prefixMismatch`. -/
theorem hotFork_consumedCollision_breaks_coldGenesis_equiv :
    let maxOverrides : Nat := 8
    let prefixOps : List OpportunityStep :=
      [{ choiceId := 1, defaultCandidate := 0, frontier := 10 }]
    let suffixOps : List OpportunityStep :=
      [{ choiceId := 2, defaultCandidate := 0, frontier := 20 }]
    let anchorSchedule : List OverrideEntry :=
      [{ choiceId := 1, candidate := 1, frontier := 10 }]
    let targetSchedule : List OverrideEntry :=
      [{ choiceId := 1, candidate := 2, frontier := 10 }]
    let anchor := snapshot (runColdGenesis maxOverrides anchorSchedule prefixOps)
    let uncheckedRestored :=
      runFrom (installOverridesUnchecked (restore anchor) targetSchedule) suffixOps
    let coldRun :=
      runColdGenesis maxOverrides targetSchedule (prefixOps ++ suffixOps)
    uncheckedRestored.trace ≠ coldRun.trace ∧
    installFutureOverrides (restore anchor) targetSchedule = .error .collidesWithConsumed ∧
    validateAndSpliceRestored (restore anchor) targetSchedule = .error .prefixMismatch := by
  refine ⟨?_, rfl, rfl⟩
  decide

end Crucible.Engine.FaultSignal.FutureOverrides
