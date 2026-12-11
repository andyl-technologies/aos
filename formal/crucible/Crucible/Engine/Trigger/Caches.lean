import Crucible.Core.Machine

/-!
# Trigger condition evaluation cache refinement & epoch invalidation

Formal model of `HostConditionEvaluationCache` leaf memoization and
evaluation-epoch invalidation matching
`crates/crucible/crucible-engine/src/trigger/evaluation.rs`.

## Theorems

* `cached_eval_equals_uncached_eval`: evaluating any condition tree through a
  valid same-epoch cache (or any stale-epoch cache after epoch invalidation)
  yields the exact same boolean result as uncached evaluation and preserves
  cache validity.
* `epoch_change_clears_cache`: advancing the evaluation epoch clears all prior
  cached leaf entries and restores validity at the new epoch.
* `Inv.reach`: every reachable cache-lifecycle state maintains cache validity
  and zero stale cache hits.
* `staleCache_returns_wrong_verdict`: weakened-rules counterexample showing
  that skipping epoch invalidation returns a wrong verdict from a stale cache.
-/

namespace Crucible.Engine.Trigger.Caches

open Crucible

/-! ## Part 1: Condition AST, leaf oracle, and cache refinement -/

/-- Boolean condition expression over leaf predicate keys. -/
inductive Cond where
  /-- Leaf predicate identified by key. -/
  | leaf (key : Nat)
  /-- Logical negation. -/
  | not (c : Cond)
  /-- Logical conjunction. -/
  | and (lhs rhs : Cond)
  /-- Logical disjunction. -/
  | or (lhs rhs : Cond)
  deriving DecidableEq, Repr

/-- Pure leaf oracle mapping `(epoch, leafKey)` to boolean truth value. -/
abbrev LeafOracle := Nat → Nat → Bool

/-- Per-epoch memoization cache for leaf evaluations (`HostConditionEvaluationCache`). -/
structure LeafCache where
  /-- Evaluation epoch (prefix offset) for which cached entries are valid. -/
  epoch : Nat
  /-- Cached `(leafKey, value)` pairs. -/
  entries : List (Nat × Bool)
  deriving DecidableEq, Repr

/-- Empty cache initialized for `epoch`. -/
def LeafCache.empty (epoch : Nat) : LeafCache :=
  { epoch, entries := [] }

/-- Looks up a key in an association list. -/
def lookupEntry (k : Nat) : List (Nat × Bool) → Option Bool
  | [] => none
  | (k', v) :: rest => if k' == k then some v else lookupEntry k rest

/-- If `lookupEntry k entries = some v`, then `(k, v) ∈ entries`. -/
theorem lookupEntry_mem {k : Nat} {entries : List (Nat × Bool)} {v : Bool}
    (h : lookupEntry k entries = some v) : (k, v) ∈ entries := by
  induction entries with
  | nil => simp [lookupEntry] at h
  | cons hd tl ih =>
    rcases hd with ⟨k', v'⟩
    simp only [lookupEntry] at h
    by_cases heq : k' = k
    · subst heq
      simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at h
      subst h
      exact List.mem_cons_self
    · have hb : (k' == k) = false := beq_false_of_ne heq
      simp only [hb, Bool.false_eq_true, ↓reduceIte] at h
      exact List.mem_cons_of_mem (k', v') (ih h)

/-- Validity invariant: cache belongs to `curEpoch` and every cached entry
matches `oracle curEpoch`. -/
def CacheValid (oracle : LeafOracle) (curEpoch : Nat) (cache : LeafCache) : Prop :=
  cache.epoch = curEpoch ∧ ∀ k v, (k, v) ∈ cache.entries → v = oracle curEpoch k

/-- Invalidates cached entries whenever `cache.epoch ≠ targetEpoch`. -/
def syncEpoch (targetEpoch : Nat) (cache : LeafCache) : LeafCache :=
  if cache.epoch == targetEpoch then cache else LeafCache.empty targetEpoch

/-- Epoch-change invalidation clears all entries when `cache.epoch ≠ newEpoch`. -/
theorem epoch_change_clears_cache (oracle : LeafOracle) (cache : LeafCache) (newEpoch : Nat)
    (hne : cache.epoch ≠ newEpoch) :
    syncEpoch newEpoch cache = LeafCache.empty newEpoch ∧
      CacheValid oracle newEpoch (syncEpoch newEpoch cache) := by
  have hb : (cache.epoch == newEpoch) = false := beq_false_of_ne hne
  refine ⟨by simp [syncEpoch, hb], ?_⟩
  simp only [syncEpoch, hb, Bool.false_eq_true, ↓reduceIte, LeafCache.empty, CacheValid]
  exact ⟨trivial, fun _ _ hmem => nomatch hmem⟩

/-- Uncached reference evaluation of `Cond` at `epoch`. -/
def evalUncached (oracle : LeafOracle) (epoch : Nat) : Cond → Bool
  | .leaf k => oracle epoch k
  | .not c => !(evalUncached oracle epoch c)
  | .and a b => evalUncached oracle epoch a && evalUncached oracle epoch b
  | .or a b => evalUncached oracle epoch a || evalUncached oracle epoch b

/-- Cached evaluation of `Cond` assuming the cache is already synchronized to `epoch`. -/
def evalWithSyncedCache (oracle : LeafOracle) (epoch : Nat) (cache : LeafCache) :
    Cond → Bool × LeafCache
  | .leaf k =>
    match lookupEntry k cache.entries with
    | some v => (v, cache)
    | none =>
      let v := oracle epoch k
      (v, { cache with entries := (k, v) :: cache.entries })
  | .not c =>
    let (v, cache') := evalWithSyncedCache oracle epoch cache c
    (!v, cache')
  | .and a b =>
    let (va, cache1) := evalWithSyncedCache oracle epoch cache a
    let (vb, cache2) := evalWithSyncedCache oracle epoch cache1 b
    (va && vb, cache2)
  | .or a b =>
    let (va, cache1) := evalWithSyncedCache oracle epoch cache a
    let (vb, cache2) := evalWithSyncedCache oracle epoch cache1 b
    (va || vb, cache2)

/-- Top-level cached evaluation with automatic epoch-change invalidation. -/
def evalCached (oracle : LeafOracle) (epoch : Nat) (cache : LeafCache) (c : Cond) :
    Bool × LeafCache :=
  evalWithSyncedCache oracle epoch (syncEpoch epoch cache) c

private theorem evalWithSyncedCache_sound (oracle : LeafOracle) (epoch : Nat) (c : Cond) :
    ∀ cache, CacheValid oracle epoch cache →
      (evalWithSyncedCache oracle epoch cache c).1 = evalUncached oracle epoch c ∧
        CacheValid oracle epoch (evalWithSyncedCache oracle epoch cache c).2 := by
  induction c with
  | leaf k =>
    intro cache hval
    simp only [evalWithSyncedCache, evalUncached]
    cases hlk : lookupEntry k cache.entries with
    | some v =>
      exact ⟨hval.2 k v (lookupEntry_mem hlk), hval⟩
    | none =>
      refine ⟨rfl, ⟨hval.1, ?_⟩⟩
      intro k' v' hmem
      rcases List.mem_cons.mp hmem with heq | hold
      · injection heq with hk hv
        subst hk; subst hv; rfl
      · exact hval.2 k' v' hold
  | not c ih =>
    intro cache hval
    obtain ⟨hres, hval'⟩ := ih cache hval
    simp only [evalWithSyncedCache, evalUncached]
    exact ⟨by rw [hres], hval'⟩
  | and a b iha ihb =>
    intro cache hval
    obtain ⟨ha, hval1⟩ := iha cache hval
    obtain ⟨hb, hval2⟩ := ihb (evalWithSyncedCache oracle epoch cache a).2 hval1
    simp only [evalWithSyncedCache, evalUncached]
    exact ⟨by rw [ha, hb], hval2⟩
  | or a b iha ihb =>
    intro cache hval
    obtain ⟨ha, hval1⟩ := iha cache hval
    obtain ⟨hb, hval2⟩ := ihb (evalWithSyncedCache oracle epoch cache a).2 hval1
    simp only [evalWithSyncedCache, evalUncached]
    exact ⟨by rw [ha, hb], hval2⟩

/-- Cache refinement theorem: evaluating any condition tree with a valid cache
(or any cache from a prior epoch, which is automatically invalidated) returns
the exact same boolean as uncached evaluation and preserves `CacheValid`. -/
theorem cached_eval_equals_uncached_eval (oracle : LeafOracle) (epoch : Nat)
    (cache : LeafCache) (c : Cond)
    (hvalid : cache.epoch = epoch → CacheValid oracle epoch cache) :
    (evalCached oracle epoch cache c).1 = evalUncached oracle epoch c ∧
      CacheValid oracle epoch (evalCached oracle epoch cache c).2 := by
  unfold evalCached
  by_cases heq : cache.epoch = epoch
  · have hsync : syncEpoch epoch cache = cache := by simp [syncEpoch, heq]
    rw [hsync]
    exact evalWithSyncedCache_sound oracle epoch c cache (hvalid heq)
  · have ⟨_, hcleared⟩ := epoch_change_clears_cache oracle cache epoch heq
    exact evalWithSyncedCache_sound oracle epoch c (syncEpoch epoch cache) hcleared

/-! ## Part 2: Cache lifecycle step machine & weakened counterexample -/

/-- Policy knobs for the cache lifecycle state machine. -/
structure Rules where
  /-- Clear the leaf cache whenever the evaluation epoch advances. -/
  invalidateOnEpochChange : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that retains stale entries across epoch boundaries. -/
def skipEpochInvalidation : Rules := { invalidateOnEpochChange := false }

/-- State of a stateful trigger evaluation cache tracker. -/
structure State where
  /-- Current evaluation epoch. -/
  currentEpoch : Nat
  /-- Underlying leaf cache. -/
  cache : LeafCache
  /-- Last evaluated boolean verdict. -/
  lastVerdict : Option Bool
  /-- Number of stale verdicts returned (must be 0). -/
  staleHits : Nat
  deriving DecidableEq, Repr

/-- Initial empty cache state at epoch 0. -/
def State.init : State where
  currentEpoch := 0
  cache := LeafCache.empty 0
  lastVerdict := none
  staleHits := 0

/-- Events on the trigger cache step machine. -/
inductive Event where
  /-- Evaluate leaf `key` whose true oracle value at `currentEpoch` is `truth`. -/
  | evalLeaf (key : Nat) (truth : Bool)
  /-- Advance evaluation epoch to `newEpoch` (`> currentEpoch`). -/
  | advanceEpoch (newEpoch : Nat)
  deriving DecidableEq, Repr

/-- Structured refusals for cache lifecycle transitions. -/
inductive Refusal where
  /-- Target epoch must strictly advance past `currentEpoch`. -/
  | epochNotAdvanced
  /-- Same-epoch leaf re-evaluation must agree with deterministic oracle truth. -/
  | inconsistentSameEpochTruth
  deriving DecidableEq, Repr

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .evalLeaf key truth =>
    s.cache.epoch = s.currentEpoch →
      ∀ v, lookupEntry key s.cache.entries = some v → v = truth
  | .advanceEpoch newEpoch =>
    s.currentEpoch < newEpoch

/-- Executable guard check parameterized by `rules`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .evalLeaf key truth =>
    if s.cache.epoch == s.currentEpoch then
      match lookupEntry key s.cache.entries with
      | some v => if v == truth then .ok () else .error .inconsistentSameEpochTruth
      | none => .ok ()
    else
      .ok ()
  | .advanceEpoch newEpoch =>
    if s.currentEpoch < newEpoch then .ok () else .error .epochNotAdvanced

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | evalLeaf key truth =>
    simp only [checkWith, AllowedWith] at h ⊢
    intro heq v hlk
    simp only [heq, beq_self_eq_true, ↓reduceIte, hlk] at h
    split at h
    · rename_i hv; exact beq_iff_eq.mp hv
    · cases h
  | advanceEpoch newEpoch =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h

/-- Total transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .evalLeaf key truth =>
    match lookupEntry key s.cache.entries with
    | some cached =>
      { s with
        lastVerdict := some cached
        staleHits := s.staleHits + (if cached != truth then 1 else 0) }
    | none =>
      { s with
        cache := { epoch := s.currentEpoch, entries := (key, truth) :: s.cache.entries }
        lastVerdict := some truth }
  | .advanceEpoch newEpoch =>
    { s with
      currentEpoch := newEpoch
      cache := if rules.invalidateOnEpochChange then LeafCache.empty newEpoch else s.cache }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production cache step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-- Inductive invariant: cache epoch always equals `currentEpoch` and zero stale hits occur. -/
structure Inv (s : State) : Prop where
  /-- Cache is always tagged with the current evaluation epoch. -/
  epochSynced : s.cache.epoch = s.currentEpoch
  /-- Zero stale verdicts returned. -/
  noStaleHits : s.staleHits = 0

/-- Initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  epochSynced := rfl
  noStaleHits := rfl

/-- Every production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : Caches.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | evalLeaf key truth =>
    dsimp only [applyWith]
    cases hlk : lookupEntry key s.cache.entries with
    | none =>
      exact { epochSynced := rfl, noStaleHits := hinv.noStaleHits }
    | some cached =>
      have heq := hallow hinv.epochSynced cached hlk
      subst heq
      exact
        { epochSynced := hinv.epochSynced
          noStaleHits := by simp [hinv.noStaleHits] }
  | advanceEpoch newEpoch =>
    dsimp only [applyWith]
    exact
      { epochSynced := rfl
        noStaleHits := hinv.noStaleHits }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star Caches.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Weakened counterexample: skipping epoch invalidation allows a cached `true`
from epoch 0 to be returned at epoch 1 when the true predicate value is `false`,
returning the wrong verdict and violating `Inv`. -/
theorem staleCache_returns_wrong_verdict :
    ∃ s, Star (stepWith skipEpochInvalidation) State.init s ∧
      s.lastVerdict = some true ∧ 0 < s.staleHits ∧ ¬ Inv s := by
  let s0 := State.init
  let s1 := applyWith skipEpochInvalidation s0 (.evalLeaf 7 true)
  let s2 := applyWith skipEpochInvalidation s1 (.advanceEpoch 1)
  let s3 := applyWith skipEpochInvalidation s2 (.evalLeaf 7 false)
  have h1 : stepWith skipEpochInvalidation s0 s1 :=
    ⟨.evalLeaf 7 true, (by intro _ v h; cases h), rfl⟩
  have h2 : stepWith skipEpochInvalidation s1 s2 :=
    ⟨.advanceEpoch 1, Nat.zero_lt_one, rfl⟩
  have h3 : stepWith skipEpochInvalidation s2 s3 :=
    ⟨.evalLeaf 7 false, (by intro heq; simp [s2, s1, s0, applyWith, State.init, LeafCache.empty, skipEpochInvalidation, lookupEntry] at heq), rfl⟩
  refine ⟨s3, Star.head h1 (Star.head h2 (Star.single h3)), rfl, by decide, ?_⟩
  intro hinv
  have hzero := hinv.noStaleHits
  simp [s3, s2, s1, s0, applyWith, State.init, LeafCache.empty, skipEpochInvalidation, lookupEntry] at hzero

end Crucible.Engine.Trigger.Caches
