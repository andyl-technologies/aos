import Crucible.Workload.OracleV2
import Crucible.Workload.SpatialPacing

/-!
# Hot-fork formal trace prefix cache, anchor-score pool eviction, and action-conditioned guidance

Formalizes three coupled mechanisms that keep Crucible's hot-forked exploration
sound and high-leverage under formal-oracle guidance:

1. **Persistent rope `AnchorFormalTraceCache` (`TraceRope`)**:
   Hot-forked children execute only post-anchor quanta and emit only the delta
   trace events. Evaluating only `delta` from oracle genesis loses prefix state
   and misses prefix-dependent invariant violations
   (`hotFork_withoutPrefixCache_diverges`). Using `crucible.formal-oracle.v2`
   `restore(parent_id)` + `step_batch(delta)` + `checkpoint(child_id)` — or
   automatic `v1` ancestor rope concatenation replay — yields exact equivalence
   to evaluating the full cold-genesis trace from root
   (`anchorTraceCache_v2_equiv_v1_rope_equiv_cold`).
2. **`HotForkAnchorScore` priority eviction and protected cliff tier**:
   Pure FIFO eviction in bounded hot-fork pools evicts high-urgency recommended
   cliff anchors when low-priority routine templates arrive
   (`fifo_evicts_recommended_cliff_anchor`). Allowing a `+1` provisional staging
   slot and applying `applyAnchorScoreAndTrim` with priority eviction minimizing
   `(recommended_anchor, anchor_priority, insertion_seq)` and a protected
   high-urgency cliff tier of up to `max_templates / 2` slots strictly bounds
   pool size to `≤ max_templates`, preserves every pinned root anchor, and
   protects the highest-priority recommended cliff anchors.
3. **Action-conditioned choice guidance (`action_prior_micros` & `"best-first"`)**:
   Guidance-primary `"best-first"` ordering ranks higher `total_score_micros`
   (including `action_prior_micros`) first, breaks ties by `anchor_priority` and
   deterministic candidate ID, forms a strict total order, and produces
   deterministic sorted rankings.

## Theorems

* `hotFork_withoutPrefixCache_diverges`: pre-fix counterexample exhibiting a
  parent prefix and hot-fork child delta where suffix-only oracle evaluation
  misses a `bdpCeilingExceeded` violation and diverges in final state.
* `anchorTraceCache_v2_equiv_v1_rope_equiv_cold`: positive theorem proving exact
  equivalence between `v2` (`restore` + `stepBatch` + `checkpoint`), `v1`
  persistent-rope concatenation replay, and full cold-genesis replay, while
  storing the exact cold-genesis snapshot under `childId` for descendant forks.
* `fifo_evicts_recommended_cliff_anchor`: pre-fix counterexample showing FIFO
  evicts a recommended high-urgency cliff anchor when low-priority templates
  arrive, while `applyAnchorScoreAndTrim` preserves it.
* `applyAnchorScoreAndTrim_bounded`: post-scoring trimming always restores
  `pool.length ≤ maxTemplates` whenever pinned entries fit within `maxTemplates`.
* `applyAnchorScoreAndTrim_preserves_pinned`: pinned anchors are never evicted.
* `selectEvictionVictim_preserves_protected_cliff`: whenever any non-protected
  unpinned entry exists, priority eviction never selects a protected cliff
  anchor.
* `bestFirst_ranks_higher_action_prior_first`,
  `bestFirst_deterministic_tie_break`, `bestFirstLt_irrefl`,
  `bestFirstLt_asymm`, `bestFirstLt_trans`, `rankBestFirst_length`,
  `rankBestFirst_sorted`: strict total order and deterministic `"best-first"`
  ranking theorems for action-conditioned choice guidance.
-/

namespace Crucible.Workload.HotForkGuidancePool

open Crucible.Workload
open Crucible.Workload.OracleV2

/-! ## Persistent rope `AnchorFormalTraceCache` -/

/-- Persistent ancestor rope capturing the exact trace prefix of a retained
hot-fork anchor without copying parent event arrays. -/
inductive TraceRope (E : Type) where
  /-- Cold genesis root with empty event prefix. -/
  | root
  /-- Descendant anchor extending `parent` by post-anchor segment `delta`. -/
  | branch (parent : TraceRope E) (delta : List E)
  deriving DecidableEq, Repr, BEq

namespace TraceRope

/-- Flattens a persistent rope from genesis root to anchor in exact emission order. -/
def materialize {E : Type} : TraceRope E → List E
  | .root => []
  | .branch parent delta => parent.materialize ++ delta

/-- Materializing a child branch equals concatenating its parent prefix with `delta`. -/
theorem materialize_branch {E : Type} (parent : TraceRope E) (delta : List E) :
    (TraceRope.branch parent delta).materialize = parent.materialize ++ delta :=
  rfl

end TraceRope

/-- Reference cold-genesis evaluation of a full materialized rope from `initState`. -/
def evalCold {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε))
    (initState : σ) (rope : TraceRope WorldObs) :
    OracleSessionState σ × List SessionStepVerdict :=
  (OracleSessionState.init initState .v2).stepBatch spec guidance? rope.materialize

/-- Automatic `v1` fallback evaluation: reconstructs `parentRope.materialize ++ delta`
via the persistent rope and replays cleanly from reset under `.v1`. -/
def evalV1Rope {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε))
    (initState : σ) (parentRope : TraceRope WorldObs) (delta : List WorldObs) :
    OracleSessionState σ × List SessionStepVerdict :=
  (OracleSessionState.init initState .v1).stepBatch spec guidance?
    (parentRope.materialize ++ delta)

/-- `v2` checkpoint-cached evaluation: restores `parentId`, steps only `delta`,
and stores the resulting child snapshot under `childId`. -/
def evalV2Cached {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε))
    (sess : OracleSessionState σ) (parentId childId : String) (delta : List WorldObs) :
    Except CheckpointError (OracleSessionState σ × List SessionStepVerdict) := do
  let restored ← sess.restore parentId
  let (afterDelta, verdicts) := restored.stepBatch spec guidance? delta
  let checkpointed ← afterDelta.checkpoint childId
  pure (checkpointed, verdicts)

/-- **Pre-fix counterexample (`hotFork_withoutPrefixCache_diverges`)**:
Evaluating only the hot-fork child's `delta` (`bdpSuffix`) from oracle genesis
without restoring the parent prefix (`bdpPrefix`) silently accepts and lands in
a distinct final state, missing the `bdpCeilingExceeded` violation detected by
full cold-genesis evaluation. -/
theorem hotFork_withoutPrefixCache_diverges :
    ∃ (parentRope : TraceRope WorldObs) (delta : List WorldObs)
      (fullErr : Nat × SpatialPacing.Refusal) (deltaOnlyState : SpatialPacing.State),
      SpatialPacing.spec.replayObsStrict SpatialPacing.State.init
        (TraceRope.branch parentRope delta).materialize = .error fullErr ∧
      fullErr.2 = .bdpCeilingExceeded ∧
      SpatialPacing.spec.replayObsStrict SpatialPacing.State.init delta = .ok deltaOnlyState ∧
      (evalCold SpatialPacing.spec (some SpatialPacing.guidance)
        SpatialPacing.State.init (TraceRope.branch parentRope delta)).1.active.state ≠
      deltaOnlyState := by
  let parentRope : TraceRope WorldObs := .branch .root bdpPrefix
  refine ⟨parentRope, bdpSuffix, (2, .bdpCeilingExceeded),
    (evalCold SpatialPacing.spec (some SpatialPacing.guidance)
      SpatialPacing.State.init (.branch .root bdpSuffix)).1.active.state,
    rfl, rfl, rfl, by decide⟩

private theorem stepOne_checkpoints_eq {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) (sess : OracleSessionState σ) (obs : WorldObs) :
    (sess.stepOne spec guidance? obs).1.checkpoints = sess.checkpoints := by
  unfold OracleSessionState.stepOne
  dsimp only
  cases spec.stepObs sess.active.state obs <;> rfl

private theorem stepBatch_checkpoints_eq {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) :
    ∀ (sess : OracleSessionState σ) (events : List WorldObs),
      (sess.stepBatch spec guidance? events).1.checkpoints = sess.checkpoints
  | _, [] => rfl
  | sess, obs :: rest => by
    unfold OracleSessionState.stepBatch
    dsimp only
    rw [stepBatch_checkpoints_eq spec guidance? _ rest, stepOne_checkpoints_eq]

private theorem stepOne_maxCheckpoints_eq {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) (sess : OracleSessionState σ) (obs : WorldObs) :
    (sess.stepOne spec guidance? obs).1.maxCheckpoints = sess.maxCheckpoints := by
  unfold OracleSessionState.stepOne
  dsimp only
  cases spec.stepObs sess.active.state obs <;> rfl

private theorem stepBatch_maxCheckpoints_eq {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) :
    ∀ (sess : OracleSessionState σ) (events : List WorldObs),
      (sess.stepBatch spec guidance? events).1.maxCheckpoints = sess.maxCheckpoints
  | _, [] => rfl
  | sess, obs :: rest => by
    unfold OracleSessionState.stepBatch
    dsimp only
    rw [stepBatch_maxCheckpoints_eq spec guidance? _ rest, stepOne_maxCheckpoints_eq]

private theorem stepOne_active_congr {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) (s1 s2 : OracleSessionState σ) (obs : WorldObs)
    (hact : s1.active = s2.active) :
    (s1.stepOne spec guidance? obs).1.active = (s2.stepOne spec guidance? obs).1.active ∧
      (s1.stepOne spec guidance? obs).2 = (s2.stepOne spec guidance? obs).2 := by
  unfold OracleSessionState.stepOne
  dsimp only
  rw [hact]
  cases spec.stepObs s2.active.state obs <;> exact ⟨rfl, rfl⟩

private theorem stepBatch_active_congr {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) :
    ∀ (events : List WorldObs) (s1 s2 : OracleSessionState σ),
      s1.active = s2.active →
      (s1.stepBatch spec guidance? events).1.active =
        (s2.stepBatch spec guidance? events).1.active ∧
      (s1.stepBatch spec guidance? events).2 =
        (s2.stepBatch spec guidance? events).2
  | [], s1, s2, hact => ⟨hact, rfl⟩
  | obs :: rest, s1, s2, hact => by
    unfold OracleSessionState.stepBatch
    dsimp only
    have h1 := stepOne_active_congr spec guidance? s1 s2 obs hact
    have hrest := stepBatch_active_congr spec guidance? rest _ _ h1.1
    exact ⟨hrest.1, by rw [h1.2, hrest.2]⟩

private theorem stepBatch_length {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) :
    ∀ (events : List WorldObs) (sess : OracleSessionState σ),
      (sess.stepBatch spec guidance? events).2.length = events.length
  | [], _ => rfl
  | obs :: rest, sess => by
    simp only [OracleSessionState.stepBatch, List.length_cons]
    exact congrArg Nat.succ (stepBatch_length spec guidance? rest _)

private theorem stepBatch_append_eq {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) :
    ∀ (xs ys : List WorldObs) (sess : OracleSessionState σ),
      let r1 := sess.stepBatch spec guidance? xs
      let r2 := r1.1.stepBatch spec guidance? ys
      sess.stepBatch spec guidance? (xs ++ ys) = (r2.1, r1.2 ++ r2.2)
  | [], ys, sess => by
    simp [OracleSessionState.stepBatch]
  | x :: xs, ys, sess => by
    simp only [List.cons_append, OracleSessionState.stepBatch]
    have ih := stepBatch_append_eq spec guidance? xs ys (sess.stepOne spec guidance? x).1
    dsimp only at ih ⊢
    rw [ih]

private theorem checkpoint_of_same_store {σ : Type}
    (s1 s2 : OracleSessionState σ) (cid : String)
    (hcp : s2.checkpoints = s1.checkpoints)
    (hmax : s2.maxCheckpoints = s1.maxCheckpoints)
    (hok : ∃ s1', s1.checkpoint cid = Except.ok s1') :
    s2.checkpoint cid = Except.ok { s2 with checkpoints := (cid, s2.active) :: s2.checkpoints } := by
  rcases hok with ⟨s1', h1⟩
  unfold OracleSessionState.checkpoint at h1 ⊢
  rw [hcp, hmax]
  split at h1
  · cases h1
  · split at h1
    · cases h1
    · split at h1
      · cases h1
      · rename_i hne hdup hcap
        simp [hne, hdup, hcap]

/-- **Positive theorem (`anchorTraceCache_v2_equiv_v1_rope_equiv_cold`)**:
When `sess` caches `parentId` matching the cold-genesis snapshot for `parentRope`
and `childId` is admissible in `sessRestored`'s checkpoint store,
`v2` cached evaluation (`restore(parentId)` + `stepBatch(delta)` + `checkpoint(childId)`),
`v1` persistent-rope concatenation replay, and full cold-genesis evaluation of
`TraceRope.branch parentRope delta` all produce the **exact same** final active
oracle snapshot and the **exact same** delta verdicts, and `sessChild` records
`(childId, coldRes.1.active)` at the head of its checkpoint map for descendant
hot forks. -/
theorem anchorTraceCache_v2_equiv_v1_rope_equiv_cold
    {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε))
    (initState : σ)
    (parentRope : TraceRope WorldObs)
    (delta : List WorldObs)
    (sess sessRestored : OracleSessionState σ)
    (parentId childId : String)
    (hrestore : sess.restore parentId = Except.ok sessRestored)
    (hparent : sessRestored.active = (evalCold spec guidance? initState parentRope).1.active)
    (hcanCkpt : ∃ s', sessRestored.checkpoint childId = Except.ok s') :
    ∃ (sessChild : OracleSessionState σ) (v2Verdicts : List SessionStepVerdict),
      let childRope := TraceRope.branch parentRope delta
      let v1Res := evalV1Rope spec guidance? initState parentRope delta
      let coldRes := evalCold spec guidance? initState childRope
      evalV2Cached spec guidance? sess parentId childId delta = Except.ok (sessChild, v2Verdicts) ∧
      sessChild.active = v1Res.1.active ∧
      v1Res.1.active = coldRes.1.active ∧
      v2Verdicts = v1Res.2.drop parentRope.materialize.length ∧
      v1Res.2 = coldRes.2 ∧
      sessChild.checkpoints = (childId, coldRes.1.active) :: sessRestored.checkpoints := by
  let afterDeltaPair := sessRestored.stepBatch spec guidance? delta
  let afterDelta := afterDeltaPair.1
  let v2Verdicts := afterDeltaPair.2
  have hcp_delta : afterDelta.checkpoints = sessRestored.checkpoints :=
    stepBatch_checkpoints_eq spec guidance? sessRestored delta
  have hmax_delta : afterDelta.maxCheckpoints = sessRestored.maxCheckpoints :=
    stepBatch_maxCheckpoints_eq spec guidance? sessRestored delta
  let sessChild : OracleSessionState σ :=
    { afterDelta with checkpoints := (childId, afterDelta.active) :: afterDelta.checkpoints }
  have hckpt : afterDelta.checkpoint childId = Except.ok sessChild :=
    checkpoint_of_same_store sessRestored afterDelta childId hcp_delta hmax_delta hcanCkpt
  have hevalV2 :
      evalV2Cached spec guidance? sess parentId childId delta = Except.ok (sessChild, v2Verdicts) := by
    unfold evalV2Cached
    simp only [Bind.bind, Except.bind, Pure.pure, Except.pure, hrestore]
    have h1 : (sessRestored.stepBatch spec guidance? delta).1.checkpoint childId = Except.ok sessChild :=
      hckpt
    rw [h1]
  have hv1_cold := stepBatch_active_congr spec guidance? (parentRope.materialize ++ delta)
    (OracleSessionState.init initState .v1)
    (OracleSessionState.init initState .v2)
    rfl
  have hcold_split := stepBatch_append_eq spec guidance? parentRope.materialize delta
    (OracleSessionState.init initState .v2)
  have hdelta_equiv := stepBatch_active_congr spec guidance? delta
    sessRestored
    (evalCold spec guidance? initState parentRope).1
    hparent
  have hcold_eq :
      evalCold spec guidance? initState (TraceRope.branch parentRope delta) =
        (((evalCold spec guidance? initState parentRope).1.stepBatch spec guidance? delta).1,
         (evalCold spec guidance? initState parentRope).2 ++
           ((evalCold spec guidance? initState parentRope).1.stepBatch spec guidance? delta).2) := by
    unfold evalCold
    rw [TraceRope.materialize_branch]
    exact hcold_split
  have hlen_prefix :
      (evalCold spec guidance? initState parentRope).2.length = parentRope.materialize.length :=
    stepBatch_length spec guidance? parentRope.materialize (OracleSessionState.init initState .v2)
  have hchild_active : sessChild.active = afterDelta.active := rfl
  have hchild_eq_cold : sessChild.active =
      (evalCold spec guidance? initState (TraceRope.branch parentRope delta)).1.active := by
    rw [hchild_active, hcold_eq]
    exact hdelta_equiv.1
  have hv1_active_eq_cold :
      (evalV1Rope spec guidance? initState parentRope delta).1.active =
      (evalCold spec guidance? initState (TraceRope.branch parentRope delta)).1.active := by
    unfold evalV1Rope evalCold
    rw [TraceRope.materialize_branch]
    exact hv1_cold.1
  have hv1_verdicts_eq_cold :
      (evalV1Rope spec guidance? initState parentRope delta).2 =
      (evalCold spec guidance? initState (TraceRope.branch parentRope delta)).2 := by
    unfold evalV1Rope evalCold
    rw [TraceRope.materialize_branch]
    exact hv1_cold.2
  have hv2_verdicts_eq_drop :
      v2Verdicts =
        (evalV1Rope spec guidance? initState parentRope delta).2.drop parentRope.materialize.length := by
    rw [hv1_verdicts_eq_cold, hcold_eq]
    dsimp only
    rw [← hlen_prefix, List.drop_left]
    exact hdelta_equiv.2
  have hchild_cps :
      sessChild.checkpoints =
        (childId, (evalCold spec guidance? initState (TraceRope.branch parentRope delta)).1.active) ::
          sessRestored.checkpoints := by
    change (childId, afterDelta.active) :: afterDelta.checkpoints = _
    rw [← hchild_active, hchild_eq_cold, hcp_delta]
  exact ⟨sessChild, v2Verdicts, hevalV2, by rw [hchild_eq_cold, hv1_active_eq_cold],
    hv1_active_eq_cold, hv2_verdicts_eq_drop, hv1_verdicts_eq_cold, hchild_cps⟩

/-! ## `HotForkAnchorScore` priority eviction and protected cliff tier -/

/-- One tracked template entry inside the bounded campaign hot-fork pool. -/
structure PoolEntry where
  /-- Unique anchor identifier. -/
  anchorId : Nat
  /-- Whether this template is hard-pinned (e.g., post-boot root anchor). -/
  pinned : Bool
  /-- Whether the formal oracle recommended this anchor (`recommended_anchor`). -/
  recommendedAnchor : Bool
  /-- Combined `HotForkAnchorScore` retention priority (`0` before scoring). -/
  anchorPriority : Nat
  /-- Monotonic admission sequence number for deterministic FIFO tie-breaking. -/
  insertionSeq : Nat
  deriving DecidableEq, Repr, BEq

/-- Protected high-urgency cliff tier capacity: up to `maxTemplates / 2` slots. -/
def cliffTierCap (maxTemplates : Nat) : Nat := maxTemplates / 2

/-- Strict lexicographic eviction order minimizing
`(recommendedAnchor, anchorPriority, insertionSeq)` with `false < true`. -/
def evictionLt (a b : PoolEntry) : Bool :=
  if a.recommendedAnchor != b.recommendedAnchor then
    !a.recommendedAnchor
  else if a.anchorPriority != b.anchorPriority then
    a.anchorPriority < b.anchorPriority
  else
    a.insertionSeq < b.insertionSeq

/-- Strict cliff retention precedence: `a` outranks `b` among recommended cliff
anchors when `a` has strictly higher `anchorPriority`, or equal priority and
newer `insertionSeq`. -/
def outranksCliff (a b : PoolEntry) : Bool :=
  if a.anchorPriority != b.anchorPriority then
    a.anchorPriority > b.anchorPriority
  else
    a.insertionSeq > b.insertionSeq

/-- Reports whether `e` occupies one of the protected high-urgency cliff tier
slots (top `maxTemplates / 2` unpinned `recommendedAnchor = true` templates). -/
def isProtectedCliff (pool : List PoolEntry) (maxTemplates : Nat) (e : PoolEntry) : Bool :=
  !e.pinned && e.recommendedAnchor &&
    decide ((pool.filter (fun x => !x.pinned && x.recommendedAnchor && outranksCliff x e)).length
      < cliffTierCap maxTemplates)

/-- Selects the minimum entry under `evictionLt` from a list (deterministic). -/
def minByEviction : List PoolEntry → Option PoolEntry
  | [] => none
  | e :: rest =>
    some (rest.foldl (fun best cand => if evictionLt cand best then cand else best) e)

/-- Selects the next eviction victim: prefers the lowest-priority unpinned
non-protected entry, falling back to the lowest-priority unpinned entry only
when no non-protected unpinned entry exists. -/
def selectEvictionVictim (pool : List PoolEntry) (maxTemplates : Nat) : Option PoolEntry :=
  let nonProtected := pool.filter (fun e => !e.pinned && !isProtectedCliff pool maxTemplates e)
  if !nonProtected.isEmpty then
    minByEviction nonProtected
  else
    minByEviction (pool.filter (fun e => !e.pinned))

/-- Removes the first occurrence of `targetId` from `pool`. -/
def removeFirst (targetId : Nat) : List PoolEntry → List PoolEntry
  | [] => []
  | e :: rest => if e.anchorId == targetId then rest else e :: removeFirst targetId rest

/-- Evicts at most one victim selected by `selectEvictionVictim`. -/
def evictOne (pool : List PoolEntry) (maxTemplates : Nat) : List PoolEntry :=
  match selectEvictionVictim pool maxTemplates with
  | none => pool
  | some victim => removeFirst victim.anchorId pool

/-- Trims `pool` until `pool.length ≤ maxTemplates` or no unpinned victim exists. -/
def trimToCapacity : Nat → List PoolEntry → Nat → List PoolEntry
  | 0, pool, _ => pool
  | fuel + 1, pool, maxTemplates =>
    if pool.length ≤ maxTemplates then
      pool
    else
      match selectEvictionVictim pool maxTemplates with
      | none => pool
      | some victim => trimToCapacity fuel (removeFirst victim.anchorId pool) maxTemplates

/-- Admits `candidate` into the `+1` provisional staging slot (prior to
formal-oracle scoring) so it is not evicted before its `HotForkAnchorScore`
is evaluated. -/
def provisionalAdmit (pool : List PoolEntry) (candidate : PoolEntry) : List PoolEntry :=
  pool ++ [candidate]

/-- Updates `targetId`'s formal-oracle anchor score in `pool`. -/
def updateAnchorScore (pool : List PoolEntry) (targetId : Nat)
    (recommended : Bool) (priority : Nat) : List PoolEntry :=
  pool.map fun e =>
    if e.anchorId == targetId then
      { e with recommendedAnchor := recommended, anchorPriority := priority }
    else
      e

/-- Applies formal-oracle `HotForkAnchorScore` to `targetId` and trims the pool
back within `maxTemplates` using priority eviction + protected cliff tier. -/
def applyAnchorScoreAndTrim (pool : List PoolEntry) (maxTemplates : Nat)
    (targetId : Nat) (recommended : Bool) (priority : Nat) : List PoolEntry :=
  let updated := updateAnchorScore pool targetId recommended priority
  trimToCapacity updated.length updated maxTemplates

/-- Pre-fix buggy FIFO eviction that drops the oldest unpinned template
regardless of `recommendedAnchor` or `anchorPriority`. -/
def fifoEvictOne (pool : List PoolEntry) : List PoolEntry :=
  match pool.find? (fun e => !e.pinned) with
  | none => pool
  | some victim => removeFirst victim.anchorId pool

/-- **Pre-fix counterexample (`fifo_evicts_recommended_cliff_anchor`)**:
In a pool with `maxTemplates = 4` holding a pinned root, a recommended
high-urgency cliff anchor (seq 1, priority 950_000), and two routine templates
(seq 2 and seq 3), admitting a new low-priority template (seq 4) causes pure
FIFO eviction to evict the recommended cliff anchor, whereas
`applyAnchorScoreAndTrim` preserves it and evicts a low-priority template. -/
theorem fifo_evicts_recommended_cliff_anchor :
    ∃ (pool : List PoolEntry) (maxTemplates : Nat) (cliffId : Nat) (incoming : PoolEntry),
      maxTemplates = 4 ∧
      cliffId = 10 ∧
      (let staged := provisionalAdmit pool incoming
       let afterFifo := fifoEvictOne staged
       let afterPriority := applyAnchorScoreAndTrim staged maxTemplates incoming.anchorId false 100
       afterFifo.any (fun e => e.anchorId == cliffId) = false ∧
       afterPriority.any (fun e => e.anchorId == cliffId) = true ∧
       afterPriority.length ≤ maxTemplates) := by
  let pool : List PoolEntry :=
    [ { anchorId := 1, pinned := true, recommendedAnchor := false, anchorPriority := 0, insertionSeq := 0 },
      { anchorId := 10, pinned := false, recommendedAnchor := true, anchorPriority := 950000, insertionSeq := 1 },
      { anchorId := 20, pinned := false, recommendedAnchor := false, anchorPriority := 200, insertionSeq := 2 },
      { anchorId := 30, pinned := false, recommendedAnchor := false, anchorPriority := 300, insertionSeq := 3 } ]
  let incoming : PoolEntry :=
    { anchorId := 40, pinned := false, recommendedAnchor := false, anchorPriority := 0, insertionSeq := 4 }
  refine ⟨pool, 4, 10, incoming, rfl, rfl, ?_⟩
  decide

private theorem foldl_mem {α : Type} (f : α → α → α)
    (hstep : ∀ acc x, f acc x = acc ∨ f acc x = x) :
    ∀ (xs : List α) (init : α),
      xs.foldl f init = init ∨ xs.foldl f init ∈ xs
  | [], _ => Or.inl rfl
  | x :: xs, init => by
    simp only [List.foldl_cons]
    rcases foldl_mem f hstep xs (f init x) with heq | hmem
    · rw [heq]
      rcases hstep init x with h1 | h2
      · exact Or.inl h1
      · exact Or.inr (by rw [h2]; exact List.mem_cons_self)
    · exact Or.inr (List.mem_cons_of_mem x hmem)

private theorem minByEviction_mem {xs : List PoolEntry} {v : PoolEntry}
    (h : minByEviction xs = some v) : v ∈ xs := by
  cases xs with
  | nil => cases h
  | cons e rest =>
    unfold minByEviction at h
    injection h with hv
    rw [← hv]
    have hmem := foldl_mem (fun best cand => if evictionLt cand best then cand else best)
      (fun acc x => by split <;> simp) rest e
    rcases hmem with heq | hrest
    · rw [heq]; exact List.mem_cons_self
    · exact List.mem_cons_of_mem e hrest

private theorem minByEviction_isSome_of_nonempty {xs : List PoolEntry} (hne : xs ≠ []) :
    (minByEviction xs).isSome = true := by
  cases xs with
  | nil => exact absurd rfl hne
  | cons _ _ => rfl

private theorem selectEvictionVictim_mem {pool : List PoolEntry} {maxTemplates : Nat}
    {v : PoolEntry} (h : selectEvictionVictim pool maxTemplates = some v) :
    v ∈ pool ∧ v.pinned = false := by
  unfold selectEvictionVictim at h
  dsimp only at h
  split at h
  · have hmem := minByEviction_mem h
    rw [List.mem_filter] at hmem
    rcases hmem with ⟨hin, hpred⟩
    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hpred
    exact ⟨hin, hpred.1⟩
  · have hmem := minByEviction_mem h
    rw [List.mem_filter] at hmem
    rcases hmem with ⟨hin, hpred⟩
    simp only [Bool.not_eq_true'] at hpred
    exact ⟨hin, hpred⟩

private theorem selectEvictionVictim_isSome_of_unpinned {pool : List PoolEntry}
    {maxTemplates : Nat} (hunp : (pool.filter (fun e => !e.pinned)) ≠ []) :
    (selectEvictionVictim pool maxTemplates).isSome = true := by
  unfold selectEvictionVictim
  dsimp only
  split
  · rename_i hne
    apply minByEviction_isSome_of_nonempty
    intro hempty
    rw [hempty] at hne
    cases hne
  · exact minByEviction_isSome_of_nonempty hunp

private theorem removeFirst_length_lt {pool : List PoolEntry} {v : PoolEntry} (hmem : v ∈ pool) :
    (removeFirst v.anchorId pool).length + 1 = pool.length := by
  induction pool with
  | nil => cases hmem
  | cons e rest ih =>
    unfold removeFirst
    by_cases heq : (e.anchorId == v.anchorId) = true
    · simp [heq]
    · have hfalse : (e.anchorId == v.anchorId) = false := by
        cases h : (e.anchorId == v.anchorId) <;> simp_all
      simp only [hfalse, Bool.false_eq_true, ↓reduceIte, List.length_cons]
      rw [List.mem_cons] at hmem
      rcases hmem with rfl | hrest
      · simp at hfalse
      · have hlen := ih hrest
        omega

private theorem filter_pinned_plus_unpinned (pool : List PoolEntry) :
    (pool.filter (·.pinned)).length + (pool.filter (fun e => !e.pinned)).length = pool.length := by
  induction pool with
  | nil => rfl
  | cons e rest ih =>
    cases hp : e.pinned <;> simp [hp] <;> omega

private theorem removeFirst_preserves_pinned_length_le (pool : List PoolEntry) (v : PoolEntry) :
    ((removeFirst v.anchorId pool).filter (·.pinned)).length ≤ (pool.filter (·.pinned)).length := by
  induction pool with
  | nil => exact Nat.le_refl 0
  | cons e rest ih =>
    unfold removeFirst
    by_cases heq : (e.anchorId == v.anchorId) = true
    · simp only [heq, ↓reduceIte, List.filter_cons]
      cases e.pinned <;> simp <;> omega
    · have hfalse : (e.anchorId == v.anchorId) = false := by
        cases h : (e.anchorId == v.anchorId) <;> simp_all
      simp only [hfalse, Bool.false_eq_true, ↓reduceIte, List.filter_cons]
      cases e.pinned <;> simp <;> omega

private theorem trimToCapacity_bounded :
    ∀ (fuel : Nat) (pool : List PoolEntry) (maxTemplates : Nat),
      pool.length ≤ fuel + maxTemplates →
      (pool.filter (·.pinned)).length ≤ maxTemplates →
      (trimToCapacity fuel pool maxTemplates).length ≤ maxTemplates
  | 0, pool, maxTemplates, hlen, _ => by
    simp only [Nat.zero_add] at hlen
    exact hlen
  | fuel + 1, pool, maxTemplates, hlen, hpin => by
    unfold trimToCapacity
    by_cases hle : pool.length ≤ maxTemplates
    · simp [hle]
    · simp only [hle, ↓reduceIte]
      have hunp_ne : (pool.filter (fun e => !e.pinned)) ≠ [] := by
        intro hempty
        have hsum := filter_pinned_plus_unpinned pool
        rw [hempty, List.length_nil] at hsum
        omega
      have hsome := selectEvictionVictim_isSome_of_unpinned (maxTemplates := maxTemplates) hunp_ne
      cases hv : selectEvictionVictim pool maxTemplates with
      | none =>
        rw [hv] at hsome
        cases hsome
      | some victim =>
        dsimp only
        have hmem := (selectEvictionVictim_mem hv).1
        have hdec := removeFirst_length_lt hmem
        have hpin' : ((removeFirst victim.anchorId pool).filter (·.pinned)).length ≤ maxTemplates :=
          Nat.le_trans (removeFirst_preserves_pinned_length_le pool victim) hpin
        apply trimToCapacity_bounded fuel (removeFirst victim.anchorId pool) maxTemplates
        · omega
        · exact hpin'

private theorem updateAnchorScore_pinned_length (pool : List PoolEntry) (targetId : Nat)
    (rec : Bool) (prio : Nat) :
    ((updateAnchorScore pool targetId rec prio).filter (·.pinned)).length =
      (pool.filter (·.pinned)).length := by
  induction pool with
  | nil => rfl
  | cons e rest ih =>
    change (((if e.anchorId == targetId then
        { e with recommendedAnchor := rec, anchorPriority := prio } else e) ::
        updateAnchorScore rest targetId rec prio).filter (·.pinned)).length =
      ((e :: rest).filter (·.pinned)).length
    by_cases heq : (e.anchorId == targetId) = true
    · simp only [heq, ↓reduceIte, List.filter_cons]
      cases e.pinned <;> simp [ih]
    · have hfalse : (e.anchorId == targetId) = false := by
        cases h : (e.anchorId == targetId) <;> simp_all
      simp only [hfalse, Bool.false_eq_true, ↓reduceIte, List.filter_cons]
      cases e.pinned <;> simp [ih]

/-- **Positive theorem (`applyAnchorScoreAndTrim_bounded`)**:
After updating a template's formal-oracle `HotForkAnchorScore`,
`applyAnchorScoreAndTrim` strictly restores `pool.length ≤ maxTemplates`
whenever pinned anchors fit within `maxTemplates`. -/
theorem applyAnchorScoreAndTrim_bounded (pool : List PoolEntry) (maxTemplates : Nat)
    (targetId : Nat) (recommended : Bool) (priority : Nat)
    (hpin : (pool.filter (·.pinned)).length ≤ maxTemplates) :
    (applyAnchorScoreAndTrim pool maxTemplates targetId recommended priority).length ≤
      maxTemplates := by
  unfold applyAnchorScoreAndTrim
  apply trimToCapacity_bounded
  · omega
  · rw [updateAnchorScore_pinned_length]
    exact hpin

/-- **Positive theorem (`selectEvictionVictim_preserves_protected_cliff`)**:
Whenever at least one non-protected unpinned entry exists in `pool`, priority
eviction NEVER selects any protected high-urgency cliff anchor
(`isProtectedCliff pool maxTemplates e = true`). -/
theorem selectEvictionVictim_preserves_protected_cliff
    (pool : List PoolEntry) (maxTemplates : Nat) (victim : PoolEntry)
    (hnonProt : (pool.filter (fun e => !e.pinned && !isProtectedCliff pool maxTemplates e)) ≠ [])
    (hsel : selectEvictionVictim pool maxTemplates = some victim) :
    isProtectedCliff pool maxTemplates victim = false := by
  unfold selectEvictionVictim at hsel
  dsimp only at hsel
  have hne_bool :
      (!(pool.filter (fun e => !e.pinned && !isProtectedCliff pool maxTemplates e)).isEmpty) = true := by
    cases h : (pool.filter (fun e => !e.pinned && !isProtectedCliff pool maxTemplates e)) with
    | nil => exact absurd h hnonProt
    | cons _ _ => rfl
  rw [hne_bool] at hsel
  simp only [↓reduceIte] at hsel
  have hmem := minByEviction_mem hsel
  rw [List.mem_filter] at hmem
  rcases hmem with ⟨_, hpred⟩
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hpred
  exact hpred.2

/-- **Positive theorem (`applyAnchorScoreAndTrim_preserves_pinned`)**:
When anchor IDs in `pool` are distinct, every pinned anchor remains in the pool
after `applyAnchorScoreAndTrim`. -/
theorem applyAnchorScoreAndTrim_preserves_pinned
    (pool : List PoolEntry) (maxTemplates targetId : Nat)
    (recommended : Bool) (priority : Nat)
    (hnodup : (pool.map (·.anchorId)).Nodup)
    (e : PoolEntry) (hmem : e ∈ pool) (hpinned : e.pinned = true) :
    ∃ e' ∈ applyAnchorScoreAndTrim pool maxTemplates targetId recommended priority,
      e'.anchorId = e.anchorId ∧ e'.pinned = true := by
  have hremove_pres :
      ∀ (xs : List PoolEntry) (vid : Nat),
        (xs.map (·.anchorId)).Nodup →
        ∀ x ∈ xs, x.anchorId ≠ vid →
          x ∈ removeFirst vid xs := by
    intro xs vid
    induction xs with
    | nil => intro _ _ hx; cases hx
    | cons hd tl ih =>
      intro hnd x hx hne
      unfold removeFirst
      rw [List.mem_cons] at hx
      by_cases heq : (hd.anchorId == vid) = true
      · simp only [heq, ↓reduceIte]
        have hhd_eq : hd.anchorId = vid := beq_iff_eq.mp heq
        rcases hx with rfl | htl
        · exact absurd hhd_eq hne
        · exact htl
      · have hfalse : (hd.anchorId == vid) = false := by
          cases h : (hd.anchorId == vid) <;> simp_all
        simp only [hfalse, Bool.false_eq_true, ↓reduceIte]
        rcases hx with rfl | htl
        · exact List.mem_cons_self
        · rw [List.map_cons, List.nodup_cons] at hnd
          exact List.mem_cons_of_mem hd (ih hnd.2 x htl hne)
  have hremove_nodup :
      ∀ (xs : List PoolEntry) (vid : Nat),
        (xs.map (·.anchorId)).Nodup →
        ((removeFirst vid xs).map (·.anchorId)).Nodup := by
    intro xs vid
    induction xs with
    | nil => intro _; exact List.nodup_nil
    | cons hd tl ih =>
      intro hnd
      rw [List.map_cons, List.nodup_cons] at hnd
      unfold removeFirst
      by_cases heq : (hd.anchorId == vid) = true
      · simp only [heq, ↓reduceIte]
        exact hnd.2
      · have hfalse : (hd.anchorId == vid) = false := by
          cases h : (hd.anchorId == vid) <;> simp_all
        simp only [hfalse, Bool.false_eq_true, ↓reduceIte, List.map_cons, List.nodup_cons]
        refine ⟨?_, ih hnd.2⟩
        intro hin
        rw [List.mem_map] at hin
        rcases hin with ⟨y, hymem, hyid⟩
        have hsub : ∀ (l : List PoolEntry) (z : PoolEntry), z ∈ removeFirst vid l → z ∈ l := by
          intro l
          induction l with
          | nil => intro _ hz; cases hz
          | cons a b ihb =>
            intro z hz
            unfold removeFirst at hz
            by_cases ha : (a.anchorId == vid) = true
            · simp only [ha, ↓reduceIte] at hz
              exact List.mem_cons_of_mem a hz
            · have haf : (a.anchorId == vid) = false := by
                cases h : (a.anchorId == vid) <;> simp_all
              simp only [haf, Bool.false_eq_true, ↓reduceIte, List.mem_cons] at hz
              rcases hz with rfl | hz'
              · exact List.mem_cons_self
              · exact List.mem_cons_of_mem a (ihb z hz')
        exact hnd.1 (List.mem_map.mpr ⟨y, hsub tl y hymem, hyid⟩)
  have huniq :
      ∀ (xs : List PoolEntry) (a b : PoolEntry),
        (xs.map (·.anchorId)).Nodup →
        a ∈ xs → b ∈ xs → a.anchorId = b.anchorId → a = b := by
    intro xs
    induction xs with
    | nil => intro _ _ _ ha; cases ha
    | cons hd tl iht =>
      intro a b hnd ha hb heq
      rw [List.map_cons, List.nodup_cons] at hnd
      rw [List.mem_cons] at ha hb
      rcases ha with rfl | hat <;> rcases hb with rfl | hbt
      · rfl
      · exfalso
        exact hnd.1 (List.mem_map.mpr ⟨b, hbt, heq.symm⟩)
      · exfalso
        exact hnd.1 (List.mem_map.mpr ⟨a, hat, heq⟩)
      · exact iht a b hnd.2 hat hbt heq
  have htrim_pres :
      ∀ (fuel : Nat) (xs : List PoolEntry),
        (xs.map (·.anchorId)).Nodup →
        ∀ x ∈ xs, x.pinned = true →
          x ∈ trimToCapacity fuel xs maxTemplates := by
    intro fuel
    induction fuel with
    | zero =>
      intro xs _ x hx _
      exact hx
    | succ f ih =>
      intro xs hnd x hx hxp
      unfold trimToCapacity
      by_cases hle : xs.length ≤ maxTemplates
      · simp [hle, hx]
      · simp only [hle, ↓reduceIte]
        cases hv : selectEvictionVictim xs maxTemplates with
        | none => exact hx
        | some victim =>
          dsimp only
          have hv_mem := selectEvictionVictim_mem hv
          have hne : x.anchorId ≠ victim.anchorId := by
            intro heq
            have hsame := huniq xs x victim hnd hx hv_mem.1 heq
            rw [hsame] at hxp
            rw [hv_mem.2] at hxp
            cases hxp
          exact ih (removeFirst victim.anchorId xs) (hremove_nodup xs victim.anchorId hnd)
            x (hremove_pres xs victim.anchorId hnd x hx hne) hxp
  have hupd_ids :
      ∀ (xs : List PoolEntry),
        (updateAnchorScore xs targetId recommended priority).map (·.anchorId) =
          xs.map (·.anchorId) := by
    intro xs
    induction xs with
    | nil => rfl
    | cons hd tl ih =>
      change ((if hd.anchorId == targetId then
          { hd with recommendedAnchor := recommended, anchorPriority := priority } else hd).anchorId ::
          (updateAnchorScore tl targetId recommended priority).map (·.anchorId)) =
        hd.anchorId :: tl.map (·.anchorId)
      rw [ih]
      by_cases heq : (hd.anchorId == targetId) = true
      · simp [heq]
      · have hf : (hd.anchorId == targetId) = false := by
          cases h : (hd.anchorId == targetId) <;> simp_all
        simp [hf]
  let e' : PoolEntry :=
    if e.anchorId == targetId then
      { e with recommendedAnchor := recommended, anchorPriority := priority }
    else
      e
  have he'_mem : e' ∈ updateAnchorScore pool targetId recommended priority :=
    List.mem_map.mpr ⟨e, hmem, rfl⟩
  have he'_id : e'.anchorId = e.anchorId := by
    dsimp only [e']
    split <;> rfl
  have he'_pin : e'.pinned = true := by
    dsimp only [e']
    split <;> exact hpinned
  refine ⟨e', ?_, he'_id, he'_pin⟩
  unfold applyAnchorScoreAndTrim
  exact htrim_pres (updateAnchorScore pool targetId recommended priority).length
    (updateAnchorScore pool targetId recommended priority)
    (by rw [hupd_ids pool]; exact hnodup)
    e' he'_mem he'_pin

/-! ## Action-conditioned choice guidance (`action_prior_micros` & `"best-first"`) -/

/-- One frontier branch candidate scored for guidance-primary `"best-first"`
ordering with action-conditioned `actionPriorMicros`. -/
structure GuidedChoice where
  /-- Deterministic canonical tie-breaker identifier (e.g., branch path ordinal). -/
  choiceId : Nat
  /-- Base guided score in millionths (PUCT + margin urgency + novelty - dedup). -/
  baseScoreMicros : Int
  /-- Action-conditioned choice prior in millionths from `suggested_choices` or
  `score_choices`. -/
  actionPriorMicros : Nat
  /-- Combined `HotForkAnchorScore` priority for secondary tie-breaking. -/
  anchorPriority : Nat
  deriving DecidableEq, Repr, BEq

/-- Total guided score combining base score with action-conditioned prior. -/
def GuidedChoice.totalScoreMicros (c : GuidedChoice) : Int :=
  c.baseScoreMicros + (c.actionPriorMicros : Int)

/-- Guidance-primary `"best-first"` strict comparator: higher `totalScoreMicros`
first, then higher `anchorPriority`, then smaller `choiceId`. -/
def bestFirstLt (a b : GuidedChoice) : Bool :=
  let ta := a.totalScoreMicros
  let tb := b.totalScoreMicros
  if ta != tb then
    decide (tb < ta)
  else if a.anchorPriority != b.anchorPriority then
    decide (b.anchorPriority < a.anchorPriority)
  else
    decide (a.choiceId < b.choiceId)

/-- Deterministic insertion into a `"best-first"` sorted candidate list. -/
def insertBestFirst (x : GuidedChoice) : List GuidedChoice → List GuidedChoice
  | [] => [x]
  | y :: ys =>
    if bestFirstLt x y then
      x :: y :: ys
    else
      y :: insertBestFirst x ys

/-- Deterministic `"best-first"` ranking of candidate choices. -/
def rankBestFirst : List GuidedChoice → List GuidedChoice
  | [] => []
  | x :: xs => insertBestFirst x (rankBestFirst xs)

/-- Higher `actionPriorMicros` strictly outranks lower `actionPriorMicros`
when `baseScoreMicros` is equal. -/
theorem bestFirst_ranks_higher_action_prior_first (a b : GuidedChoice)
    (hbase : a.baseScoreMicros = b.baseScoreMicros)
    (hprior : b.actionPriorMicros < a.actionPriorMicros) :
    bestFirstLt a b = true ∧ bestFirstLt b a = false := by
  unfold bestFirstLt GuidedChoice.totalScoreMicros
  have hlt : b.baseScoreMicros + (b.actionPriorMicros : Int) <
      a.baseScoreMicros + (a.actionPriorMicros : Int) := by
    omega
  have hne1 : ((a.baseScoreMicros + (a.actionPriorMicros : Int)) !=
      (b.baseScoreMicros + (b.actionPriorMicros : Int))) = true := by
    simp only [bne_iff_ne]
    omega
  have hne2 : ((b.baseScoreMicros + (b.actionPriorMicros : Int)) !=
      (a.baseScoreMicros + (a.actionPriorMicros : Int))) = true := by
    simp only [bne_iff_ne]
    omega
  simp only [hne1, hne2, ↓reduceIte, decide_eq_true_eq, decide_eq_false_iff_not]
  omega

/-- Equal `totalScoreMicros` and equal `anchorPriority` break ties
deterministically by ascending `choiceId`. -/
theorem bestFirst_deterministic_tie_break (a b : GuidedChoice)
    (htotal : a.totalScoreMicros = b.totalScoreMicros)
    (hanchor : a.anchorPriority = b.anchorPriority) :
    bestFirstLt a b = true ↔ a.choiceId < b.choiceId := by
  unfold bestFirstLt
  simp [htotal, hanchor]

/-- `bestFirstLt` is irreflexive. -/
theorem bestFirstLt_irrefl (a : GuidedChoice) : bestFirstLt a a = false := by
  unfold bestFirstLt
  simp

/-- `bestFirstLt` is asymmetric. -/
theorem bestFirstLt_asymm (a b : GuidedChoice) (h : bestFirstLt a b = true) :
    bestFirstLt b a = false := by
  unfold bestFirstLt at h ⊢
  by_cases ht : a.totalScoreMicros = b.totalScoreMicros
  · simp only [ht, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at h ⊢
    by_cases ha : a.anchorPriority = b.anchorPriority
    · simp only [ha, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
        decide_eq_true_eq, decide_eq_false_iff_not] at h ⊢
      omega
    · have hne1 : (a.anchorPriority != b.anchorPriority) = true := by
        simp [bne_iff_ne, ha]
      have hne2 : (b.anchorPriority != a.anchorPriority) = true := by
        simp [bne_iff_ne, Ne.symm ha]
      simp only [hne1, hne2, ↓reduceIte, decide_eq_true_eq, decide_eq_false_iff_not] at h ⊢
      omega
  · have hne1 : (a.totalScoreMicros != b.totalScoreMicros) = true := by
      simp [bne_iff_ne, ht]
    have hne2 : (b.totalScoreMicros != a.totalScoreMicros) = true := by
      simp [bne_iff_ne, Ne.symm ht]
    simp only [hne1, hne2, ↓reduceIte, decide_eq_true_eq, decide_eq_false_iff_not] at h ⊢
    omega

/-- `bestFirstLt` is transitive. -/
theorem bestFirstLt_trans (a b c : GuidedChoice)
    (hab : bestFirstLt a b = true) (hbc : bestFirstLt b c = true) :
    bestFirstLt a c = true := by
  unfold bestFirstLt at hab hbc ⊢
  by_cases h1 : a.totalScoreMicros = b.totalScoreMicros
  · simp only [h1, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at hab
    by_cases h2 : b.totalScoreMicros = c.totalScoreMicros
    · simp only [h2, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at hbc
      have h13 : a.totalScoreMicros = c.totalScoreMicros := h1.trans h2
      simp only [h13, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
      by_cases ha1 : a.anchorPriority = b.anchorPriority
      · simp only [ha1, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at hab
        by_cases ha2 : b.anchorPriority = c.anchorPriority
        · simp only [ha2, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
            decide_eq_true_eq] at hab hbc
          have ha13 : a.anchorPriority = c.anchorPriority := ha1.trans ha2
          simp only [ha13, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, decide_eq_true_eq]
          omega
        · have hne2 : (b.anchorPriority != c.anchorPriority) = true := by simp [bne_iff_ne, ha2]
          have hne3 : (a.anchorPriority != c.anchorPriority) = true := by
            simp [bne_iff_ne, ha1, ha2]
          simp only [hne2, ↓reduceIte, decide_eq_true_eq] at hbc
          simp only [hne3, ↓reduceIte, decide_eq_true_eq]
          omega
      · have hne1 : (a.anchorPriority != b.anchorPriority) = true := by simp [bne_iff_ne, ha1]
        simp only [hne1, ↓reduceIte, decide_eq_true_eq] at hab
        by_cases ha2 : b.anchorPriority = c.anchorPriority
        · have hne3 : (a.anchorPriority != c.anchorPriority) = true := by
            simp [bne_iff_ne]; omega
          simp only [hne3, ↓reduceIte, decide_eq_true_eq]
          omega
        · have hne2 : (b.anchorPriority != c.anchorPriority) = true := by simp [bne_iff_ne, ha2]
          simp only [hne2, ↓reduceIte, decide_eq_true_eq] at hbc
          have hne3 : (a.anchorPriority != c.anchorPriority) = true := by
            simp [bne_iff_ne]; omega
          simp only [hne3, ↓reduceIte, decide_eq_true_eq]
          omega
    · have hne2 : (b.totalScoreMicros != c.totalScoreMicros) = true := by simp [bne_iff_ne, h2]
      simp only [hne2, ↓reduceIte, decide_eq_true_eq] at hbc
      have hne3 : (a.totalScoreMicros != c.totalScoreMicros) = true := by
        simp [bne_iff_ne, h1, h2]
      simp only [hne3, ↓reduceIte, decide_eq_true_eq]
      omega
  · have hne1 : (a.totalScoreMicros != b.totalScoreMicros) = true := by simp [bne_iff_ne, h1]
    simp only [hne1, ↓reduceIte, decide_eq_true_eq] at hab
    by_cases h2 : b.totalScoreMicros = c.totalScoreMicros
    · have hne3 : (a.totalScoreMicros != c.totalScoreMicros) = true := by
        simp [bne_iff_ne]; omega
      simp only [hne3, ↓reduceIte, decide_eq_true_eq]
      omega
    · have hne2 : (b.totalScoreMicros != c.totalScoreMicros) = true := by simp [bne_iff_ne, h2]
      simp only [hne2, ↓reduceIte, decide_eq_true_eq] at hbc
      have hne3 : (a.totalScoreMicros != c.totalScoreMicros) = true := by
        simp [bne_iff_ne]; omega
      simp only [hne3, ↓reduceIte, decide_eq_true_eq]
      omega

/-- Ranking preserves candidate count. -/
theorem rankBestFirst_length (xs : List GuidedChoice) :
    (rankBestFirst xs).length = xs.length := by
  have hins : ∀ x ys, (insertBestFirst x ys).length = ys.length + 1 := by
    intro x ys
    induction ys with
    | nil => rfl
    | cons y rest ih =>
      unfold insertBestFirst
      split <;> simp [ih]
  induction xs with
  | nil => rfl
  | cons x rest ih =>
    simp [rankBestFirst, hins, ih]

/-- Pairwise non-inversion predicate for `"best-first"` sortedness. -/
def BestFirstSorted (xs : List GuidedChoice) : Prop :=
  xs.Pairwise (fun a b => bestFirstLt b a = false)

private theorem bestFirstLt_neg_trans (a b c : GuidedChoice)
    (h1 : bestFirstLt b a = false) (h2 : bestFirstLt c b = false) :
    bestFirstLt c a = false := by
  cases hca : bestFirstLt c a with
  | false => rfl
  | true =>
    by_cases hbc : bestFirstLt b c = true
    · have hab := bestFirstLt_trans b c a hbc hca
      rw [hab] at h1
      cases h1
    · unfold bestFirstLt at h1 h2 hca hbc
      by_cases ht1 : b.totalScoreMicros = c.totalScoreMicros
      · simp only [ht1, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at h2 hbc
        by_cases ha1 : b.anchorPriority = c.anchorPriority
        · simp only [ha1, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
            decide_eq_false_iff_not, decide_eq_true_eq] at h2 hbc
          have hid : b.choiceId = c.choiceId := by omega
          rw [← ht1, ← ha1, ← hid] at hca
          rw [hca] at h1
          cases h1
        · have hne1 : (b.anchorPriority != c.anchorPriority) = true := by simp [bne_iff_ne, ha1]
          have hne2 : (c.anchorPriority != b.anchorPriority) = true := by
            simp [bne_iff_ne, Ne.symm ha1]
          simp only [hne1, decide_eq_true_eq, ↓reduceIte] at hbc
          simp only [hne2, decide_eq_false_iff_not, ↓reduceIte] at h2
          omega
      · have hne1 : (b.totalScoreMicros != c.totalScoreMicros) = true := by simp [bne_iff_ne, ht1]
        have hne2 : (c.totalScoreMicros != b.totalScoreMicros) = true := by
          simp [bne_iff_ne, Ne.symm ht1]
        simp only [hne1, decide_eq_true_eq, ↓reduceIte] at hbc
        simp only [hne2, decide_eq_false_iff_not, ↓reduceIte] at h2
        omega

private theorem insertBestFirst_sorted (x : GuidedChoice) :
    ∀ {ys : List GuidedChoice}, BestFirstSorted ys → BestFirstSorted (insertBestFirst x ys)
  | [], _ => List.pairwise_singleton _ _
  | y :: ys, hsorted => by
    unfold insertBestFirst
    rw [BestFirstSorted, List.pairwise_cons] at hsorted
    rcases hsorted with ⟨hy_all, hys_sorted⟩
    by_cases hxy : bestFirstLt x y = true
    · simp only [hxy, ↓reduceIte, BestFirstSorted, List.pairwise_cons]
      refine ⟨?_, hy_all, hys_sorted⟩
      intro z hz
      rw [List.mem_cons] at hz
      rcases hz with hzy | hmem
      · rw [hzy]; exact bestFirstLt_asymm x y hxy
      · exact bestFirstLt_neg_trans x y z (bestFirstLt_asymm x y hxy) (hy_all z hmem)
    · have hxy_false : bestFirstLt x y = false := by
        cases h : bestFirstLt x y <;> simp_all
      simp only [hxy_false, Bool.false_eq_true, ↓reduceIte, BestFirstSorted, List.pairwise_cons]
      refine ⟨?_, insertBestFirst_sorted x hys_sorted⟩
      intro z hz
      have hmem_ins : ∀ w l, z ∈ insertBestFirst w l → z = w ∨ z ∈ l := by
        intro w l
        induction l with
        | nil =>
          intro h; simp only [insertBestFirst, List.mem_singleton] at h; exact Or.inl h
        | cons a b ihb =>
          intro h
          unfold insertBestFirst at h
          split at h
          · rw [List.mem_cons] at h
            rcases h with rfl | h'
            · exact Or.inl rfl
            · exact Or.inr h'
          · rw [List.mem_cons] at h
            rcases h with rfl | h'
            · exact Or.inr List.mem_cons_self
            · rcases ihb h' with rfl | hb
              · exact Or.inl rfl
              · exact Or.inr (List.mem_cons_of_mem a hb)
      rcases hmem_ins x ys hz with rfl | hmem
      · exact hxy_false
      · exact hy_all z hmem

/-- **Positive theorem (`rankBestFirst_sorted`)**:
`rankBestFirst` deterministically produces a `"best-first"` sorted list where
no later candidate strictly outranks an earlier candidate. -/
theorem rankBestFirst_sorted (xs : List GuidedChoice) :
    BestFirstSorted (rankBestFirst xs) := by
  induction xs with
  | nil => exact List.Pairwise.nil
  | cons x rest ih => exact insertBestFirst_sorted x ih

end Crucible.Workload.HotForkGuidancePool
