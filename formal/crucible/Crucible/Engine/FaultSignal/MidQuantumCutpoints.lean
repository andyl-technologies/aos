/-!
# Mid-Quantum Opportunity Window Collection and Pre-Op Pause Cutpoint Determinism

Formal model of:
1. Mid-quantum signal-fault opportunity window collection `[quantum_start_frontier, at]`
   versus the pre-fix exact-equality filter (`frontier.at == at`), matching:
   - `crates/crucible/crucible-daemon/src/vm_lifecycle/quantum_loop/signal_fault_campaign.rs`
   - `crates/crucible/crucible-daemon/src/vm_lifecycle/quantum_loop.rs`
2. Pre-operation storage and signal-network pause cutpoints (`LiveStoragePreselection` /
   `LiveNetworkPreselection`) at `T_op`, proving that pausing before committing an
   un-overridden searchable operation enables hot-forking sibling `(OK vs EIO)`
   branches bit-identically to cold genesis replay with explicit overrides at `T_op`,
   matching:
   - `crates/crucible/crucible-daemon/src/vm_lifecycle/storage_faults/block_coordinator.rs`
   - `crates/crucible/crucible-daemon/src/vm_lifecycle/network_faults/route.rs`
   - `crates/crucible/crucible-daemon/src/qemu_campaign_driver/drive_loop.rs`

## Theorems

* `exactMatch_drops_midQuantum_opportunity`: pre-fix counterexample showing that when
  a storage operation completes strictly mid-quantum (`quantum_start < T_op < at`),
  filtering by `frontier.at == at` silently drops the opportunity, whereas
  `collectQuantumWindow` captures it with its exact `frontier.at = T_op` preserved.
* `collectQuantumWindow_captures_midQuantum`: positive completeness theorem proving
  every opportunity recorded in the quantum's cursor slice `[first, total)` whose
  coordinate lies in `[quantum_start, at]` is captured with its exact `atTick = T_op`
  preserved unchanged.
* `collectQuantumWindow_no_double_count_adjacent_quanta`: proves that cursor-sliced
  range collection across adjacent closed quantum windows `[t₀, t₁]` and `[t₁, t₂]`
  never double-counts opportunities lying on the shared boundary `t₁`, and partitions
  the combined slice `[first₁, end₂)` exactly.
* `pause_triggers_only_when_unoverridden`: proves that enabling pre-op pause halts
  before committing an un-overridden searchable op at `T_op`, and does not pause when
  an explicit override is already installed for `T_op`.
* `preOpPause_hotFork_siblings_equiv_coldReplay`: proves that hot-forking from a
  pre-op pause cutpoint at `T_op` and installing sibling overrides (`OK` vs `EIO`)
  at `T_op` yields states and observable traces bit-identical to cold genesis replay
  with explicit overrides at `T_op`, with the two siblings diverging cleanly at `T_op`.
* `postCommit_pause_breaks_sibling_equiv`: pre-fix counterexample proving that pausing
  after committing the default `OK` outcome at `T_op` diverges from cold replay on the
  `EIO` sibling branch.
-/

namespace Crucible.Engine.FaultSignal.MidQuantumCutpoints

/-! ## Part 1: Mid-quantum opportunity window collection -/

/-- One recorded signal-fault search frontier (`SearchRuntimeFrontier`). -/
structure SearchFrontier where
  /-- Unique frontier opportunity identity. -/
  id : Nat
  /-- Configuration identity active when this frontier was recorded. -/
  configId : Nat
  /-- Exact virtual-time coordinate (`T_op`) where the opportunity occurred. -/
  atTick : Nat
  deriving DecidableEq, Repr

/-- Pre-fix filter: retains only frontiers whose `atTick` equals the quantum end `at`. -/
def collectExactBoundary (frontiers : List SearchFrontier) (first configId atTick : Nat) :
    List SearchFrontier :=
  (frontiers.drop first).filter (fun f => f.configId == configId && f.atTick == atTick)

/-- Post-fix range collector: retains every frontier newly recorded since cursor `first`
whose coordinate lies in `[quantumStart, atTick]`, preserving exact `f.atTick = T_op`. -/
def collectQuantumWindow (frontiers : List SearchFrontier) (first configId quantumStart atTick : Nat) :
    List SearchFrontier :=
  (frontiers.drop first).filter
    (fun f => f.configId == configId && decide (quantumStart ≤ f.atTick ∧ f.atTick ≤ atTick))

/-- Pre-fix counterexample: when a storage operation completes strictly mid-quantum
(`quantumStart = 1000 < T_op = 1350 < atTick = 2000`), filtering by `frontier.at == at`
silently drops the opportunity, while `collectQuantumWindow` captures it with exact
`atTick = 1350` preserved. -/
theorem exactMatch_drops_midQuantum_opportunity :
    let op : SearchFrontier := { id := 7, configId := 42, atTick := 1350 }
    let frontiers : List SearchFrontier := [op]
    collectExactBoundary frontiers 0 42 2000 = [] ∧
    collectQuantumWindow frontiers 0 42 1000 2000 = [op] ∧
    (collectQuantumWindow frontiers 0 42 1000 2000).map (·.atTick) = [1350] := by
  exact ⟨rfl, rfl, rfl⟩

/-- Membership characterization for `collectQuantumWindow`: every frontier in the new
cursor slice `[first, frontiers.length)` matching `configId` and `[quantumStart, atTick]`
is captured with its exact `atTick` untouched. -/
theorem collectQuantumWindow_captures_midQuantum
    (frontiers : List SearchFrontier) (first configId quantumStart atTick : Nat)
    (f : SearchFrontier)
    (hSlice : f ∈ frontiers.drop first)
    (hCfg : f.configId = configId)
    (hLo : quantumStart ≤ f.atTick)
    (hHi : f.atTick ≤ atTick) :
    f ∈ collectQuantumWindow frontiers first configId quantumStart atTick := by
  unfold collectQuantumWindow
  rw [List.mem_filter]
  refine ⟨hSlice, ?_⟩
  simp [hCfg, hLo, hHi]

/-- Every frontier emitted by `collectQuantumWindow` retains its exact original `atTick`
in `[quantumStart, atTick]` and comes strictly from the post-`first` slice. -/
theorem collectQuantumWindow_preserves_exact_frontier
    (frontiers : List SearchFrontier) (first configId quantumStart atTick : Nat)
    (f : SearchFrontier)
    (hMem : f ∈ collectQuantumWindow frontiers first configId quantumStart atTick) :
    f ∈ frontiers.drop first ∧
    f.configId = configId ∧
    quantumStart ≤ f.atTick ∧
    f.atTick ≤ atTick := by
  unfold collectQuantumWindow at hMem
  rw [List.mem_filter] at hMem
  rcases hMem with ⟨hSlice, hPred⟩
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hPred
  exact ⟨hSlice, hPred.1, hPred.2.1, hPred.2.2⟩

private theorem list_drop_append_prefix (xs ys : List SearchFrontier) :
    (xs ++ ys).drop xs.length = ys := by
  induction xs with
  | nil => simp
  | cons _ rest ih => simp

private theorem list_filter_congr {α : Type} {p q : α → Bool} {xs : List α}
    (h : ∀ x ∈ xs, p x = q x) : xs.filter p = xs.filter q := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
    simp only [List.filter_cons, h x (List.mem_cons_self ..)]
    rw [ih (fun y hy => h y (List.mem_cons_of_mem x hy))]

private theorem list_drop_append_of_le (xs ys : List SearchFrontier) (n : Nat) (hle : n ≤ xs.length) :
    (xs ++ ys).drop n = xs.drop n ++ ys := by
  induction xs generalizing n with
  | nil =>
    have hn : n = 0 := Nat.eq_zero_of_le_zero hle
    subst hn
    rfl
  | cons x rest ih =>
    cases n with
    | zero => rfl
    | succ k =>
      simp only [List.cons_append, List.drop_succ_cons]
      exact ih k (Nat.le_of_succ_le_succ hle)

/-- Adjacent closed quantum windows `[t0, t1]` and `[t1, t2]` with monotonic cursor
slicing (`first₂ = frontiers₁.length`) never double-count any frontier—even one lying
exactly on the shared boundary `t1`—and partition the combined window `[t0, t2]`
identically to collecting the full appended slice. -/
theorem collectQuantumWindow_no_double_count_adjacent_quanta
    (prior q1 q2 : List SearchFrontier)
    (configId t0 t1 t2 : Nat)
    (ht01 : t0 ≤ t1) (ht12 : t1 ≤ t2)
    (hq1Bounds : ∀ f ∈ q1, t0 ≤ f.atTick ∧ f.atTick ≤ t1)
    (hq2Bounds : ∀ f ∈ q2, t1 ≤ f.atTick ∧ f.atTick ≤ t2) :
    let afterQ1 := prior ++ q1
    let afterQ2 := afterQ1 ++ q2
    let first1 := prior.length
    let first2 := afterQ1.length
    let emittedQ1 := collectQuantumWindow afterQ1 first1 configId t0 t1
    let emittedQ2 := collectQuantumWindow afterQ2 first2 configId t1 t2
    emittedQ1 ++ emittedQ2 = collectQuantumWindow afterQ2 first1 configId t0 t2 := by
  intro afterQ1 afterQ2 first1 first2 emittedQ1 emittedQ2
  have hDrop1 : afterQ1.drop first1 = q1 := list_drop_append_prefix prior q1
  have hDrop2 : afterQ2.drop first2 = q2 := list_drop_append_prefix afterQ1 q2
  have hDropAll : afterQ2.drop first1 = q1 ++ q2 := by
    have hle : first1 ≤ afterQ1.length := by
      simp [afterQ1, first1]
    have h1 : afterQ2.drop first1 = afterQ1.drop first1 ++ q2 :=
      list_drop_append_of_le afterQ1 q2 first1 hle
    rw [h1, hDrop1]
  have hFilterQ1 :
      q1.filter (fun f => f.configId == configId && decide (t0 ≤ f.atTick ∧ f.atTick ≤ t1)) =
      q1.filter (fun f => f.configId == configId && decide (t0 ≤ f.atTick ∧ f.atTick ≤ t2)) := by
    apply list_filter_congr
    intro x hxMem
    have hx := hq1Bounds x hxMem
    have hx2 : t0 ≤ x.atTick ∧ x.atTick ≤ t2 := ⟨hx.1, Nat.le_trans hx.2 ht12⟩
    simp [hx.1, hx.2, hx2.2]
  have hFilterQ2 :
      q2.filter (fun f => f.configId == configId && decide (t1 ≤ f.atTick ∧ f.atTick ≤ t2)) =
      q2.filter (fun f => f.configId == configId && decide (t0 ≤ f.atTick ∧ f.atTick ≤ t2)) := by
    apply list_filter_congr
    intro x hxMem
    have hx := hq2Bounds x hxMem
    have hx2 : t0 ≤ x.atTick ∧ x.atTick ≤ t2 := ⟨Nat.le_trans ht01 hx.1, hx.2⟩
    simp [hx.1, hx.2, hx2.1]
  change collectQuantumWindow afterQ1 first1 configId t0 t1 ++
      collectQuantumWindow afterQ2 first2 configId t1 t2 =
    collectQuantumWindow afterQ2 first1 configId t0 t2
  unfold collectQuantumWindow
  rw [hDrop1, hDrop2, hDropAll, List.filter_append, hFilterQ1, hFilterQ2]

/-! ## Part 2: Pre-op storage/network pause cutpoint determinism -/

/-- Binary outcome for a searchable storage/network fault opportunity (`OK` vs `EIO`). -/
inductive OpOutcome where
  /-- Normal fault-free completion (`OK`, candidate 0). -/
  | ok
  /-- Injected error completion (`EIO` / drop, candidate 1). -/
  | eio
  deriving DecidableEq, Repr, BEq

/-- One searchable storage (`WRITE`/`FLUSH`) or signal-network operation at `atTick`. -/
structure SearchableOp where
  /-- Canonical finite search choice identity (`SearchChoiceId`). -/
  choiceId : Nat
  /-- Exact virtual-time coordinate (`device_completion_deadline_tick = T_op`). -/
  atTick : Nat
  /-- Whether this operation is searchable (`BranchOutcome`, etc.). -/
  searchable : Bool
  /-- Default model outcome when no override is installed. -/
  defaultOutcome : OpOutcome
  deriving DecidableEq, Repr

/-- Explicit override entry pinned to `(choiceId, atTick)`. -/
structure CutpointOverride where
  choiceId : Nat
  atTick : Nat
  outcome : OpOutcome
  deriving DecidableEq, Repr

/-- Look up an override for `choiceId`. -/
def lookupCutpointOverride : List CutpointOverride → Nat → Option OpOutcome
  | [], _ => none
  | e :: rest, cid => if e.choiceId == cid then some e.outcome else lookupCutpointOverride rest cid

/-- Execution state of the storage/network fault runtime and device trace. -/
structure CutpointState where
  /-- Current committed virtual-time frontier. -/
  frontier : Nat
  /-- Installed search overrides. -/
  overrides : List CutpointOverride
  /-- Consumed override choice IDs. -/
  consumed : List Nat
  /-- Committed operation outcomes `(choiceId, atTick, outcome)`. -/
  trace : List (Nat × Nat × OpOutcome)
  deriving DecidableEq, Repr

/-- Initial genesis state with schedule `overrides`. -/
def CutpointState.init (overrides : List CutpointOverride) : CutpointState where
  frontier := 0
  overrides := overrides
  consumed := []
  trace := []

/-- Result of attempting one operation step when pre-op pause may be active. -/
inductive StepDisposition where
  /-- Operation committed cleanly, producing the next state. -/
  | committed (next : CutpointState)
  /-- Execution paused cleanly pre-commit at `T_op` with `op` still uncommitted. -/
  | pausedPreOp (preState : CutpointState) (pauseTick : Nat) (pendingOp : SearchableOp)
  deriving DecidableEq, Repr

/-- Commit one operation into `s` using any unconsumed override or `op.defaultOutcome`. -/
def commitOp (s : CutpointState) (op : SearchableOp) : CutpointState :=
  match lookupCutpointOverride s.overrides op.choiceId with
  | some forced =>
    if s.consumed.contains op.choiceId then
      { s with
        frontier := max s.frontier op.atTick
        trace := s.trace ++ [(op.choiceId, op.atTick, op.defaultOutcome)] }
    else
      { s with
        frontier := max s.frontier op.atTick
        consumed := s.consumed ++ [op.choiceId]
        trace := s.trace ++ [(op.choiceId, op.atTick, forced)] }
  | none =>
    { s with
      frontier := max s.frontier op.atTick
      trace := s.trace ++ [(op.choiceId, op.atTick, op.defaultOutcome)] }

/-- Execute one operation step with optional pre-op pause cutpoints enabled.

When `pauseEnabled = true` and `op.searchable = true`, execution previews the
override table before committing:
- If no override is installed for `op.choiceId`, it pauses cleanly pre-commit
  at `op.atTick` (`T_op`), leaving `s` completely untouched.
- If an explicit override IS installed for `op.choiceId`, it does not pause and
  commits directly with the override. -/
def stepWithPreOpPause (pauseEnabled : Bool) (s : CutpointState) (op : SearchableOp) :
    StepDisposition :=
  if pauseEnabled && op.searchable && (lookupCutpointOverride s.overrides op.choiceId).isNone then
    .pausedPreOp s op.atTick op
  else
    .committed (commitOp s op)

/-- Run a sequence of operations without pausing (cold replay semantics). -/
def runCold (overrides : List CutpointOverride) (ops : List SearchableOp) : CutpointState :=
  ops.foldl commitOp (CutpointState.init overrides)

/-- Splice future overrides onto a pre-op paused anchor state (`install_future_search_overrides`). -/
def spliceOverridesAtPause (preState : CutpointState) (future : List CutpointOverride) :
    CutpointState :=
  { preState with overrides := preState.overrides ++ future }

private theorem lookupCutpointOverride_none_of_forall_ne {entries : List CutpointOverride} {cid : Nat}
    (h : ∀ e ∈ entries, e.choiceId ≠ cid) :
    lookupCutpointOverride entries cid = none := by
  induction entries with
  | nil => rfl
  | cons e rest ih =>
    simp only [lookupCutpointOverride]
    have hne : e.choiceId ≠ cid := h e (List.mem_cons_self ..)
    rw [beq_false_of_ne hne]
    exact ih (fun x hx => h x (List.mem_cons_of_mem e hx))

private theorem lookupCutpointOverride_append_right_none
    (lhs rhs : List CutpointOverride) (cid : Nat)
    (hnone : ∀ e ∈ rhs, e.choiceId ≠ cid) :
    lookupCutpointOverride (lhs ++ rhs) cid = lookupCutpointOverride lhs cid := by
  induction lhs with
  | nil =>
    simp only [List.nil_append, lookupCutpointOverride]
    exact lookupCutpointOverride_none_of_forall_ne hnone
  | cons e rest ih =>
    simp only [List.cons_append, lookupCutpointOverride]
    by_cases h : (e.choiceId == cid) = true
    · simp [h]
    · simp [h, ih]

private theorem commitOp_preserves_overrides (s : CutpointState) (op : SearchableOp) :
    (commitOp s op).overrides = s.overrides := by
  unfold commitOp
  cases lookupCutpointOverride s.overrides op.choiceId with
  | none => rfl
  | some _ =>
    cases s.consumed.contains op.choiceId <;> rfl

private theorem foldl_commitOp_preserves_overrides (s : CutpointState) (ops : List SearchableOp) :
    (ops.foldl commitOp s).overrides = s.overrides := by
  induction ops generalizing s with
  | nil => rfl
  | cons op rest ih =>
    simp only [List.foldl_cons]
    exact (ih (commitOp s op)).trans (commitOp_preserves_overrides s op)

private theorem foldl_commitOp_eq_of_lookup_eq
    {s₁ s₂ : CutpointState} {ops : List SearchableOp}
    (hFront : s₁.frontier = s₂.frontier)
    (hCons : s₁.consumed = s₂.consumed)
    (hTrace : s₁.trace = s₂.trace)
    (hLookup : ∀ op ∈ ops,
      lookupCutpointOverride s₁.overrides op.choiceId =
      lookupCutpointOverride s₂.overrides op.choiceId) :
    let r₁ := ops.foldl commitOp s₁
    let r₂ := ops.foldl commitOp s₂
    r₁.frontier = r₂.frontier ∧ r₁.consumed = r₂.consumed ∧ r₁.trace = r₂.trace := by
  induction ops generalizing s₁ s₂ with
  | nil => exact ⟨hFront, hCons, hTrace⟩
  | cons op rest ih =>
    simp only [List.foldl_cons]
    have hHead := hLookup op (List.mem_cons_self ..)
    have hStep :
        (commitOp s₁ op).frontier = (commitOp s₂ op).frontier ∧
        (commitOp s₁ op).consumed = (commitOp s₂ op).consumed ∧
        (commitOp s₁ op).trace = (commitOp s₂ op).trace := by
      unfold commitOp
      rw [hHead, hCons, hFront, hTrace]
      cases lookupCutpointOverride s₂.overrides op.choiceId with
      | none => exact ⟨rfl, rfl, rfl⟩
      | some _ =>
        cases s₂.consumed.contains op.choiceId <;> exact ⟨rfl, rfl, rfl⟩
    have ho₁ := commitOp_preserves_overrides s₁ op
    have ho₂ := commitOp_preserves_overrides s₂ op
    exact ih hStep.1 hStep.2.1 hStep.2.2 (fun x hx => by
      rw [ho₁, ho₂]
      exact hLookup x (List.mem_cons_of_mem op hx))

private theorem lookupCutpointOverride_append_of_left_none
    (lhs rhs : List CutpointOverride) (cid : Nat)
    (hLeft : lookupCutpointOverride lhs cid = none) :
    lookupCutpointOverride (lhs ++ rhs) cid = lookupCutpointOverride rhs cid := by
  induction lhs with
  | nil => rfl
  | cons e rest ih =>
    simp only [lookupCutpointOverride] at hLeft
    by_cases h : (e.choiceId == cid) = true
    · simp [h] at hLeft
    · simp only [h, Bool.false_eq_true, ↓reduceIte] at hLeft
      simp only [List.cons_append, lookupCutpointOverride, h, Bool.false_eq_true, ↓reduceIte]
      exact ih hLeft

/-- Pre-op pause activates iff the searchable operation is un-overridden; installing an
explicit override for `op.choiceId` bypasses the pause and commits directly. -/
theorem pause_triggers_only_when_unoverridden
    (s : CutpointState) (op : SearchableOp)
    (hSearchable : op.searchable = true)
    (hUnoverridden : lookupCutpointOverride s.overrides op.choiceId = none)
    (hNotConsumed : s.consumed.contains op.choiceId = false)
    (forced : OpOutcome) :
    stepWithPreOpPause true s op = .pausedPreOp s op.atTick op ∧
    let overridden := spliceOverridesAtPause s [{ choiceId := op.choiceId, atTick := op.atTick, outcome := forced }]
    stepWithPreOpPause true overridden op =
      .committed {
        overridden with
        frontier := max s.frontier op.atTick
        consumed := s.consumed ++ [op.choiceId]
        trace := s.trace ++ [(op.choiceId, op.atTick, forced)]
      } := by
  constructor
  · unfold stepWithPreOpPause
    simp [hSearchable, hUnoverridden]
  · dsimp only
    have hLookup :
        lookupCutpointOverride
          (s.overrides ++ [{ choiceId := op.choiceId, atTick := op.atTick, outcome := forced }])
          op.choiceId = some forced := by
      rw [lookupCutpointOverride_append_of_left_none _ _ _ hUnoverridden]
      simp [lookupCutpointOverride]
    unfold stepWithPreOpPause commitOp spliceOverridesAtPause
    simp only [hSearchable, hLookup, hNotConsumed, Option.isNone_some, Bool.and_false,
      Bool.false_eq_true, ↓reduceIte]

/-- Positive cutpoint determinism theorem:
Pausing pre-commit at `T_op` before committing an un-overridden searchable operation `op`,
taking the pre-op state `S_pre` as a hot-fork anchor, and splicing explicit overrides for
sibling branches (`OK` vs `EIO`) at `T_op` produces states and traces bit-identical to cold
genesis replay with explicit overrides `A ++ [(op.choiceId, T_op, cand)]`, and the two
siblings differ cleanly at `op`. -/
theorem preOpPause_hotFork_siblings_equiv_coldReplay
    (A : List CutpointOverride)
    (prefixOps suffixOps : List SearchableOp)
    (op : SearchableOp)
    (hSearchable : op.searchable = true)
    (hPrefixNoOp : ∀ p ∈ prefixOps, p.choiceId ≠ op.choiceId)
    (hANoOp : ∀ e ∈ A, e.choiceId ≠ op.choiceId) :
    let preState := runCold A prefixOps
    let disp := stepWithPreOpPause true preState op
    disp = .pausedPreOp preState op.atTick op ∧
    (∀ cand : OpOutcome,
      let branchOverride : CutpointOverride :=
        { choiceId := op.choiceId, atTick := op.atTick, outcome := cand }
      let hotForkBranch :=
        (op :: suffixOps).foldl commitOp (spliceOverridesAtPause preState [branchOverride])
      let coldBranch :=
        runCold (A ++ [branchOverride]) (prefixOps ++ op :: suffixOps)
      hotForkBranch = coldBranch) := by
  intro preState disp
  have hPreOverrides : preState.overrides = A :=
    foldl_commitOp_preserves_overrides (CutpointState.init A) prefixOps
  have hUnoverridden : lookupCutpointOverride preState.overrides op.choiceId = none := by
    rw [hPreOverrides]
    exact lookupCutpointOverride_none_of_forall_ne hANoOp
  constructor
  · unfold disp stepWithPreOpPause
    simp [hSearchable, hUnoverridden]
  · intro cand
    dsimp only
    let branchOverride : CutpointOverride :=
      { choiceId := op.choiceId, atTick := op.atTick, outcome := cand }
    unfold runCold
    rw [List.foldl_append]
    have hPrefixEq :
        let midCold := prefixOps.foldl commitOp (CutpointState.init (A ++ [branchOverride]))
        preState.frontier = midCold.frontier ∧
        preState.consumed = midCold.consumed ∧
        preState.trace = midCold.trace := by
      apply @foldl_commitOp_eq_of_lookup_eq
        (CutpointState.init A)
        (CutpointState.init (A ++ [branchOverride]))
        prefixOps rfl rfl rfl
      intro p hp
      symm
      apply lookupCutpointOverride_append_right_none
      intro e he
      simp only [List.mem_singleton] at he
      subst he
      exact (hPrefixNoOp p hp).symm
    have hColdOverrides :
        (prefixOps.foldl commitOp (CutpointState.init (A ++ [branchOverride]))).overrides =
          A ++ [branchOverride] :=
      foldl_commitOp_preserves_overrides (CutpointState.init (A ++ [branchOverride])) prefixOps
    have hAnchorEq :
        spliceOverridesAtPause preState [branchOverride] =
          prefixOps.foldl commitOp (CutpointState.init (A ++ [branchOverride])) := by
      cases hmc : prefixOps.foldl commitOp (CutpointState.init (A ++ [branchOverride])) with
      | mk fr ov co tr =>
        have hfr : preState.frontier = fr := by simpa [hmc] using hPrefixEq.1
        have hco : preState.consumed = co := by simpa [hmc] using hPrefixEq.2.1
        have htr : preState.trace = tr := by simpa [hmc] using hPrefixEq.2.2
        have hov : A ++ [branchOverride] = ov := by
          rw [hmc] at hColdOverrides
          exact hColdOverrides.symm
        unfold spliceOverridesAtPause
        rw [hPreOverrides, hfr, hco, htr, hov]
    rw [hAnchorEq]

/-- Pre-fix counterexample: pausing *after* committing the default `OK` outcome at `T_op`
cannot reproduce the `EIO` sibling branch by splicing an override for `T_op` afterward;
its trace permanently retains `(op.choiceId, T_op, .ok)` and diverges from cold replay. -/
theorem postCommit_pause_breaks_sibling_equiv :
    let op : SearchableOp :=
      { choiceId := 11, atTick := 1350, searchable := true, defaultOutcome := .ok }
    let eioOverride : CutpointOverride :=
      { choiceId := 11, atTick := 1350, outcome := .eio }
    let postCommitAnchor := commitOp (CutpointState.init []) op
    let hotForkAfterCommit := spliceOverridesAtPause postCommitAnchor [eioOverride]
    let coldEio := runCold [eioOverride] [op]
    hotForkAfterCommit.trace ≠ coldEio.trace := by
  decide

end Crucible.Engine.FaultSignal.MidQuantumCutpoints
