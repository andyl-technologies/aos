import Crucible.Engine.TemporalGraph.Minimization

/-!
# Causal delta-debugging minimization (`ddmin`) and trace-to-decision indexing

Formal model of Crucible's causal delta-debugging minimizer matching
`crates/crucible/crucible-engine/src/model/engine/por_minimization.rs` and
`crates/crucible/crucible-engine/src/model/reproduction.rs`.

Two core defects of the earlier minimizer are formalized as pre-fix
counterexamples and resolved by the positive specification:

1. **Trace-to-decision index-space mapping (`QuantumDecisionTraceIndex`)**:
   Formal oracles emit causal relevance hints in event-log `trace_seq` space,
   where a single `Schedule` decision can emit multiple trace events or
   interleave with non-decision events. Indexing `Schedule` decisions directly
   by raw `trace_seq` mis-slices or drops causal decisions
   (`rawTraceSeq_misindexes_schedule_decisions`). Mapping `trace_seq` through a
   well-formed monotonic `QuantumDecisionTraceIndex` resolves every in-span
   causal event to its exact owning `Schedule` decision index
   (`traceIndex_maps_event_to_owning_decision`).
2. **Deterministic Zeller `ddmin` over all controllable decisions**:
   Restricting minimization to the suffix after the latest campaign branch fails
   to shrink earlier irrelevant controllable branches
   (`suffixOnly_fails_to_shrink_earlier_branches`). Running deterministic Zeller
   `ddmin` (`n = 2`, subset and complement splitting, granularity doubling up to
   the controllable decision count) over *all* controllable decisions preserves
   determinism, the target failure predicate, uncontrollable replay records,
   bounded schedule length, and exact 1-minimality.

## Theorems

* `rawTraceSeq_misindexes_schedule_decisions`: pre-fix counterexample showing
  raw `trace_seq` indexing selects the wrong decision or falls out of bounds.
* `traceIndex_maps_event_to_owning_decision`: well-formed monotonic
  `QuantumDecisionTraceIndex` maps every event in a decision span to that exact
  owning `Schedule` decision index.
* `suffixOnly_fails_to_shrink_earlier_branches`: pre-fix counterexample showing
  suffix-only minimization fails to shrink irrelevant earlier controllable
  branches.
* `ddmin_deterministic`: deterministic `ddmin` produces identical minimized
  schedules for identical inputs and extensionally equal failure predicates.
* `ddmin_preserves_failure`: if `fails sched = true`, then
  `fails (ddmin fails sched) = true`.
* `ddmin_one_minimal`: removing any single remaining controllable decision from
  `ddmin fails sched` causes `fails` to return `false`.
* `ddmin_bounded_length`: `(ddmin fails sched).length ≤ sched.length`.
* `ddmin_preserves_uncontrollable`: `ddmin` preserves the exact ordered
  subsequence of uncontrollable decisions.
-/

namespace Crucible.Engine.Minimization.CausalDdmin

open Crucible.Engine.TemporalGraph.Minimization

/-! ## Part 1: `QuantumDecisionTraceIndex` -/

/-- Half-open event-log `trace_seq` interval `[traceSeqStart, traceSeqEnd)`
emitted during execution of schedule decision `decisionIdx`. -/
structure DecisionSpan where
  /-- Zero-based index into the `Schedule` decision list. -/
  decisionIdx : Nat
  /-- Inclusive first event-log `trace_seq` owned by `decisionIdx`. -/
  traceSeqStart : Nat
  /-- Exclusive upper bound on `trace_seq` owned by `decisionIdx`. -/
  traceSeqEnd : Nat
  deriving DecidableEq, Repr

/-- Monotonic interval table mapping event-log `trace_seq` values back to their
owning `Schedule` decision indices. -/
structure QuantumDecisionTraceIndex where
  /-- Ordered, disjoint spans covering each decision's emitted trace events. -/
  spans : List DecisionSpan
  deriving DecidableEq, Repr

/-- Reports whether `traceSeq` falls inside `s`'s half-open span
`[s.traceSeqStart, s.traceSeqEnd)`. -/
def DecisionSpan.containsSeq (s : DecisionSpan) (traceSeq : Nat) : Bool :=
  decide (s.traceSeqStart ≤ traceSeq ∧ traceSeq < s.traceSeqEnd)

/-- Well-formedness of a `QuantumDecisionTraceIndex`: every span is non-empty
and spans are strictly non-overlapping in ascending `trace_seq` order. -/
def QuantumDecisionTraceIndex.WellFormed (idx : QuantumDecisionTraceIndex) : Prop :=
  (∀ s ∈ idx.spans, s.traceSeqStart < s.traceSeqEnd) ∧
    idx.spans.Pairwise (fun a b => a.traceSeqEnd ≤ b.traceSeqStart)

/-- Maps a raw `trace_seq` to its owning `Schedule` decision index, when a span
in `idx` contains `trace_seq`. -/
def QuantumDecisionTraceIndex.lookupDecision (idx : QuantumDecisionTraceIndex)
    (traceSeq : Nat) : Option Nat :=
  (idx.spans.find? (fun s => s.containsSeq traceSeq)).map (·.decisionIdx)

/-- Projects a list of raw oracle `trace_seq` values into owning `Schedule`
decision indices through `idx`. -/
def QuantumDecisionTraceIndex.projectRelevantDecisions (idx : QuantumDecisionTraceIndex)
    (traceSeqs : List Nat) : List Nat :=
  traceSeqs.filterMap idx.lookupDecision

/-- Pre-fix buggy mapping that treated raw oracle `trace_seq` directly as a
`Schedule` decision index. -/
def rawTraceSeqAsDecisionIdx (traceSeq : Nat) : Nat := traceSeq

/-- Pre-fix counterexample: when each decision emits multiple trace events (or
non-decision events interleave), indexing `Schedule` decisions directly by raw
`trace_seq` either selects the wrong decision (`trace_seq = 2` hits decision 2
instead of owning decision 1) or falls completely out of bounds (`trace_seq = 5`
on a 3-decision schedule). -/
theorem rawTraceSeq_misindexes_schedule_decisions :
    ∃ (idx : QuantumDecisionTraceIndex) (sched : List Decision) (traceSeq : Nat) (owner : Nat),
      idx.WellFormed ∧
      owner < sched.length ∧
      idx.lookupDecision traceSeq = some owner ∧
      rawTraceSeqAsDecisionIdx traceSeq ≠ owner ∧
      (∃ oobSeq oobOwner,
        idx.lookupDecision oobSeq = some oobOwner ∧
        oobOwner < sched.length ∧
        sched.length ≤ rawTraceSeqAsDecisionIdx oobSeq) := by
  let idx : QuantumDecisionTraceIndex :=
    { spans :=
        [ { decisionIdx := 0, traceSeqStart := 0, traceSeqEnd := 2 },
          { decisionIdx := 1, traceSeqStart := 2, traceSeqEnd := 4 },
          { decisionIdx := 2, traceSeqStart := 4, traceSeqEnd := 6 } ] }
  let sched : List Decision :=
    [ { kind := .override, payload := 10 },
      { kind := .override, payload := 20 },
      { kind := .override, payload := 30 } ]
  refine ⟨idx, sched, 2, 1, ?_, by decide, by decide, by decide,
    ⟨5, 2, by decide, by decide, by decide⟩⟩
  constructor
  · intro s hs
    simp only [idx, List.mem_cons, List.not_mem_nil, or_false] at hs
    rcases hs with rfl | rfl | rfl <;> decide
  · decide

private theorem find_span_of_pairwise :
    ∀ (spans : List DecisionSpan) (s : DecisionSpan) (traceSeq : Nat),
      spans.Pairwise (fun a b => a.traceSeqEnd ≤ b.traceSeqStart) →
      s ∈ spans →
      s.traceSeqStart ≤ traceSeq →
      traceSeq < s.traceSeqEnd →
      spans.find? (fun t => t.containsSeq traceSeq) = some s
  | [], _, _, _, hmem, _, _ => by cases hmem
  | hd :: tl, s, traceSeq, hpw, hmem, hlo, hhi => by
    rw [List.pairwise_cons] at hpw
    rcases hpw with ⟨hrel, hpw_tl⟩
    rw [List.mem_cons] at hmem
    rcases hmem with rfl | hmem_tl
    · have hc : s.containsSeq traceSeq = true := by
        simp [DecisionSpan.containsSeq, hlo, hhi]
      simp [List.find?, hc]
    · have hle : hd.traceSeqEnd ≤ s.traceSeqStart := hrel s hmem_tl
      have hnc : hd.containsSeq traceSeq = false := by
        simp only [DecisionSpan.containsSeq, decide_eq_false_iff_not]
        omega
      simp only [List.find?, hnc]
      exact find_span_of_pairwise tl s traceSeq hpw_tl hmem_tl hlo hhi

/-- Positive theorem: mapping any causal event inside a span of a well-formed
monotonic `QuantumDecisionTraceIndex` resolves it to its exact owning
`Schedule` decision index. -/
theorem traceIndex_maps_event_to_owning_decision
    (idx : QuantumDecisionTraceIndex) (s : DecisionSpan) (traceSeq : Nat)
    (hwf : idx.WellFormed) (hmem : s ∈ idx.spans)
    (hlo : s.traceSeqStart ≤ traceSeq) (hhi : traceSeq < s.traceSeqEnd) :
    idx.lookupDecision traceSeq = some s.decisionIdx := by
  unfold QuantumDecisionTraceIndex.lookupDecision
  rw [find_span_of_pairwise idx.spans s traceSeq hwf.2 hmem hlo hhi]
  rfl

/-! ## Part 2: Deterministic Zeller `ddmin` over all controllable decisions -/

/-- Collects the indices of all controllable decisions in `sched`, shifted by
`offset`. -/
def controllableIndicesAux (offset : Nat) : List Decision → List Nat
  | [] => []
  | d :: rest =>
    if d.isControllable then
      offset :: controllableIndicesAux (offset + 1) rest
    else
      controllableIndicesAux (offset + 1) rest

/-- Zero-based indices of all controllable decisions in `sched`, in ascending
order. -/
def controllableIndices (sched : List Decision) : List Nat :=
  controllableIndicesAux 0 sched

/-- Drops controllable decisions whose shifted index satisfies `drop`, always
retaining uncontrollable decisions in order. -/
def dropIndicesAux (drop : Nat → Bool) (offset : Nat) : List Decision → List Decision
  | [] => []
  | d :: rest =>
    if d.isControllable && drop offset then
      dropIndicesAux drop (offset + 1) rest
    else
      d :: dropIndicesAux drop (offset + 1) rest

/-- Drops every controllable decision in `sched` whose zero-based index appears
in `dropSet`. -/
def dropIndices (sched : List Decision) (dropSet : List Nat) : List Decision :=
  dropIndicesAux (fun i => dropSet.contains i) 0 sched

/-- Splits `xs` into `n` contiguous non-empty chunks when `1 ≤ n ≤ xs.length`.
When `n = xs.length`, every chunk is a singleton `[x]`. -/
def splitChunks (xs : List Nat) (n : Nat) : List (List Nat) :=
  match n with
  | 0 => []
  | 1 => if xs.isEmpty then [] else [xs]
  | k + 1 =>
    let chunkSize := (xs.length + k) / (k + 1)
    let head := xs.take chunkSize
    let tail := xs.drop chunkSize
    head :: splitChunks tail k

/-- Returns the first candidate schedule in `cands` that is strictly shorter
than `sched` and satisfies `fails`. -/
def findShrinkingCandidate (fails : List Decision → Bool) (sched : List Decision) :
    List (List Decision) →
      Option { c : List Decision // c.length < sched.length ∧ fails c = true }
  | [] => none
  | c :: rest =>
    if h : c.length < sched.length ∧ fails c = true then
      some ⟨c, h⟩
    else
      findShrinkingCandidate fails sched rest

/-- Deterministic Zeller `ddmin` loop over all controllable decisions in
`sched` with current granularity `n` (clamped to `[2, m]` when `m ≥ 2` and `1`
when `m = 1`). -/
def ddminAux (fails : List Decision → Bool) (sched : List Decision) (n : Nat) :
    List Decision :=
  let ctrl := controllableIndices sched
  let m := ctrl.length
  if m = 0 then
    sched
  else
    let gran := min (max n 2) m
    let chunks := splitChunks ctrl gran
    let subsetCands :=
      if gran > 1 then
        chunks.map (fun chunk => dropIndices sched (ctrl.filter (fun i => !chunk.contains i)))
      else
        []
    match findShrinkingCandidate fails sched subsetCands with
    | some ⟨cand, _hlt, _hf⟩ => ddminAux fails cand 2
    | none =>
      let complementCands := chunks.map (fun chunk => dropIndices sched chunk)
      match findShrinkingCandidate fails sched complementCands with
      | some ⟨cand, _hlt, _hf⟩ => ddminAux fails cand (max (gran - 1) 2)
      | none =>
        if hlt : gran < m then
          ddminAux fails sched (min (2 * gran) m)
        else
          sched
termination_by
  (sched.length,
    (controllableIndices sched).length - min (max n 2) (controllableIndices sched).length)
decreasing_by
  · exact Prod.Lex.left _ _ _hlt
  · exact Prod.Lex.left _ _ _hlt
  · apply Prod.Lex.right
    dsimp only [gran, m, ctrl] at hlt
    omega

/-- Deterministic Zeller `ddmin` over all controllable decisions of `sched`. -/
def ddmin (fails : List Decision → Bool) (sched : List Decision) : List Decision :=
  ddminAux fails sched 2

/-- Exact 1-minimality predicate: removing any single remaining controllable
decision causes `fails` to return `false`. -/
def IsOneMinimal (fails : List Decision → Bool) (res : List Decision) : Prop :=
  ∀ (i : Nat) (h : i < res.length),
    (res[i]'h).isControllable = true →
    fails (res.eraseIdx i) = false

/-! ## Part 3: Helper lemmas -/

private theorem mem_controllableIndicesAux_iff (offset : Nat) :
    ∀ (sched : List Decision) (i : Nat),
      i ∈ controllableIndicesAux offset sched ↔
        ∃ (k : Nat) (h : k < sched.length),
          i = offset + k ∧ (sched[k]'h).isControllable = true
  | [], i => by
    simp [controllableIndicesAux]
  | d :: rest, i => by
    simp only [controllableIndicesAux]
    by_cases hc : d.isControllable = true
    · simp only [hc, ↓reduceIte, List.mem_cons]
      rw [mem_controllableIndicesAux_iff (offset + 1) rest i]
      constructor
      · rintro (rfl | ⟨k, hk, rfl, hck⟩)
        · exact ⟨0, Nat.zero_lt_succ _, by omega, hc⟩
        · exact ⟨k + 1, Nat.succ_lt_succ hk, by omega, hck⟩
      · rintro ⟨k, hk, rfl, hck⟩
        cases k with
        | zero => exact Or.inl (by omega)
        | succ k' =>
          exact Or.inr ⟨k', Nat.lt_of_succ_lt_succ hk, by omega, hck⟩
    · have hcf : d.isControllable = false := Bool.eq_false_iff.mpr hc
      simp only [hcf, Bool.false_eq_true, ↓reduceIte]
      rw [mem_controllableIndicesAux_iff (offset + 1) rest i]
      constructor
      · rintro ⟨k, hk, rfl, hck⟩
        exact ⟨k + 1, Nat.succ_lt_succ hk, by omega, hck⟩
      · rintro ⟨k, hk, rfl, hck⟩
        cases k with
        | zero =>
          simp only [List.getElem_cons_zero] at hck
          rw [hcf] at hck
          cases hck
        | succ k' =>
          exact ⟨k', Nat.lt_of_succ_lt_succ hk, by omega, hck⟩

private theorem mem_controllableIndices_iff (sched : List Decision) (i : Nat) :
    i ∈ controllableIndices sched ↔
      ∃ (h : i < sched.length), (sched[i]'h).isControllable = true := by
  unfold controllableIndices
  rw [mem_controllableIndicesAux_iff 0 sched i]
  constructor
  · rintro ⟨k, hk, rfl, hck⟩
    simpa using ⟨hk, hck⟩
  · rintro ⟨hi, hci⟩
    exact ⟨i, hi, by omega, hci⟩

private theorem dropIndicesAux_preserves_uncontrollable (drop : Nat → Bool) (offset : Nat) :
    ∀ (sched : List Decision),
      (dropIndicesAux drop offset sched).filter (fun d => !d.isControllable) =
        sched.filter (fun d => !d.isControllable)
  | [] => rfl
  | d :: rest => by
    simp only [dropIndicesAux]
    by_cases hdrop : (d.isControllable && drop offset) = true
    · simp only [hdrop, ↓reduceIte]
      have hc : d.isControllable = true := (Bool.and_eq_true _ _).mp hdrop |>.1
      simp [List.filter, hc, dropIndicesAux_preserves_uncontrollable drop (offset + 1) rest]
    · simp only [hdrop, Bool.false_eq_true, ↓reduceIte]
      simp [List.filter, dropIndicesAux_preserves_uncontrollable drop (offset + 1) rest]

private theorem dropIndices_preserves_uncontrollable (sched : List Decision) (dropSet : List Nat) :
    (dropIndices sched dropSet).filter (fun d => !d.isControllable) =
      sched.filter (fun d => !d.isControllable) :=
  dropIndicesAux_preserves_uncontrollable (fun i => dropSet.contains i) 0 sched

private theorem dropIndicesAux_none_eq (drop : Nat → Bool) (offset : Nat) :
    ∀ (sched : List Decision),
      (∀ k, k < sched.length → drop (offset + k) = false) →
      dropIndicesAux drop offset sched = sched
  | [], _ => rfl
  | d :: rest, hnone => by
    have h0 : drop offset = false := by
      simpa using hnone 0 (Nat.zero_lt_succ _)
    simp only [dropIndicesAux, h0, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
    congr 1
    apply dropIndicesAux_none_eq drop (offset + 1) rest
    intro k hk
    have := hnone (k + 1) (Nat.succ_lt_succ hk)
    simpa [Nat.add_assoc, Nat.add_comm 1] using this

private theorem dropIndicesAux_singleton_eq_eraseIdx (offset : Nat) :
    ∀ (sched : List Decision) (k : Nat) (h : k < sched.length),
      (sched[k]'h).isControllable = true →
      dropIndicesAux (fun j => [offset + k].contains j) offset sched = sched.eraseIdx k
  | [], _, h, _ => by cases h
  | d :: rest, 0, _, hc => by
    simp only [List.getElem_cons_zero] at hc
    have h0 : ([offset + 0].contains offset) = true := by simp
    simp only [dropIndicesAux, h0, hc, Bool.and_true, ↓reduceIte, List.eraseIdx_cons_zero]
    apply dropIndicesAux_none_eq (fun j => [offset + 0].contains j) (offset + 1) rest
    intro j _
    simp only [Nat.add_zero, List.contains_cons, List.contains_nil, Bool.or_false,
      beq_eq_false_iff_ne]
    omega
  | d :: rest, k + 1, h, hc => by
    have hneq : ([offset + (k + 1)].contains offset) = false := by
      simp only [List.contains_cons, List.contains_nil, Bool.or_false, beq_eq_false_iff_ne]
      omega
    simp only [dropIndicesAux, hneq, Bool.and_false, Bool.false_eq_true, ↓reduceIte,
      List.eraseIdx_cons_succ]
    congr 1
    have hshift : offset + (k + 1) = (offset + 1) + k := by omega
    rw [hshift]
    exact dropIndicesAux_singleton_eq_eraseIdx (offset + 1) rest k
      (Nat.lt_of_succ_lt_succ h) hc

private theorem dropIndices_singleton_eq_eraseIdx (sched : List Decision) (i : Nat)
    (h : i < sched.length) (hc : (sched[i]'h).isControllable = true) :
    dropIndices sched [i] = sched.eraseIdx i := by
  simpa [dropIndices] using dropIndicesAux_singleton_eq_eraseIdx 0 sched i h hc

private theorem splitChunks_full :
    ∀ (xs : List Nat), splitChunks xs xs.length = xs.map (fun x => [x])
  | [] => rfl
  | [x] => rfl
  | x :: y :: rest => by
    simp only [splitChunks, List.length_cons]
    have hcs : (rest.length + 1 + 1 + (rest.length + 1)) / (rest.length + 1 + 1) = 1 := by
      have h1 : rest.length + 1 + 1 + (rest.length + 1) =
          (rest.length + 1 + 1) * 1 + (rest.length + 1) := by omega
      rw [h1, Nat.mul_add_div (by omega)]
      have hlt : (rest.length + 1) / (rest.length + 1 + 1) = 0 :=
        Nat.div_eq_of_lt (by omega)
      omega
    rw [hcs]
    simp only [List.take_succ_cons, List.take_zero, List.drop_succ_cons, List.drop_zero,
      List.map_cons]
    congr 1
    exact splitChunks_full (y :: rest)

private theorem findShrinkingCandidate_none_iff (fails : List Decision → Bool)
    (sched : List Decision) :
    ∀ (cands : List (List Decision)),
      findShrinkingCandidate fails sched cands = none →
      ∀ c ∈ cands, c.length < sched.length → fails c = false
  | [], _, _, hmem, _ => by cases hmem
  | c :: rest, hnone, c', hmem, hlt => by
    simp only [findShrinkingCandidate] at hnone
    split at hnone
    · cases hnone
    · rename_i hcond
      rw [List.mem_cons] at hmem
      rcases hmem with rfl | hmem_rest
      · cases hfc : fails c' with
        | false => rfl
        | true => exact absurd ⟨hlt, hfc⟩ hcond
      · exact findShrinkingCandidate_none_iff fails sched rest hnone c' hmem_rest hlt

private theorem findShrinkingCandidate_mem (fails : List Decision → Bool)
    (sched : List Decision) :
    ∀ (cands : List (List Decision))
      (res : { c : List Decision // c.length < sched.length ∧ fails c = true }),
      findShrinkingCandidate fails sched cands = some res →
      res.1 ∈ cands
  | [], _, h => by cases h
  | c :: rest, res, h => by
    simp only [findShrinkingCandidate] at h
    split at h
    · cases h
      exact List.mem_cons_self
    · exact List.mem_cons_of_mem c (findShrinkingCandidate_mem fails sched rest res h)

/-! ## Part 4: Soundness, determinism, 1-minimality, and bounded length theorems -/

private theorem ddminAux_ext (fails1 fails2 : List Decision → Bool)
    (heq : ∀ s, fails1 s = fails2 s) (sched : List Decision) (n : Nat) :
    ddminAux fails1 sched n = ddminAux fails2 sched n := by
  have hfun : fails1 = fails2 := funext heq
  rw [hfun]

/-- Determinism: `ddmin` produces the exact same minimized schedule for identical
inputs and extensionally equal deterministic oracle predicates. -/
theorem ddmin_deterministic (fails1 fails2 : List Decision → Bool)
    (sched1 sched2 : List Decision)
    (hpred : ∀ s, fails1 s = fails2 s) (hsched : sched1 = sched2) :
    ddmin fails1 sched1 = ddmin fails2 sched2 := by
  subst hsched
  exact ddminAux_ext fails1 fails2 hpred sched1 2

private theorem ddminAux_preserves_failure (fails : List Decision → Bool)
    (sched : List Decision) (n : Nat) (hf : fails sched = true) :
    fails (ddminAux fails sched n) = true := by
  unfold ddminAux
  dsimp only
  split
  · exact hf
  · split
    · rename_i cand _hlt hf_cand _
      exact ddminAux_preserves_failure fails cand 2 hf_cand
    · split
      · rename_i cand _hlt hf_cand _
        exact ddminAux_preserves_failure fails cand
          (max (min (max n 2) (controllableIndices sched).length - 1) 2) hf_cand
      · split
        · exact ddminAux_preserves_failure fails sched
            (min (2 * min (max n 2) (controllableIndices sched).length)
              (controllableIndices sched).length) hf
        · exact hf
termination_by
  (sched.length,
    (controllableIndices sched).length - min (max n 2) (controllableIndices sched).length)
decreasing_by
  · exact Prod.Lex.left _ _ (by assumption)
  · exact Prod.Lex.left _ _ (by assumption)
  · apply Prod.Lex.right
    omega

/-- Failure preservation: if the original schedule triggers the failure
predicate, the `ddmin`-minimized schedule also triggers it. -/
theorem ddmin_preserves_failure (fails : List Decision → Bool) (sched : List Decision)
    (hf : fails sched = true) :
    fails (ddmin fails sched) = true :=
  ddminAux_preserves_failure fails sched 2 hf

private theorem ddminAux_bounded_length (fails : List Decision → Bool)
    (sched : List Decision) (n : Nat) :
    (ddminAux fails sched n).length ≤ sched.length := by
  unfold ddminAux
  dsimp only
  split
  · exact Nat.le_refl _
  · split
    · rename_i cand hlt _hf_cand _
      have ih := ddminAux_bounded_length fails cand 2
      omega
    · split
      · rename_i cand hlt _hf_cand _
        have ih := ddminAux_bounded_length fails cand
          (max (min (max n 2) (controllableIndices sched).length - 1) 2)
        omega
      · split
        · exact ddminAux_bounded_length fails sched
            (min (2 * min (max n 2) (controllableIndices sched).length)
              (controllableIndices sched).length)
        · exact Nat.le_refl _
termination_by
  (sched.length,
    (controllableIndices sched).length - min (max n 2) (controllableIndices sched).length)
decreasing_by
  · exact Prod.Lex.left _ _ (by assumption)
  · exact Prod.Lex.left _ _ (by assumption)
  · apply Prod.Lex.right
    omega

/-- Bounded length: `ddmin` never increases schedule length. -/
theorem ddmin_bounded_length (fails : List Decision → Bool) (sched : List Decision) :
    (ddmin fails sched).length ≤ sched.length :=
  ddminAux_bounded_length fails sched 2

private theorem ddminAux_one_minimal (fails : List Decision → Bool)
    (sched : List Decision) (n : Nat) :
    IsOneMinimal fails (ddminAux fails sched n) := by
  unfold ddminAux
  dsimp only
  split
  · rename_i hm
    intro i hi hci
    have hmem : i ∈ controllableIndices sched :=
      (mem_controllableIndices_iff sched i).mpr ⟨hi, hci⟩
    have hne : (controllableIndices sched).length ≠ 0 := by
      intro h0
      rw [List.length_eq_zero_iff] at h0
      rw [h0] at hmem
      cases hmem
    exact absurd hm hne
  · split
    · rename_i cand _hlt _hf_cand _
      exact ddminAux_one_minimal fails cand 2
    · split
      · rename_i cand _hlt _hf_cand _
        exact ddminAux_one_minimal fails cand
          (max (min (max n 2) (controllableIndices sched).length - 1) 2)
      · rename_i hcomp_none
        split
        · exact ddminAux_one_minimal fails sched
            (min (2 * min (max n 2) (controllableIndices sched).length)
              (controllableIndices sched).length)
        · rename_i hnot_lt
          intro i hi hci
          have hgran_eq : min (max n 2) (controllableIndices sched).length =
              (controllableIndices sched).length := by omega
          rw [hgran_eq, splitChunks_full] at hcomp_none
          have hmem_ctrl : i ∈ controllableIndices sched :=
            (mem_controllableIndices_iff sched i).mpr ⟨hi, hci⟩
          have hmem_cand : dropIndices sched [i] ∈
              ((controllableIndices sched).map (fun x => [x])).map
                (fun chunk => dropIndices sched chunk) := by
            apply List.mem_map.mpr
            exact ⟨[i], List.mem_map.mpr ⟨i, hmem_ctrl, rfl⟩, rfl⟩
          have heq_erase : dropIndices sched [i] = sched.eraseIdx i :=
            dropIndices_singleton_eq_eraseIdx sched i hi hci
          have hlen_lt : (dropIndices sched [i]).length < sched.length := by
            rw [heq_erase, List.length_eraseIdx_of_lt hi]
            omega
          have hfalse := findShrinkingCandidate_none_iff fails sched _ hcomp_none
            (dropIndices sched [i]) hmem_cand hlen_lt
          rwa [heq_erase] at hfalse
termination_by
  (sched.length,
    (controllableIndices sched).length - min (max n 2) (controllableIndices sched).length)
decreasing_by
  · exact Prod.Lex.left _ _ (by assumption)
  · exact Prod.Lex.left _ _ (by assumption)
  · apply Prod.Lex.right
    omega

/-- Exact 1-minimality: removing any single remaining controllable decision from
`ddmin fails sched` causes the failure predicate to stop holding. -/
theorem ddmin_one_minimal (fails : List Decision → Bool) (sched : List Decision) :
    let res := ddmin fails sched
    ∀ (i : Nat) (h : i < res.length),
      (res[i]'h).isControllable = true →
      fails (res.eraseIdx i) = false :=
  ddminAux_one_minimal fails sched 2

private theorem ddminAux_preserves_uncontrollable (fails : List Decision → Bool)
    (sched : List Decision) (n : Nat) :
    (ddminAux fails sched n).filter (fun d => !d.isControllable) =
      sched.filter (fun d => !d.isControllable) := by
  unfold ddminAux
  dsimp only
  split
  · rfl
  · split
    · rename_i cand hlt hf_cand hsome
      have hmem := findShrinkingCandidate_mem fails sched _ ⟨cand, hlt, hf_cand⟩ hsome
      have hpres : cand.filter (fun d => !d.isControllable) =
          sched.filter (fun d => !d.isControllable) := by
        split at hmem
        · rcases List.mem_map.mp hmem with ⟨chunk, _, hcand⟩
          dsimp only at hcand
          rw [← hcand]
          exact dropIndices_preserves_uncontrollable sched _
        · cases hmem
      rw [ddminAux_preserves_uncontrollable fails cand 2, hpres]
    · split
      · rename_i cand hlt hf_cand hsome
        have hmem := findShrinkingCandidate_mem fails sched _ ⟨cand, hlt, hf_cand⟩ hsome
        have hpres : cand.filter (fun d => !d.isControllable) =
            sched.filter (fun d => !d.isControllable) := by
          rcases List.mem_map.mp hmem with ⟨chunk, _, hcand⟩
          dsimp only at hcand
          rw [← hcand]
          exact dropIndices_preserves_uncontrollable sched chunk
        rw [ddminAux_preserves_uncontrollable fails cand _, hpres]
      · split
        · exact ddminAux_preserves_uncontrollable fails sched _
        · rfl
termination_by
  (sched.length,
    (controllableIndices sched).length - min (max n 2) (controllableIndices sched).length)
decreasing_by
  · exact Prod.Lex.left _ _ (by assumption)
  · exact Prod.Lex.left _ _ (by assumption)
  · apply Prod.Lex.right
    omega

/-- Uncontrollable preservation: `ddmin` keeps every uncontrollable replay
decision in its exact original order. -/
theorem ddmin_preserves_uncontrollable (fails : List Decision → Bool) (sched : List Decision) :
    (ddmin fails sched).filter (fun d => !d.isControllable) =
      sched.filter (fun d => !d.isControllable) :=
  ddminAux_preserves_uncontrollable fails sched 2

/-! ## Part 5: Pre-fix counterexample for suffix-only minimization -/

/-- Finds the index of the latest `.branch` decision in `sched`, if any. -/
def latestBranchIndex (sched : List Decision) : Option Nat :=
  let rec go (idx : Nat) (acc : Option Nat) : List Decision → Option Nat
    | [] => acc
    | d :: rest =>
      let acc' := if d.kind == .branch then some idx else acc
      go (idx + 1) acc' rest
  go 0 none sched

/-- Pre-fix suffix-only minimizer that freezes all decisions strictly before the
latest controllable campaign branch and only minimizes the suffix. -/
def suffixOnlyMinimize (fails : List Decision → Bool) (sched : List Decision) : List Decision :=
  match latestBranchIndex sched with
  | none => ddmin fails sched
  | some start =>
    let fixedPrefix := sched.take start
    let suffix := sched.drop start
    fixedPrefix ++ ddmin (fun s => fails (fixedPrefix ++ s)) suffix

private theorem ddminAux_step_subset (fails : List Decision → Bool)
    (sched cand : List Decision) (n : Nat)
    (hm : (controllableIndices sched).length ≠ 0)
    (hsub : (findShrinkingCandidate fails sched
      (let ctrl := controllableIndices sched
       let gran := min (max n 2) ctrl.length
       if gran > 1 then
         (splitChunks ctrl gran).map
           (fun chunk => dropIndices sched (ctrl.filter (fun i => !chunk.contains i)))
       else [])).map Subtype.val = some cand) :
    ddminAux fails sched n = ddminAux fails cand 2 := by
  rw [ddminAux]
  dsimp only
  split
  · exact absurd ‹_› hm
  · cases h : findShrinkingCandidate fails sched
        (if min (max n 2) (controllableIndices sched).length > 1 then
          (splitChunks (controllableIndices sched)
            (min (max n 2) (controllableIndices sched).length)).map
            (fun chunk => dropIndices sched
              ((controllableIndices sched).filter (fun i => !chunk.contains i)))
        else []) with
    | none =>
      rw [h] at hsub
      cases hsub
    | some res =>
      rw [h] at hsub
      simp only [Option.map_some, Option.some.injEq] at hsub
      subst hsub
      rfl

private theorem ddminAux_step_done (fails : List Decision → Bool)
    (sched : List Decision) (n : Nat)
    (hm : (controllableIndices sched).length ≠ 0)
    (hsub : findShrinkingCandidate fails sched
      (let ctrl := controllableIndices sched
       let gran := min (max n 2) ctrl.length
       if gran > 1 then
         (splitChunks ctrl gran).map
           (fun chunk => dropIndices sched (ctrl.filter (fun i => !chunk.contains i)))
       else []) = none)
    (hcomp : findShrinkingCandidate fails sched
      (let ctrl := controllableIndices sched
       let gran := min (max n 2) ctrl.length
       (splitChunks ctrl gran).map (fun chunk => dropIndices sched chunk)) = none)
    (hmax : ¬ (min (max n 2) (controllableIndices sched).length <
      (controllableIndices sched).length)) :
    ddminAux fails sched n = sched := by
  rw [ddminAux]
  dsimp only
  split
  · exact absurd ‹_› hm
  · rw [hsub]
    dsimp only
    rw [hcomp]

/-- Pre-fix counterexample: restricting minimization to the suffix after the
latest controllable branch fails to shrink irrelevant earlier controllable
branches, leaving a non-1-minimal schedule that full-window `ddmin` shrinks
strictly further. -/
theorem suffixOnly_fails_to_shrink_earlier_branches :
    ∃ (fails : List Decision → Bool) (sched : List Decision),
      fails sched = true ∧
      (ddmin fails sched).length < (suffixOnlyMinimize fails sched).length ∧
      ∃ (i : Nat) (h : i < (suffixOnlyMinimize fails sched).length),
        ((suffixOnlyMinimize fails sched)[i]'h).isControllable = true ∧
        fails ((suffixOnlyMinimize fails sched).eraseIdx i) = true := by
  let fails : List Decision → Bool := fun s => s.any (fun d => d.payload == 99)
  let d1 : Decision := { kind := .branch, payload := 1 }
  let d2 : Decision := { kind := .override, payload := 2 }
  let d3 : Decision := { kind := .branch, payload := 3 }
  let d4 : Decision := { kind := .override, payload := 99 }
  let sched : List Decision := [d1, d2, d3, d4]
  have h_ddmin_full : ddmin fails sched = [d4] := by
    unfold ddmin
    rw [ddminAux_step_subset fails sched [d3, d4] 2 (by decide) (by decide)]
    rw [ddminAux_step_subset fails [d3, d4] [d4] 2 (by decide) (by decide)]
    exact ddminAux_step_done fails [d4] 2 (by decide) (by decide) (by decide) (by decide)
  have h_ddmin_suffix :
      ddmin (fun s => fails ([d1, d2] ++ s)) [d3, d4] = [d4] := by
    unfold ddmin
    rw [ddminAux_step_subset (fun s => fails ([d1, d2] ++ s)) [d3, d4] [d4] 2
      (by decide) (by decide)]
    exact ddminAux_step_done (fun s => fails ([d1, d2] ++ s)) [d4] 2
      (by decide) (by decide) (by decide) (by decide)
  have h_suffix_only : suffixOnlyMinimize fails sched = [d1, d2, d4] := by
    have hlat : latestBranchIndex sched = some 2 := by decide
    simp only [suffixOnlyMinimize, hlat]
    change [d1, d2] ++ ddmin (fun s => fails ([d1, d2] ++ s)) [d3, d4] = [d1, d2, d4]
    rw [h_ddmin_suffix]
    rfl
  refine ⟨fails, sched, by decide, ?_, ?_⟩
  · rw [h_ddmin_full, h_suffix_only]
    decide
  · rw [h_suffix_only]
    exact ⟨0, by decide, by decide, by decide⟩

end Crucible.Engine.Minimization.CausalDdmin
