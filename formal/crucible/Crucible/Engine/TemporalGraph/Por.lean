import Crucible.Core.Machine

/-!
# Partial-order reduction (POR) canonicalization idempotence & `Selection → Preemption` order

Formal model of Crucible's partial-order reduction canonical representative
matching `crates/crucible/crucible-engine/src/model/engine/por_minimization.rs`.

Independent bare `Preemption` decisions on pairwise-distinct nodes commute and
are sorted into canonical `(orderKey, nodeId)` order, while every bound
`Selection → Preemption` pair is kept strictly adjacent and in order.

## Theorems

* `canonicalize_idempotent`: `canonicalize (canonicalize sched) = canonicalize sched`.
* `canonicalize_preserves_selection_preemption_order`: canonicalizing any
  schedule that satisfies `SelectionPreemptionOrdered` preserves
  `SelectionPreemptionOrdered`.
* `swapSelectionPreemption_breaks_order`: weakened counterexample showing that
  treating `Selection` and `Preemption` as commuting swaps `[selection, preemption]`
  and breaks `SelectionPreemptionOrdered`.
-/

namespace Crucible.Engine.TemporalGraph.Por

/-! ## Part 1: Schedule decisions and sorted bare preemption runs -/

/-- One decision in an exploration schedule. -/
inductive Decision where
  /-- Typed selection binding the immediately following preemption on `nodeId`. -/
  | selection (groupId nodeId : Nat)
  /-- Preemption decision targeting `nodeId` with canonical `orderKey`. -/
  | preemption (nodeId orderKey : Nat)
  /-- Non-commuting synchronization / delivery / RNG decision. -/
  | barrier (tag : Nat)
  deriving DecidableEq, Repr

/-- Preemption record extracted from a bare preemption decision. -/
structure PreemptionItem where
  /-- Node touched by this preemption. -/
  nodeId : Nat
  /-- Reduction order key. -/
  orderKey : Nat
  deriving DecidableEq, Repr

/-- Total linear order on `PreemptionItem` (`orderKey`, breaking ties by `nodeId`). -/
def itemLe (a b : PreemptionItem) : Bool :=
  a.orderKey < b.orderKey || (a.orderKey == b.orderKey && a.nodeId ≤ b.nodeId)

theorem itemLe_total (a b : PreemptionItem) : itemLe a b = true ∨ itemLe b a = true := by
  unfold itemLe
  by_cases h1 : a.orderKey < b.orderKey
  · exact .inl (by simp [h1])
  · by_cases h2 : b.orderKey < a.orderKey
    · exact .inr (by simp [h2])
    · have heq : a.orderKey = b.orderKey := by omega
      by_cases hn : a.nodeId ≤ b.nodeId
      · exact .inl (by simp [heq, hn])
      · exact .inr (by simp [heq]; omega)

/-- Insertion into a sorted list of `PreemptionItem`s. -/
def insertItem (x : PreemptionItem) : List PreemptionItem → List PreemptionItem
  | [] => [x]
  | y :: ys => if itemLe x y then x :: y :: ys else y :: insertItem x ys

/-- Insertion sort on `PreemptionItem`s. -/
def sortItems : List PreemptionItem → List PreemptionItem
  | [] => []
  | x :: xs => insertItem x (sortItems xs)

/-- Sortedness predicate for `List PreemptionItem`. -/
def IsSorted : List PreemptionItem → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest => itemLe a b = true ∧ IsSorted (b :: rest)

private theorem insertItem_sorted {x : PreemptionItem} {xs : List PreemptionItem}
    (h : IsSorted xs) : IsSorted (insertItem x xs) := by
  induction xs with
  | nil => trivial
  | cons y ys ih =>
    simp only [insertItem]
    by_cases hxy : itemLe x y = true
    · simp only [hxy, ↓reduceIte, IsSorted]
      exact ⟨trivial, h⟩
    · simp only [hxy, Bool.false_eq_true, ↓reduceIte]
      have hyx : itemLe y x = true := by
        rcases itemLe_total x y with h1 | h2
        · exact absurd h1 hxy
        · exact h2
      cases ys with
      | nil =>
        simp only [insertItem, IsSorted]
        exact ⟨hyx, trivial⟩
      | cons z zs =>
        rcases h with ⟨hyz, hzs⟩
        have ih' := ih hzs
        simp only [insertItem] at ih' ⊢
        by_cases hxz : itemLe x z = true
        · simp only [hxz, ↓reduceIte, IsSorted] at ih' ⊢
          exact ⟨hyx, trivial, hzs⟩
        · simp only [hxz, Bool.false_eq_true, ↓reduceIte, IsSorted] at ih' ⊢
          exact ⟨hyz, ih'⟩

private theorem sortItems_sorted (xs : List PreemptionItem) : IsSorted (sortItems xs) := by
  induction xs with
  | nil => trivial
  | cons x xs ih => exact insertItem_sorted ih

private theorem insertItem_of_le_head {x : PreemptionItem} {xs : List PreemptionItem}
    (h : IsSorted (x :: xs)) : insertItem x xs = x :: xs := by
  cases xs with
  | nil => rfl
  | cons y ys =>
    simp only [IsSorted] at h
    simp [insertItem, h.1]

private theorem sortItems_of_sorted {xs : List PreemptionItem} (h : IsSorted xs) :
    sortItems xs = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases xs with
    | nil => rfl
    | cons y ys =>
      change insertItem x (sortItems (y :: ys)) = x :: y :: ys
      rw [ih h.2]
      exact insertItem_of_le_head h

/-- Sorting `PreemptionItem`s is idempotent. -/
theorem sortItems_idempotent (xs : List PreemptionItem) :
    sortItems (sortItems xs) = sortItems xs :=
  sortItems_of_sorted (sortItems_sorted xs)

/-- Checks whether all `nodeId`s in a bare preemption run are pairwise distinct
(sufficient condition for pairwise commutativity). -/
def distinctNodes : List PreemptionItem → Bool
  | [] => true
  | x :: xs => !(xs.any (fun y => y.nodeId == x.nodeId)) && distinctNodes xs

private theorem any_insertItem (p : PreemptionItem → Bool) (x : PreemptionItem)
    (xs : List PreemptionItem) :
    (insertItem x xs).any p = (p x || xs.any p) := by
  induction xs with
  | nil => simp [insertItem]
  | cons y ys ih =>
    simp only [insertItem]
    split
    · simp
    · simp only [List.any_cons, ih]
      cases p x <;> cases p y <;> simp

private theorem distinctNodes_insertItem (x : PreemptionItem) (xs : List PreemptionItem) :
    distinctNodes (insertItem x xs) =
      (!(xs.any (fun y => y.nodeId == x.nodeId)) && distinctNodes xs) := by
  induction xs with
  | nil => simp [insertItem, distinctNodes]
  | cons y ys ih =>
    simp only [insertItem]
    split
    · simp [distinctNodes]
    · simp only [distinctNodes, any_insertItem, ih]
      have hcomm : (y.nodeId == x.nodeId) = (x.nodeId == y.nodeId) := by
        by_cases h : y.nodeId = x.nodeId
        · simp [h]
        · have h1 : (y.nodeId == x.nodeId) = false := beq_false_of_ne h
          have h2 : (x.nodeId == y.nodeId) = false := beq_false_of_ne (Ne.symm h)
          rw [h1, h2]
      simp only [List.any_cons]
      rw [hcomm]
      cases (x.nodeId == y.nodeId) <;>
        cases (ys.any (fun z => z.nodeId == x.nodeId)) <;>
        cases (ys.any (fun z => z.nodeId == y.nodeId)) <;>
        cases (distinctNodes ys) <;>
        rfl

private theorem distinctNodes_sortItems (xs : List PreemptionItem) :
    distinctNodes (sortItems xs) = distinctNodes xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [sortItems, distinctNodes_insertItem, ih]
    have hany : (sortItems xs).any (fun y => y.nodeId == x.nodeId) =
        xs.any (fun y => y.nodeId == x.nodeId) := by
      clear ih
      induction xs with
      | nil => rfl
      | cons z zs ihz =>
        simp only [sortItems, any_insertItem, List.any_cons, ihz]
    rw [hany, distinctNodes]

/-- Canonicalizes one maximal run of bare preemptions: sorts by `(orderKey, nodeId)`
iff all touched nodes are pairwise distinct (commuting); otherwise preserves order. -/
def canonicalizeRun (run : List PreemptionItem) : List PreemptionItem :=
  if distinctNodes run then sortItems run else run

theorem canonicalizeRun_idempotent (run : List PreemptionItem) :
    canonicalizeRun (canonicalizeRun run) = canonicalizeRun run := by
  unfold canonicalizeRun
  by_cases hd : distinctNodes run = true
  · simp only [hd, ↓reduceIte, distinctNodes_sortItems, sortItems_idempotent]
  · simp [hd]

private theorem canonicalizeRun_nonempty {items : List PreemptionItem} (hne : items ≠ []) :
    canonicalizeRun items ≠ [] := by
  unfold canonicalizeRun
  split
  · cases items with
    | nil => exact absurd rfl hne
    | cons x xs =>
      simp only [sortItems]
      cases sortItems xs with
      | nil => simp [insertItem]
      | cons y ys =>
        simp only [insertItem]
        split <;> intro h <;> cases h
  · exact hne

/-! ## Part 2: Structurally recursive schedule segmentation and POR canonicalization -/

/-- Structural block of a schedule preserving `Selection → Preemption` pairing. -/
inductive Segment where
  /-- Maximal run of bare preemptions (commuting when node IDs are distinct). -/
  | bareRun (items : List PreemptionItem)
  /-- Bound `Selection → Preemption` pair (never split or reordered internally). -/
  | boundPair (groupId selNode : Nat) (preemptNode orderKey : Nat)
  /-- Unpaired selection decision. -/
  | orphanSelection (groupId nodeId : Nat)
  /-- Non-commuting barrier decision. -/
  | barrierSeg (tag : Nat)
  deriving DecidableEq, Repr

/-- Prepends one bare preemption item onto the leading `bareRun` segment (or
starts a new `bareRun`). -/
def prependPreemption (it : PreemptionItem) : List Segment → List Segment
  | .bareRun items :: rest => .bareRun (it :: items) :: rest
  | rest => .bareRun [it] :: rest

/-- Segments a schedule into atomic blocks while keeping every
`Selection → Preemption` pair bound together. -/
def segment : List Decision → List Segment
  | [] => []
  | .selection g n :: .preemption pn k :: rest =>
    .boundPair g n pn k :: segment rest
  | .selection g n :: rest =>
    .orphanSelection g n :: segment rest
  | .barrier tag :: rest =>
    .barrierSeg tag :: segment rest
  | .preemption n k :: rest =>
    prependPreemption { nodeId := n, orderKey := k } (segment rest)

/-- Renders one segment back into `List Decision`. -/
def renderSegment : Segment → List Decision
  | .bareRun items => items.map (fun it => .preemption it.nodeId it.orderKey)
  | .boundPair g n pn k => [.selection g n, .preemption pn k]
  | .orphanSelection g n => [.selection g n]
  | .barrierSeg tag => [.barrier tag]

/-- Canonicalizes one segment (sorts commuting bare preemption runs; preserves
all `Selection → Preemption` pairs and barriers). -/
def canonicalizeSegment : Segment → Segment
  | .bareRun items => .bareRun (canonicalizeRun items)
  | other => other

/-- POR canonicalization of an entire schedule. -/
def canonicalize (sched : List Decision) : List Decision :=
  (segment sched).flatMap (fun seg => renderSegment (canonicalizeSegment seg))

/-! ## Part 3: Idempotence and `Selection → Preemption` order preservation -/

/-- A list of segments has no adjacent `bareRun` segments, no `orphanSelection`
immediately before a `bareRun`, and every `bareRun` is non-empty. -/
def WellSegmented : List Segment → Prop
  | [] => True
  | .bareRun items :: rest =>
    items ≠ [] ∧
      (match rest with | .bareRun _ :: _ => False | _ => True) ∧
      WellSegmented rest
  | .boundPair _ _ _ _ :: rest => WellSegmented rest
  | .orphanSelection _ _ :: rest =>
    (match rest with | .bareRun _ :: _ => False | _ => True) ∧ WellSegmented rest
  | .barrierSeg _ :: rest => WellSegmented rest

private theorem wellSegmented_prependPreemption (it : PreemptionItem) {segs : List Segment}
    (hw : WellSegmented segs) : WellSegmented (prependPreemption it segs) := by
  cases segs with
  | nil => exact ⟨(by intro h; cases h), trivial, trivial⟩
  | cons s rest =>
    cases s with
    | bareRun items =>
      rcases hw with ⟨_, hnext, hrest⟩
      exact ⟨(by intro h; cases h), hnext, hrest⟩
    | boundPair _ _ _ _ => exact ⟨(by intro h; cases h), trivial, hw⟩
    | orphanSelection _ _ => exact ⟨(by intro h; cases h), trivial, hw⟩
    | barrierSeg _ => exact ⟨(by intro h; cases h), trivial, hw⟩

private theorem segment_not_bareRun_of_not_preemption {sched : List Decision}
    (hnot : ∀ n k rest, sched ≠ .preemption n k :: rest) :
    match segment sched with | .bareRun _ :: _ => False | _ => True := by
  cases sched with
  | nil => trivial
  | cons d rest =>
    cases d with
    | preemption n k => exact absurd rfl (hnot n k rest)
    | barrier tag => trivial
    | selection g n =>
      cases rest with
      | nil => trivial
      | cons d2 rest2 =>
        cases d2 <;> trivial

private theorem segment_wellSegmented (sched : List Decision) :
    WellSegmented (segment sched) := by
  induction sched using segment.induct with
  | case1 => trivial
  | case2 g n pn k rest ih => exact ih
  | case3 g n rest hnot ih =>
    cases rest with
    | nil => exact ⟨trivial, trivial⟩
    | cons d tl =>
      cases d with
      | preemption pn k => exact absurd rfl (hnot pn k tl)
      | selection g' n' => exact ⟨segment_not_bareRun_of_not_preemption hnot, ih⟩
      | barrier tag => exact ⟨segment_not_bareRun_of_not_preemption hnot, ih⟩
  | case4 tag rest ih => exact ih
  | case5 n k rest ih => exact wellSegmented_prependPreemption { nodeId := n, orderKey := k } ih

private theorem segment_map_preemption_append (items : List PreemptionItem) (tail : List Decision)
    (hne : items ≠ [])
    (hnot : match segment tail with | .bareRun _ :: _ => False | _ => True) :
    segment (items.map (fun it => Decision.preemption it.nodeId it.orderKey) ++ tail) =
      .bareRun items :: segment tail := by
  induction items with
  | nil => exact absurd rfl hne
  | cons it rest ih =>
    cases rest with
    | nil =>
      simp only [List.map_cons, List.map_nil, List.cons_append, List.nil_append, segment]
      cases hseg : segment tail with
      | nil => rfl
      | cons s tl =>
        rw [hseg] at hnot
        cases s with
        | bareRun _ => exact False.elim hnot
        | boundPair _ _ _ _ => rfl
        | orphanSelection _ _ => rfl
        | barrierSeg _ => rfl
    | cons it2 more =>
      change prependPreemption { nodeId := it.nodeId, orderKey := it.orderKey }
        (segment ((it2 :: more).map (fun x => Decision.preemption x.nodeId x.orderKey) ++ tail)) =
        Segment.bareRun (it :: it2 :: more) :: segment tail
      rw [ih (by intro h; cases h)]
      rfl

private theorem headNotPreemption_of_not_bareRun {segs : List Segment}
    (hnot : match segs with | .bareRun _ :: _ => False | _ => True)
    (n k : Nat) (rest : List Decision) :
    segs.flatMap renderSegment ≠ .preemption n k :: rest := by
  cases segs with
  | nil => intro h; cases h
  | cons seg tl =>
    cases seg with
    | bareRun _ => exact False.elim hnot
    | boundPair _ _ _ _ => intro h; simp [renderSegment] at h
    | orphanSelection _ _ => intro h; simp [renderSegment] at h
    | barrierSeg _ => intro h; simp [renderSegment] at h

private theorem segment_flatMap_render {segs : List Segment} (hw : WellSegmented segs) :
    segment (segs.flatMap renderSegment) = segs := by
  induction segs with
  | nil => rfl
  | cons seg rest ih =>
    cases seg with
    | bareRun items =>
      rcases hw with ⟨hne, hnext, hrest⟩
      simp only [List.flatMap_cons, renderSegment]
      have hih := ih hrest
      have hnot : match segment (rest.flatMap renderSegment) with
          | .bareRun _ :: _ => False | _ => True := by
        rw [hih]; exact hnext
      rw [segment_map_preemption_append items (rest.flatMap renderSegment) hne hnot, hih]
    | boundPair g n pn k =>
      simp only [List.flatMap_cons, renderSegment, List.cons_append, List.nil_append, segment]
      rw [ih hw]
    | orphanSelection g n =>
      rcases hw with ⟨hnext, hrest⟩
      simp only [List.flatMap_cons, renderSegment, List.cons_append, List.nil_append]
      have hih := ih hrest
      cases hrf : rest.flatMap renderSegment with
      | nil =>
        rw [hrf] at hih
        change Segment.orphanSelection g n :: segment [] = Segment.orphanSelection g n :: rest
        exact congrArg (.orphanSelection g n :: ·) hih
      | cons d tl =>
        cases d with
        | preemption pn pk =>
          exact absurd hrf (headNotPreemption_of_not_bareRun hnext pn pk tl)
        | selection g' n' =>
          rw [hrf] at hih
          change Segment.orphanSelection g n :: segment (.selection g' n' :: tl) =
            Segment.orphanSelection g n :: rest
          exact congrArg (.orphanSelection g n :: ·) hih
        | barrier tag =>
          rw [hrf] at hih
          change Segment.orphanSelection g n :: segment (.barrier tag :: tl) =
            Segment.orphanSelection g n :: rest
          exact congrArg (.orphanSelection g n :: ·) hih
    | barrierSeg tag =>
      simp only [List.flatMap_cons, renderSegment, List.cons_append, List.nil_append, segment]
      rw [ih hw]

private theorem wellSegmented_map_canonicalize {segs : List Segment} (hw : WellSegmented segs) :
    WellSegmented (segs.map canonicalizeSegment) := by
  induction segs with
  | nil => trivial
  | cons seg rest ih =>
    cases seg with
    | bareRun items =>
      rcases hw with ⟨hne, hnext, hrest⟩
      simp only [List.map_cons, canonicalizeSegment, WellSegmented]
      refine ⟨canonicalizeRun_nonempty hne, ?_, ih hrest⟩
      cases rest with
      | nil => trivial
      | cons s2 _ =>
        cases s2 with
        | bareRun _ => exact False.elim hnext
        | boundPair _ _ _ _ => trivial
        | orphanSelection _ _ => trivial
        | barrierSeg _ => trivial
    | boundPair g n pn k => exact ih hw
    | orphanSelection g n =>
      rcases hw with ⟨hnext, hrest⟩
      simp only [List.map_cons, canonicalizeSegment, WellSegmented]
      refine ⟨?_, ih hrest⟩
      cases rest with
      | nil => trivial
      | cons s2 _ =>
        cases s2 with
        | bareRun _ => exact False.elim hnext
        | boundPair _ _ _ _ => trivial
        | orphanSelection _ _ => trivial
        | barrierSeg _ => trivial
    | barrierSeg tag => exact ih hw

/-- POR canonicalization is strictly idempotent: `canonicalize (canonicalize s) = canonicalize s`. -/
theorem canonicalize_idempotent (sched : List Decision) :
    canonicalize (canonicalize sched) = canonicalize sched := by
  unfold canonicalize
  have hw := segment_wellSegmented sched
  have hw' := wellSegmented_map_canonicalize hw
  have hflat : (segment sched).flatMap (fun seg => renderSegment (canonicalizeSegment seg)) =
      ((segment sched).map canonicalizeSegment).flatMap renderSegment := by
    rw [List.flatMap_map]
  rw [hflat, segment_flatMap_render hw']
  rw [← List.flatMap_map, List.map_map]
  congr 1
  apply List.map_congr_left
  intro seg _
  cases seg with
  | bareRun items =>
    simp [Function.comp, canonicalizeSegment, canonicalizeRun_idempotent]
  | boundPair _ _ _ _ => rfl
  | orphanSelection _ _ => rfl
  | barrierSeg _ => rfl

/-- Predicate: every `selection g n` in `sched` is immediately followed by a
matching `preemption n _` (`Selection → Preemption` ordering). -/
def SelectionPreemptionOrdered : List Decision → Prop
  | [] => True
  | .selection _ n :: .preemption pn _ :: rest =>
    n = pn ∧ SelectionPreemptionOrdered rest
  | .selection _ _ :: _ => False
  | .preemption _ _ :: rest => SelectionPreemptionOrdered rest
  | .barrier _ :: rest => SelectionPreemptionOrdered rest

private theorem ordered_bareRun_append (items : List PreemptionItem) (rest : List Decision)
    (h : SelectionPreemptionOrdered rest) :
    SelectionPreemptionOrdered
      (items.map (fun it => Decision.preemption it.nodeId it.orderKey) ++ rest) := by
  induction items with
  | nil => exact h
  | cons it more ih =>
    simp only [List.map_cons, List.cons_append, SelectionPreemptionOrdered]
    exact ih

private def segOrdered : Segment → Prop
  | .boundPair _ n pn _ => n = pn
  | .orphanSelection _ _ => False
  | _ => True

private theorem prependPreemption_segOrdered (it : PreemptionItem) {segs : List Segment}
    (h : ∀ seg ∈ segs, segOrdered seg) :
    ∀ seg ∈ prependPreemption it segs, segOrdered seg := by
  cases segs with
  | nil =>
    intro seg hmem
    simp only [prependPreemption, List.mem_singleton] at hmem
    subst hmem; trivial
  | cons s rest =>
    cases s with
    | bareRun items =>
      intro seg hmem
      simp only [prependPreemption, List.mem_cons] at hmem
      rcases hmem with rfl | hrest
      · trivial
      · exact h seg (List.mem_cons_of_mem _ hrest)
    | boundPair _ _ _ _ =>
      intro seg hmem
      simp only [prependPreemption, List.mem_cons] at hmem
      rcases hmem with rfl | hrest
      · trivial
      · exact h seg (List.mem_cons.mpr hrest)
    | orphanSelection _ _ =>
      intro seg hmem
      simp only [prependPreemption, List.mem_cons] at hmem
      rcases hmem with rfl | hrest
      · trivial
      · exact h seg (List.mem_cons.mpr hrest)
    | barrierSeg _ =>
      intro seg hmem
      simp only [prependPreemption, List.mem_cons] at hmem
      rcases hmem with rfl | hrest
      · trivial
      · exact h seg (List.mem_cons.mpr hrest)

private theorem ordered_implies_segments_ordered (sched : List Decision)
    (h : SelectionPreemptionOrdered sched) :
    ∀ seg ∈ segment sched, segOrdered seg := by
  induction sched using segment.induct with
  | case1 => intro _ hm; cases hm
  | case2 g n pn k rest ih =>
    simp only [SelectionPreemptionOrdered] at h
    intro seg hmem
    simp only [segment, List.mem_cons] at hmem
    rcases hmem with rfl | hrest
    · exact h.1
    · exact ih h.2 seg hrest
  | case3 g n rest hnot _ =>
    cases rest with
    | nil => cases h
    | cons d tl =>
      cases d with
      | preemption pn k => exact absurd rfl (hnot pn k tl)
      | selection _ _ => cases h
      | barrier _ => cases h
  | case4 tag rest ih =>
    simp only [SelectionPreemptionOrdered] at h
    intro seg hmem
    simp only [segment, List.mem_cons] at hmem
    rcases hmem with rfl | hrest
    · trivial
    · exact ih h seg hrest
  | case5 n k rest ih =>
    simp only [SelectionPreemptionOrdered] at h
    exact prependPreemption_segOrdered { nodeId := n, orderKey := k } (ih h)

private theorem ordered_of_segments (segs : List Segment)
    (h : ∀ seg ∈ segs, segOrdered seg) :
    SelectionPreemptionOrdered (segs.flatMap (fun seg => renderSegment (canonicalizeSegment seg))) := by
  induction segs with
  | nil => trivial
  | cons seg rest ih =>
    have h0 := h seg List.mem_cons_self
    have hrest := ih (fun s hs => h s (List.mem_cons_of_mem seg hs))
    simp only [List.flatMap_cons]
    cases seg with
    | bareRun items =>
      simp only [canonicalizeSegment, renderSegment]
      exact ordered_bareRun_append (canonicalizeRun items) _ hrest
    | boundPair g n pn k =>
      simp only [canonicalizeSegment, renderSegment, List.cons_append, List.nil_append,
        SelectionPreemptionOrdered]
      exact ⟨h0, hrest⟩
    | orphanSelection _ _ => exact False.elim h0
    | barrierSeg tag =>
      simp only [canonicalizeSegment, renderSegment, List.cons_append, List.nil_append,
        SelectionPreemptionOrdered]
      exact hrest

/-- POR canonicalization preserves `Selection → Preemption` ordering on every
well-ordered schedule. -/
theorem canonicalize_preserves_selection_preemption_order (sched : List Decision)
    (h : SelectionPreemptionOrdered sched) :
    SelectionPreemptionOrdered (canonicalize sched) :=
  ordered_of_segments (segment sched) (ordered_implies_segments_ordered sched h)

/-! ## Part 4: Weakened counterexample -/

/-- Weakened canonicalizer that erroneously swaps a `Selection` past its bound
`Preemption`. -/
def swapSelectionPreemption : List Decision → List Decision
  | .selection g n :: .preemption pn k :: rest =>
    .preemption pn k :: .selection g n :: swapSelectionPreemption rest
  | other => other

/-- Weakened counterexample: swapping a `Selection` and its bound `Preemption`
breaks `SelectionPreemptionOrdered`. -/
theorem swapSelectionPreemption_breaks_order :
    ∃ sched, SelectionPreemptionOrdered sched ∧
      ¬ SelectionPreemptionOrdered (swapSelectionPreemption sched) := by
  let sched : List Decision := [.selection 1 2, .preemption 2 10]
  refine ⟨sched, ⟨rfl, trivial⟩, ?_⟩
  simp [sched, swapSelectionPreemption, SelectionPreemptionOrdered]

end Crucible.Engine.TemporalGraph.Por
