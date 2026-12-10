import Hub.Base

/-!
# Three-way comparisons and deterministic sorting

Retention selection is only useful if the native server and the Worker pick
the same releases and store the same canonical selector text. Both depend on
sorting, so this module fixes what a comparison must satisfy and which sort is
used.

A comparison is a function returning `Ordering`. `TotalPreorder` is the
contract every sort key here meets: comparing a value with itself gives
`.eq`, swapping the arguments swaps the answer, and "not greater" is
transitive. `StrictOrder` adds that two values comparing `.eq` are the same
value. A sort over a strict order has exactly one possible output for a given
set of inputs, so its result cannot depend on the order rows came back from a
database.

Comparisons are built from four constructions, each of which preserves the
contract: numbers (`cmpNat`, `cmpInt`), reversal for descending keys,
lexicographic pairs (`lexPair`), and lexicographic lists (`cmpList`, where a
proper prefix sorts first; this is byte-string order when the elements are
bytes).

Two sorts are defined. `sort` is a stable insertion sort that keeps equal
keys. `sortUnique` also drops a value whose key equals one already kept. An
implementation may use any algorithm that returns the same list; over a
strict order every correct sort does.

## Theorems

* `ltOfLtOfLe`, `ltOfLeOfLt`, `ltTrans`, `eqTrans`: the usual
  consequences of the three laws.
* `totalNat`, `totalInt`, and `pull`, `reverse`, `lexPair`, `list` in
  `TotalPreorder`: each construction is a total preorder.
* `strictNat`, `strictInt`, and `pull`, `reverse`, `lexPair`, `list` in
  `StrictOrder`: each construction is strict when its parts are (and, for
  `pull`, the key is injective).
* `mem_sort`: sorting neither adds nor removes values.
* `sort_sorted`, `sort_of_sorted`: the output is ascending, and sorting an
  ascending list changes nothing.
* `sort_perm`: over a strict order, two lists holding the same values in any
  order sort to the same list.
* `sortUnique_sub`, `sortUnique_cover`: `sortUnique` keeps only input values,
  and every input value has an equal-keyed value in the output.
* `sortUnique_sorted`, `sortUnique_of_sorted`, `sortUnique_idem`: the output
  is strictly ascending, and sorting it again changes nothing.

Supporting lemmas:

* `then_ne_gt`: when a lexicographic comparison is not greater.
* `then_eq_eq`: when a lexicographic comparison ties.
* `swap_then`: swapping distributes over a lexicographic comparison.
* `mem_insertSorted`: inserting adds exactly the inserted value.
* `insertSorted_sorted`: inserting into an ascending list keeps it ascending.
* `insertSorted_comm`: over a strict order two insertions commute.
* `insertUnique_sub`: `insertUnique` adds at most the inserted value.
* `insertUnique_cover`: after `insertUnique` the inserted value and every old
  value have an equal-keyed value present.
* `insertUnique_sorted`: `insertUnique` keeps a strictly ascending list
  strictly ascending.
-/

namespace Hub.Retention

/-! ## Comparison laws -/

/-- Compares two natural numbers. -/
def cmpNat (a b : Nat) : Ordering :=
  if a < b then .lt else if a = b then .eq else .gt

/-- Compares two integers. -/
def cmpInt (a b : Int) : Ordering :=
  if a < b then .lt else if a = b then .eq else .gt

/-- Compares two lists element by element; a proper prefix sorts first. Over
bytes this is the order of byte strings. -/
def cmpList {α : Type} (cmp : α → α → Ordering) : List α → List α → Ordering
  | [], [] => .eq
  | [], _ :: _ => .lt
  | _ :: _, [] => .gt
  | a :: as, b :: bs => (cmp a b).then (cmpList cmp as bs)

/-- Compares two pairs by the first component, then the second. -/
def lexPair {α β : Type} (first : α → α → Ordering) (second : β → β → Ordering)
    (a b : α × β) : Ordering :=
  (first a.1 b.1).then (second a.2 b.2)

/-- The contract of a sort key: reflexive, antisymmetric under swapping, and
transitive. Distinct values may compare equal. -/
structure TotalPreorder {α : Type} (cmp : α → α → Ordering) : Prop where
  /-- A value compares equal to itself. -/
  refl : ∀ a, cmp a a = .eq
  /-- Swapping the arguments swaps the answer. -/
  swap : ∀ a b, cmp b a = (cmp a b).swap
  /-- "Not greater" is transitive. -/
  trans : ∀ a b c, cmp a b ≠ .gt → cmp b c ≠ .gt → cmp a c ≠ .gt

/-- A total preorder in which only identical values compare equal. -/
structure StrictOrder {α : Type} (cmp : α → α → Ordering) : Prop extends TotalPreorder cmp where
  /-- Values that compare equal are the same value. -/
  eq : ∀ a b, cmp a b = .eq → a = b

/-- A lexicographic comparison is not greater exactly when the first key is
less, or ties and the second key is not greater. -/
theorem then_ne_gt (first second : Ordering) :
    first.then second ≠ .gt ↔ first = .lt ∨ (first = .eq ∧ second ≠ .gt) := by
  cases first <;> simp [Ordering.then]

/-- A lexicographic comparison ties exactly when both keys tie. -/
theorem then_eq_eq (first second : Ordering) :
    first.then second = .eq ↔ first = .eq ∧ second = .eq := by
  cases first <;> simp [Ordering.then]

/-- Swapping distributes over a lexicographic comparison. -/
theorem swap_then (first second : Ordering) :
    (first.then second).swap = first.swap.then second.swap := by
  cases first <;> simp [Ordering.then, Ordering.swap]

namespace TotalPreorder

variable {α : Type} {cmp : α → α → Ordering}

/-- Less than, then not greater, is less than. -/
theorem ltOfLtOfLe (h : TotalPreorder cmp) {a b c : α} (ab : cmp a b = .lt)
    (bc : cmp b c ≠ .gt) : cmp a c = .lt := by
  have ac := h.trans a b c (by simp [ab]) bc
  cases hc : cmp a c with
  | lt => rfl
  | gt => exact absurd hc ac
  | eq =>
    have ca : cmp c a ≠ .gt := by rw [h.swap a c, hc]; simp [Ordering.swap]
    have ba := h.trans b c a bc ca
    rw [h.swap a b, ab] at ba
    simp [Ordering.swap] at ba

/-- Not greater, then less than, is less than. -/
theorem ltOfLeOfLt (h : TotalPreorder cmp) {a b c : α} (ab : cmp a b ≠ .gt)
    (bc : cmp b c = .lt) : cmp a c = .lt := by
  have ac := h.trans a b c ab (by simp [bc])
  cases hc : cmp a c with
  | lt => rfl
  | gt => exact absurd hc ac
  | eq =>
    have ca : cmp c a ≠ .gt := by rw [h.swap a c, hc]; simp [Ordering.swap]
    have cb := h.trans c a b ca ab
    rw [h.swap b c, bc] at cb
    simp [Ordering.swap] at cb

/-- Less than is transitive. -/
theorem ltTrans (h : TotalPreorder cmp) {a b c : α} (ab : cmp a b = .lt) (bc : cmp b c = .lt) :
    cmp a c = .lt :=
  h.ltOfLtOfLe ab (by simp [bc])

/-- Comparing equal is transitive. -/
theorem eqTrans (h : TotalPreorder cmp) {a b c : α} (ab : cmp a b = .eq) (bc : cmp b c = .eq) :
    cmp a c = .eq := by
  have ac := h.trans a b c (by simp [ab]) (by simp [bc])
  have ba : cmp b a ≠ .gt := by rw [h.swap a b, ab]; simp [Ordering.swap]
  have cb : cmp c b ≠ .gt := by rw [h.swap b c, bc]; simp [Ordering.swap]
  have ca := h.trans c b a cb ba
  rw [h.swap a c] at ca
  cases hc : cmp a c with
  | eq => rfl
  | gt => exact absurd hc ac
  | lt => rw [hc] at ca; simp [Ordering.swap] at ca

/-- A key function turns a comparison of keys into a comparison of values. -/
theorem pull {β : Type} (h : TotalPreorder cmp) (key : β → α) :
    TotalPreorder (fun a b => cmp (key a) (key b)) where
  refl a := h.refl (key a)
  swap a b := h.swap (key a) (key b)
  trans a b c := h.trans (key a) (key b) (key c)

/-- The descending form of a comparison. -/
theorem reverse (h : TotalPreorder cmp) : TotalPreorder (fun a b => cmp b a) where
  refl a := h.refl a
  swap a b := h.swap b a
  trans a b c ab bc := h.trans c b a bc ab

/-- Lexicographic pairs of total preorders are a total preorder. -/
theorem lexPair {β : Type} {second : β → β → Ordering} (h : TotalPreorder cmp)
    (k : TotalPreorder second) : TotalPreorder (Retention.lexPair cmp second) where
  refl a := by simp [Retention.lexPair, h.refl, k.refl, Ordering.then]
  swap a b := by simp [Retention.lexPair, swap_then, h.swap a.1 b.1, k.swap a.2 b.2]
  trans a b c := by
    simp only [Retention.lexPair, then_ne_gt]
    intro ab bc
    rcases ab with ab | ⟨ab, ab'⟩
    · rcases bc with bc | ⟨bc, _⟩
      · exact .inl (h.ltTrans ab bc)
      · exact .inl (h.ltOfLtOfLe ab (by simp [bc]))
    · rcases bc with bc | ⟨bc, bc'⟩
      · exact .inl (h.ltOfLeOfLt (by simp [ab]) bc)
      · exact .inr ⟨h.eqTrans ab bc, k.trans _ _ _ ab' bc'⟩

/-- Lexicographic lists over a total preorder are a total preorder. -/
theorem list (h : TotalPreorder cmp) : TotalPreorder (cmpList cmp) where
  refl a := by
    induction a with
    | nil => rfl
    | cons x xs ih => simp [cmpList, h.refl, ih, Ordering.then]
  swap a := by
    induction a with
    | nil => intro b; cases b <;> rfl
    | cons x xs ih =>
      intro b
      cases b with
      | nil => rfl
      | cons y ys => simp [cmpList, swap_then, h.swap x y, ih ys]
  trans a := by
    induction a with
    | nil =>
      intro b c _ _
      cases c <;> simp [cmpList]
    | cons x xs ih =>
      intro b c
      cases b with
      | nil => simp [cmpList]
      | cons y ys =>
        cases c with
        | nil => simp [cmpList]
        | cons z zs =>
          simp only [cmpList, then_ne_gt]
          intro ab bc
          rcases ab with ab | ⟨ab, ab'⟩
          · rcases bc with bc | ⟨bc, _⟩
            · exact .inl (h.ltTrans ab bc)
            · exact .inl (h.ltOfLtOfLe ab (by simp [bc]))
          · rcases bc with bc | ⟨bc, bc'⟩
            · exact .inl (h.ltOfLeOfLt (by simp [ab]) bc)
            · exact .inr ⟨h.eqTrans ab bc, ih ys zs ab' bc'⟩

end TotalPreorder

namespace StrictOrder

variable {α : Type} {cmp : α → α → Ordering}

/-- An injective key turns a strict order on keys into one on values. -/
theorem pull {β : Type} (h : StrictOrder cmp) (key : β → α)
    (injective : ∀ a b, key a = key b → a = b) :
    StrictOrder (fun a b => cmp (key a) (key b)) where
  toTotalPreorder := h.toTotalPreorder.pull key
  eq a b same := injective a b (h.eq _ _ same)

/-- The descending form of a strict order is strict. -/
theorem reverse (h : StrictOrder cmp) : StrictOrder (fun a b => cmp b a) where
  toTotalPreorder := h.toTotalPreorder.reverse
  eq a b same := (h.eq b a same).symm

/-- Lexicographic pairs of strict orders are a strict order. -/
theorem lexPair {β : Type} {second : β → β → Ordering} (h : StrictOrder cmp)
    (k : StrictOrder second) : StrictOrder (Retention.lexPair cmp second) where
  toTotalPreorder := h.toTotalPreorder.lexPair k.toTotalPreorder
  eq a b same := by
    simp only [Retention.lexPair, then_eq_eq] at same
    exact Prod.ext (h.eq _ _ same.1) (k.eq _ _ same.2)

/-- Lexicographic lists over a strict order are a strict order. -/
theorem list (h : StrictOrder cmp) : StrictOrder (cmpList cmp) where
  toTotalPreorder := h.toTotalPreorder.list
  eq a := by
    induction a with
    | nil => intro b; cases b <;> simp [cmpList]
    | cons x xs ih =>
      intro b
      cases b with
      | nil => simp [cmpList]
      | cons y ys =>
        simp only [cmpList, then_eq_eq]
        intro same
        rw [h.eq x y same.1, ih ys same.2]

end StrictOrder

/-- Natural numbers are strictly ordered. -/
theorem strictNat : StrictOrder cmpNat where
  refl a := by simp [cmpNat]
  swap a b := by
    simp only [cmpNat]
    split <;> split <;> (try split) <;> (try split) <;> simp [Ordering.swap] <;> omega
  trans a b c := by
    simp only [cmpNat]
    split <;> split <;> (try split) <;> (try split) <;> (try split) <;> simp <;> omega
  eq a b := by
    simp only [cmpNat]
    split <;> (try split) <;> simp <;> omega

/-- Integers are strictly ordered. -/
theorem strictInt : StrictOrder cmpInt where
  refl a := by simp [cmpInt]
  swap a b := by
    simp only [cmpInt]
    split <;> split <;> (try split) <;> (try split) <;> simp [Ordering.swap] <;> omega
  trans a b c := by
    simp only [cmpInt]
    split <;> split <;> (try split) <;> (try split) <;> (try split) <;> simp <;> omega
  eq a b := by
    simp only [cmpInt]
    split <;> (try split) <;> simp <;> omega

/-- Natural numbers are totally preordered. -/
theorem totalNat : TotalPreorder cmpNat := strictNat.toTotalPreorder

/-- Integers are totally preordered. -/
theorem totalInt : TotalPreorder cmpInt := strictInt.toTotalPreorder

/-! ## Stable sort -/

section Sorting

variable {α : Type} (cmp : α → α → Ordering)

/-- Inserts a value before the first element it is not greater than. -/
def insertSorted (x : α) : List α → List α
  | [] => [x]
  | y :: ys => if cmp x y = .gt then y :: insertSorted x ys else x :: y :: ys

/-- Stable ascending insertion sort: equal keys keep their input order. -/
def sort : List α → List α
  | [] => []
  | x :: xs => insertSorted cmp x (sort xs)

/-- Ascending: no element is greater than a later one. -/
def Sorted (values : List α) : Prop :=
  values.Pairwise (fun a b => cmp a b ≠ .gt)

/-- Inserts a value into a strictly ascending list, dropping it if an equal
key is already present. -/
def insertUnique (x : α) : List α → List α
  | [] => [x]
  | y :: ys =>
    match cmp x y with
    | .lt => x :: y :: ys
    | .eq => y :: ys
    | .gt => y :: insertUnique x ys

/-- Ascending sort that keeps one value per key. -/
def sortUnique : List α → List α
  | [] => []
  | x :: xs => insertUnique cmp x (sortUnique xs)

/-- Strictly ascending: every element is less than every later one. -/
def StrictSorted (values : List α) : Prop :=
  values.Pairwise (fun a b => cmp a b = .lt)

variable {cmp}

/-- Inserting adds exactly the inserted value. -/
theorem mem_insertSorted (x y : α) (values : List α) :
    y ∈ insertSorted cmp x values ↔ y = x ∨ y ∈ values := by
  induction values with
  | nil => simp [insertSorted]
  | cons z zs ih =>
    simp only [insertSorted]
    split
    · simp only [List.mem_cons, ih]
      constructor
      · rintro (h | h | h) <;> simp [h]
      · rintro (h | h | h) <;> simp [h]
    · simp

/-- Sorting neither adds nor removes values. -/
theorem mem_sort (y : α) (values : List α) : y ∈ sort cmp values ↔ y ∈ values := by
  induction values with
  | nil => simp [sort]
  | cons x xs ih => simp [sort, mem_insertSorted, ih]

/-- Inserting into an ascending list keeps it ascending. -/
theorem insertSorted_sorted (h : TotalPreorder cmp) (x : α) {values : List α}
    (sorted : Sorted cmp values) : Sorted cmp (insertSorted cmp x values) := by
  induction values with
  | nil => simp [insertSorted, Sorted]
  | cons y ys ih =>
    simp only [Sorted, List.pairwise_cons] at sorted
    simp only [insertSorted]
    split
    · rename_i gt
      simp only [Sorted, List.pairwise_cons]
      refine ⟨?_, ih sorted.2⟩
      intro z member
      rcases (mem_insertSorted x z ys).mp member with same | member
      · rw [same, h.swap x y, gt]; simp [Ordering.swap]
      · exact sorted.1 z member
    · rename_i notGt
      simp only [Sorted, List.pairwise_cons]
      refine ⟨?_, sorted⟩
      intro z member
      rcases List.mem_cons.mp member with same | member
      · rw [same]; exact notGt
      · exact h.trans x y z notGt (sorted.1 z member)

/-- The output of `sort` is ascending. -/
theorem sort_sorted (h : TotalPreorder cmp) (values : List α) : Sorted cmp (sort cmp values) := by
  induction values with
  | nil => simp [sort, Sorted]
  | cons x xs ih => exact insertSorted_sorted h x ih

/-- Sorting an ascending list changes nothing. -/
theorem sort_of_sorted {values : List α} (sorted : Sorted cmp values) :
    sort cmp values = values := by
  induction values with
  | nil => rfl
  | cons x xs ih =>
    simp only [Sorted, List.pairwise_cons] at sorted
    simp only [sort, ih sorted.2]
    cases xs with
    | nil => rfl
    | cons y ys => simp [insertSorted, sorted.1 y]

/-- Over a strict order two insertions commute. -/
theorem insertSorted_comm (h : StrictOrder cmp) (x y : α) (values : List α) :
    insertSorted cmp x (insertSorted cmp y values) =
      insertSorted cmp y (insertSorted cmp x values) := by
  have flip : ∀ a b : α, cmp a b = .gt → cmp b a ≠ .gt := by
    intro a b gt; rw [h.swap a b, gt]; simp [Ordering.swap]
  have pair : ∀ rest : List α, (if cmp x y = .gt then y :: x :: rest else x :: y :: rest) =
      (if cmp y x = .gt then x :: y :: rest else y :: x :: rest) := by
    intro rest
    cases xy : cmp x y with
    | gt => simp [flip x y xy]
    | lt => simp [h.swap x y, xy, Ordering.swap]
    | eq => have same := h.eq x y xy; subst same; simp
  induction values with
  | nil => simpa [insertSorted] using pair []
  | cons z zs ih =>
    by_cases yz : cmp y z = .gt <;> by_cases xz : cmp x z = .gt
    · simp [insertSorted, yz, xz, ih]
    · have xy : cmp x y = .lt :=
        h.ltOfLeOfLt xz (by rw [h.swap y z, yz]; rfl)
      have yx : cmp y x = .gt := by rw [h.swap x y, xy]; rfl
      simp [insertSorted, yz, xz, yx]
    · have yx : cmp y x = .lt :=
        h.ltOfLeOfLt yz (by rw [h.swap x z, xz]; rfl)
      have xy : cmp x y = .gt := by rw [h.swap y x, yx]; rfl
      simp [insertSorted, yz, xz, xy]
    · simpa [insertSorted, yz, xz] using pair (z :: zs)

/-- Over a strict order the sorted list depends only on which values are
present, not on the order they were supplied in. -/
theorem sort_perm (h : StrictOrder cmp) {first second : List α} (perm : first.Perm second) :
    sort cmp first = sort cmp second := by
  induction perm with
  | nil => rfl
  | cons x _ ih => simp [sort, ih]
  | swap x y rest => simp only [sort]; exact insertSorted_comm h y x _
  | trans _ _ ih₁ ih₂ => exact ih₁.trans ih₂

/-- `insertUnique` adds at most the inserted value. -/
theorem insertUnique_sub (x z : α) (values : List α) :
    z ∈ insertUnique cmp x values → z = x ∨ z ∈ values := by
  induction values with
  | nil => simp [insertUnique]
  | cons y ys ih =>
    simp only [insertUnique]
    split
    · simp
    · intro member; exact .inr member
    · intro member
      rcases List.mem_cons.mp member with same | member
      · exact .inr (by simp [same])
      · rcases ih member with same | member
        · exact .inl same
        · exact .inr (List.mem_cons_of_mem _ member)

/-- `sortUnique` keeps only values of its input. -/
theorem sortUnique_sub (z : α) (values : List α) :
    z ∈ sortUnique cmp values → z ∈ values := by
  induction values with
  | nil => simp [sortUnique]
  | cons x xs ih =>
    intro member
    rcases insertUnique_sub x z _ member with same | member
    · simp [same]
    · exact List.mem_cons_of_mem _ (ih member)

/-- After `insertUnique` the inserted value and every old value have an
equal-keyed value present. -/
theorem insertUnique_cover (h : TotalPreorder cmp) (x z : α) (values : List α)
    (member : z = x ∨ z ∈ values) : ∃ w ∈ insertUnique cmp x values, cmp z w = .eq := by
  induction values with
  | nil =>
    rcases member with same | member
    · exact ⟨x, by simp [insertUnique], by rw [same]; exact h.refl x⟩
    · simp at member
  | cons y ys ih =>
    simp only [insertUnique]
    split
    · rcases member with same | member
      · exact ⟨x, by simp, by rw [same]; exact h.refl x⟩
      · exact ⟨z, List.mem_cons_of_mem _ member, h.refl z⟩
    · rename_i tie
      rcases member with same | member
      · exact ⟨y, by simp, by rw [same]; exact tie⟩
      · exact ⟨z, member, h.refl z⟩
    · rcases member with same | member
      · obtain ⟨w, inside, tie⟩ := ih (.inl same)
        exact ⟨w, List.mem_cons_of_mem _ inside, tie⟩
      · rcases List.mem_cons.mp member with same | member
        · exact ⟨y, by simp, by rw [same]; exact h.refl y⟩
        · obtain ⟨w, inside, tie⟩ := ih (.inr member)
          exact ⟨w, List.mem_cons_of_mem _ inside, tie⟩

/-- Every input value has an equal-keyed value in the output of `sortUnique`. -/
theorem sortUnique_cover (h : TotalPreorder cmp) (z : α) (values : List α) (member : z ∈ values) :
    ∃ w ∈ sortUnique cmp values, cmp z w = .eq := by
  induction values with
  | nil => simp at member
  | cons x xs ih =>
    simp only [sortUnique]
    rcases List.mem_cons.mp member with same | member
    · exact insertUnique_cover h x z _ (.inl same)
    · obtain ⟨w, inside, tie⟩ := ih member
      obtain ⟨v, inside', tie'⟩ := insertUnique_cover h x w _ (.inr inside)
      exact ⟨v, inside', h.eqTrans tie tie'⟩

/-- `insertUnique` keeps a strictly ascending list strictly ascending. -/
theorem insertUnique_sorted (h : TotalPreorder cmp) (x : α) {values : List α}
    (sorted : StrictSorted cmp values) : StrictSorted cmp (insertUnique cmp x values) := by
  induction values with
  | nil => simp [insertUnique, StrictSorted]
  | cons y ys ih =>
    simp only [StrictSorted, List.pairwise_cons] at sorted
    simp only [insertUnique]
    split
    · rename_i lt
      simp only [StrictSorted, List.pairwise_cons]
      refine ⟨?_, sorted⟩
      intro z member
      rcases List.mem_cons.mp member with same | member
      · rw [same]; exact lt
      · exact h.ltTrans lt (sorted.1 z member)
    · simpa only [StrictSorted, List.pairwise_cons] using sorted
    · rename_i gt
      simp only [StrictSorted, List.pairwise_cons]
      refine ⟨?_, ih sorted.2⟩
      intro z member
      rcases insertUnique_sub x z ys member with same | member
      · rw [same, h.swap x y, gt]; rfl
      · exact sorted.1 z member

/-- The output of `sortUnique` is strictly ascending. -/
theorem sortUnique_sorted (h : TotalPreorder cmp) (values : List α) :
    StrictSorted cmp (sortUnique cmp values) := by
  induction values with
  | nil => simp [sortUnique, StrictSorted]
  | cons x xs ih => exact insertUnique_sorted h x ih

/-- `sortUnique` leaves a strictly ascending list unchanged. -/
theorem sortUnique_of_sorted {values : List α} (sorted : StrictSorted cmp values) :
    sortUnique cmp values = values := by
  induction values with
  | nil => rfl
  | cons x xs ih =>
    simp only [StrictSorted, List.pairwise_cons] at sorted
    simp only [sortUnique, ih sorted.2]
    cases xs with
    | nil => rfl
    | cons y ys => simp [insertUnique, sorted.1 y]

/-- Sorting twice is the same as sorting once. -/
theorem sortUnique_idem (h : TotalPreorder cmp) (values : List α) :
    sortUnique cmp (sortUnique cmp values) = sortUnique cmp values :=
  sortUnique_of_sorted (sortUnique_sorted h values)

end Sorting

end Hub.Retention
