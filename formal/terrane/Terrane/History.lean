import Terrane.Base
import Terrane.Relation

/-!
# Commits and their history

A commit is a record that names a tree and its parent commits by id. Commits
live in a store that maps an id to a commit and only ever gains entries. The
store accepts a commit only when every parent it names is already stored, so
the parent relation points strictly backwards in time and the graph has no
cycle. Nothing else enforces acyclicity and nothing else needs to.

This module is independent of what a tree is. The tree type `τ` is a
parameter; `fold` takes the three-way merge as a function and `blame` takes
the per-path lookup as a function.

What an implementer must do:

* Store a commit only after all of its parents (`Addable`). With ids computed
  by a hash this costs nothing extra, because a commit's bytes contain its
  parents' ids.
* Walk ancestry by following parent ids. The walk terminates because the
  graph is acyclic. The model's `ancestors` uses the number of stored commits
  as recursion fuel; `mem_ancestors` shows that is always enough.
* Compute the merge base of two heads as the set of maximal common ancestors
  (`mergeBases`). Merge only when there is exactly one (`mergeBase?`). With
  none the heads are unrelated; with several the merge is refused, never
  resolved by picking one.
* Fold a fork into a target by merging `(base, target, fork)` and writing a
  commit whose parents are `[target head, fork head]`, in that order (`fold`).
  A fold always writes this commit, also when the target has not moved since
  the fork, so the history records who accepted the fork. The target ref then
  advances to the new commit, which is a fast-forward (`fold_advances`).
* Compute blame from the graph and the trees alone (`blame`). Trees carry no
  provenance. Starting at the head, if the first parent holds the same value
  at the path, follow it — recording the commit in `carriedBy` unless every
  later parent also holds the value AND yields the exact same blame provenance
  (`blameFrom`); otherwise step to the first later parent that holds the value
  and record the commit in `carriedBy`; stop at the commit none of whose
  parents holds it. Implementations on DAGs with diamond merges MUST memoize
  `blameFrom` by commit ID so each reachable commit is evaluated at most once
  (`O(|V| + |E|)` rather than exponential in diamond depth).

Theorems:

* `Step.sound`, `reachable_sound`: every history built by adding commits is
  ranked: parents are stored and strictly older.
* `Sound.acyclic`: no commit is its own ancestor.
* `Step.grows`, `Step.reaches_iff`: a stored commit and its ancestry never
  change.
* `mem_ancestors`: the executable walk returns exactly the commit and its
  ancestors.
* `mem_mergeBases`, `mergeBase?_unique`: the executable merge base is the
  set of maximal common ancestors, and the single answer is the only one.
* `fastForward_mergeBases`: when the target is an ancestor of the fork, the
  target is the one merge base.
* `fold_ok`, `fold_advances`: what a successful fold returns, and that the
  commit built from it has both heads as ancestors.
* `descends_iff`, `commit_descends`, `fold_descends`, `rollback_not_descends`,
  `reset_not_descends`: the test for whether a ref move keeps the old head
  reachable; a commit on the head and a fold pass it, a rollback or reset
  does not.
* `blame_spec`: the introducing commit is the head or an ancestor of it and
  holds the head's value; every recorded merge in `carriedBy` lies between the
  two and carried the value across a parent disagreement (either through a
  second-or-later parent or by keeping the first parent's value when a later
  parent differed in value or blame provenance).
* `blame_introduces`: no parent of the introducing commit holds the value.
* `blame_cut_set`: general DAG cut-set property — every ancestor `t₂` of
  `head` that does not hold `head`'s value is an ancestor of at least one
  commit in `introduced :: carriedBy`.
* `build_sound`: the executable builder only produces ranked histories.
-/

namespace Terrane.History

/-- A commit. Its id is the digest (kind `commit`) of its canonical encoding,
which includes the signature. -/
structure Commit (τ : Type) where
  /-- The root directory this commit records. -/
  tree : τ
  /-- Parent commit ids, in order. None for a first commit, one for an
  ordinary commit, two for a fold: the target's head, then the fork's. -/
  parents : List Digest
  /-- The subject of the token that made the commit. -/
  author : String
  /-- Seconds since the Unix epoch, as stated by the committer. Nothing in
  the model orders commits by it. -/
  time : Nat
  /-- Free text. -/
  message : String
  /-- The id of the token the committer held. -/
  token : Digest
  /-- The public key that signed the commit: the token's holder key. -/
  signer : Bytes
  /-- The signature by `signer` over every other field. -/
  signature : Bytes

/-- The commit store: the commit stored under each id, if any. -/
abbrev Store (τ : Type) := Digest → Option (Commit τ)

variable {τ : Type}

/-! ## Ancestry -/

/-- `p` is a parent of the stored commit `c`. -/
def Parent (s : Store τ) (p c : Digest) : Prop :=
  ∃ commit, s c = some commit ∧ p ∈ commit.parents

/-- `a` is `c` or an ancestor of `c`. -/
inductive Reaches (s : Store τ) : Digest → Digest → Prop where
  /-- Every commit reaches itself. -/
  | self (c : Digest) : Reaches s c c
  /-- What reaches a parent reaches the child. -/
  | step {a p c : Digest} : Parent s p c → Reaches s a p → Reaches s a c

/-- `a` is an ancestor of `c`: it is a parent of `c` or reaches one. -/
def Ancestor (s : Store τ) (a c : Digest) : Prop :=
  ∃ p, Parent s p c ∧ Reaches s a p

/-- Reaching is transitive. -/
theorem Reaches.trans {s : Store τ} {a b c : Digest} (first : Reaches s a b)
    (second : Reaches s b c) : Reaches s a c := by
  induction second with
  | self => exact first
  | step parent _ ih => exact .step parent ih

/-- An ancestor reaches its descendant. -/
theorem Ancestor.reaches {s : Store τ} {a c : Digest} (ancestor : Ancestor s a c) :
    Reaches s a c :=
  let ⟨_, parent, reaches⟩ := ancestor
  .step parent reaches

/-! ## Adding commits -/

/-- A commit store together with the number of commits ever added to it. The
count is a bound on the length of any parent chain and serves as the fuel of
every walk; an implementation does not store it. -/
structure History (τ : Type) where
  /-- The stored commits. -/
  store : Store τ
  /-- How many commits have been added. -/
  count : Nat

/-- The history with no commits. -/
def History.empty : History τ := ⟨fun _ => none, 0⟩

/-- A commit may be added under `id` when the id is unused and every parent is
already stored. -/
def Addable (s : Store τ) (id : Digest) (commit : Commit τ) : Prop :=
  (s id).isNone = true ∧ ∀ p ∈ commit.parents, (s p).isSome = true

instance (s : Store τ) (id : Digest) (commit : Commit τ) : Decidable (Addable s id commit) := by
  unfold Addable
  infer_instance

/-- The history after storing `commit` under `id`. -/
def History.add (h : History τ) (id : Digest) (commit : Commit τ) : History τ :=
  ⟨fun x => if x = id then some commit else h.store x, h.count + 1⟩

/-- The only transition of a history: one addable commit is stored. Nothing is
ever removed or replaced here; the collector removes the bytes of unreachable
commits, which no ref's history contains. -/
inductive Step : History τ → History τ → Prop where
  | add {h : History τ} {id : Digest} {commit : Commit τ} :
    Addable h.store id commit → Step h (h.add id commit)

/-- `rank` numbers the stored commits below the count so that every parent is
stored and has a smaller number than its child. -/
def Ranked (rank : Digest → Nat) (h : History τ) : Prop :=
  ∀ id commit, h.store id = some commit →
    rank id < h.count ∧ ∀ p ∈ commit.parents, (h.store p).isSome = true ∧ rank p < rank id

/-- The invariant of a history: some ranking exists. The order in which the
commits were added is one. -/
def Sound (h : History τ) : Prop := ∃ rank, Ranked rank h

/-- The empty history is sound. -/
theorem Sound.empty : Sound (History.empty : History τ) :=
  ⟨fun _ => 0, fun _ _ stored => nomatch stored⟩

/-- Adding a commit keeps the history sound: the new commit takes the next
number, which is above all of its parents'. -/
theorem Step.sound {h h' : History τ} (step : Step h h') (sound : Sound h) : Sound h' := by
  obtain ⟨rank, ranked⟩ := sound
  cases step with
  | @add id commit addable =>
  obtain ⟨unused, parentsStored⟩ := addable
  have unused : h.store id = none := Option.isNone_iff_eq_none.mp unused
  -- A stored commit is not the new one, and its number is below the count.
  have older : ∀ p, (h.store p).isSome = true → p ≠ id ∧ rank p < h.count := by
    intro p stored
    obtain ⟨c, hc⟩ := Option.isSome_iff_exists.mp stored
    refine ⟨?_, (ranked p c hc).1⟩
    rintro rfl
    rw [unused] at hc
    exact nomatch hc
  refine ⟨fun x => if x = id then h.count else rank x, ?_⟩
  intro x c stored
  simp only [History.add] at stored ⊢
  by_cases hx : x = id
  · subst hx
    simp only [↓reduceIte, Option.some.injEq] at stored ⊢
    subst stored
    refine ⟨Nat.lt_succ_self _, fun p hp => ?_⟩
    have ⟨ne, below⟩ := older p (parentsStored p hp)
    simp [ne, parentsStored p hp, below]
  · simp only [hx, ↓reduceIte] at stored ⊢
    have ⟨below, parents⟩ := ranked x c stored
    refine ⟨Nat.lt_succ_of_lt below, fun p hp => ?_⟩
    have ⟨isStored, lower⟩ := parents p hp
    have ⟨ne, _⟩ := older p isStored
    simp [ne, isStored, lower]

/-- Every history reachable from the empty one is sound. -/
theorem reachable_sound {h : History τ} (reach : Star Step History.empty h) : Sound h :=
  Star.invariant (fun _ _ sound step => step.sound sound) reach Sound.empty

/-- A parent has a smaller rank than its child. -/
theorem Ranked.parent_lt {rank : Digest → Nat} {h : History τ} (ranked : Ranked rank h)
    {p c : Digest} (parent : Parent h.store p c) : rank p < rank c :=
  let ⟨commit, stored, mem⟩ := parent
  ((ranked c commit stored).2 p mem).2

/-- What reaches a commit is that commit or has a smaller rank. -/
theorem Ranked.reaches_le {rank : Digest → Nat} {h : History τ} (ranked : Ranked rank h)
    {a c : Digest} (reaches : Reaches h.store a c) : a = c ∨ rank a < rank c := by
  induction reaches with
  | self => exact .inl rfl
  | step parent _ ih =>
    have lower := ranked.parent_lt parent
    rcases ih with rfl | below
    · exact .inr lower
    · exact .inr (Nat.lt_trans below lower)

/-- The graph has no cycle: no commit is its own ancestor. -/
theorem Sound.acyclic {h : History τ} (sound : Sound h) (c : Digest) : ¬Ancestor h.store c c := by
  obtain ⟨rank, ranked⟩ := sound
  rintro ⟨p, parent, reaches⟩
  have lower := ranked.parent_lt parent
  rcases ranked.reaches_le reaches with rfl | below
  · exact Nat.lt_irrefl _ lower
  · exact Nat.lt_irrefl _ (Nat.lt_trans below lower)

/-- Two commits that reach each other are the same commit. -/
theorem Sound.antisymm {h : History τ} (sound : Sound h) {a b : Digest}
    (forward : Reaches h.store a b) (back : Reaches h.store b a) : a = b := by
  obtain ⟨rank, ranked⟩ := sound
  rcases ranked.reaches_le forward with eq | below
  · exact eq
  · rcases ranked.reaches_le back with eq | above
    · exact eq.symm
    · exact absurd (Nat.lt_trans below above) (Nat.lt_irrefl _)

/-- The store only grows: a stored commit stays stored, unchanged. -/
theorem Step.grows {h h' : History τ} (step : Step h h') {id : Digest} {commit : Commit τ}
    (stored : h.store id = some commit) : h'.store id = some commit := by
  cases step with
  | @add new _ addable =>
  have unused : h.store new = none := Option.isNone_iff_eq_none.mp addable.1
  have ne : id ≠ new := by
    rintro rfl
    rw [unused] at stored
    exact nomatch stored
  simp [History.add, ne, stored]

/-- Adding a commit changes the ancestry of no stored commit: what reaches it
afterwards is exactly what reached it before. Ancestry answers can be cached
forever. -/
theorem Step.reaches_iff {h h' : History τ} (step : Step h h') (sound : Sound h) {a c : Digest}
    (stored : (h.store c).isSome = true) : Reaches h'.store a c ↔ Reaches h.store a c := by
  obtain ⟨rank, ranked⟩ := sound
  constructor
  · intro reaches
    induction reaches with
    | self => exact .self _
    | step parent _ ih =>
      obtain ⟨commit, hc⟩ := Option.isSome_iff_exists.mp stored
      obtain ⟨commit', hc', mem⟩ := parent
      have same : commit' = commit := Option.some.inj (hc'.symm.trans (step.grows hc))
      subst same
      exact .step ⟨commit', hc, mem⟩ (ih ((ranked _ commit' hc).2 _ mem).1)
  · intro reaches
    induction reaches with
    | self => exact .self _
    | step parent _ ih =>
      obtain ⟨commit, hc, mem⟩ := parent
      exact .step ⟨commit, step.grows hc, mem⟩ (ih ((ranked _ commit hc).2 _ mem).1)

/-! ## Walking ancestry -/

/-- The commit `id` and its ancestors, found by following parents at most
`fuel` deep. The list may repeat an id; only membership matters. -/
def ancestors (s : Store τ) : Nat → Digest → List Digest
  | 0, id => [id]
  | fuel + 1, id =>
    id :: match s id with
      | none => []
      | some commit => commit.parents.flatMap (ancestors s fuel)

/-- Everything the walk returns reaches the starting commit, whatever the
fuel. -/
theorem ancestors_sound {s : Store τ} {a : Digest} :
    ∀ (fuel : Nat) (c : Digest), a ∈ ancestors s fuel c → Reaches s a c
  | 0, c, found => by
    rw [ancestors, List.mem_singleton] at found
    subst found
    exact .self _
  | fuel + 1, c, found => by
    rw [ancestors, List.mem_cons] at found
    rcases found with rfl | found
    · exact .self _
    · cases hc : s c with
      | none => simp [hc] at found
      | some commit =>
        simp only [hc, List.mem_flatMap] at found
        obtain ⟨p, mem, deeper⟩ := found
        exact .step ⟨commit, hc, mem⟩ (ancestors_sound fuel p deeper)

/-- The walk misses nothing once the fuel covers the starting commit's rank. -/
theorem ancestors_complete {rank : Digest → Nat} {h : History τ} (ranked : Ranked rank h)
    {a : Digest} : ∀ (fuel : Nat) (c : Digest), Reaches h.store a c → rank c ≤ fuel →
      a ∈ ancestors h.store fuel c
  | 0, c, reaches, bound => by
    cases reaches with
    | self => simp [ancestors]
    | step parent _ =>
      exact absurd (ranked.parent_lt parent) (by omega)
  | fuel + 1, c, reaches, bound => by
    cases reaches with
    | self => simp [ancestors]
    | step parent deeper =>
      have lower := ranked.parent_lt parent
      obtain ⟨commit, hc, mem⟩ := parent
      rw [ancestors, hc]
      exact List.mem_cons_of_mem _ (List.mem_flatMap.mpr
        ⟨_, mem, ancestors_complete ranked fuel _ deeper (by omega)⟩)

/-- In a sound history, the walk fuelled by the commit count returns exactly
the starting commit and its ancestors. -/
theorem mem_ancestors {h : History τ} (sound : Sound h) {a c : Digest} :
    a ∈ ancestors h.store h.count c ↔ Reaches h.store a c := by
  refine ⟨ancestors_sound _ _, fun reaches => ?_⟩
  obtain ⟨rank, ranked⟩ := sound
  cases hc : h.store c with
  | some commit =>
    exact ancestors_complete ranked _ _ reaches (Nat.le_of_lt (ranked c commit hc).1)
  | none =>
    -- An id that is not stored has no parents, so only it reaches itself.
    cases reaches with
    | self => cases h.count <;> simp [ancestors]
    | step parent _ =>
      obtain ⟨_, stored, _⟩ := parent
      rw [hc] at stored
      exact nomatch stored

/-! ## Merge bases -/

/-- `x` is a merge base of `a` and `b`: a common ancestor (or one of the two
themselves) that no other common ancestor descends from. -/
def IsMergeBase (s : Store τ) (a b x : Digest) : Prop :=
  Reaches s x a ∧ Reaches s x b ∧
    ∀ y, Reaches s y a → Reaches s y b → Reaches s x y → y = x

/-- A list without repeats, keeping the last occurrence of each id. -/
def dedup : List Digest → List Digest
  | [] => []
  | x :: rest => if x ∈ dedup rest then dedup rest else x :: dedup rest

/-- `dedup` keeps every id. -/
theorem mem_dedup {x : Digest} : ∀ {l : List Digest}, x ∈ dedup l ↔ x ∈ l
  | [] => Iff.rfl
  | y :: rest => by
    have ih := mem_dedup (x := x) (l := rest)
    rw [dedup]
    split
    · next present =>
      rw [List.mem_cons, ih]
      refine ⟨.inr, fun found => found.elim (fun eq => ?_) id⟩
      exact ih.mp (eq ▸ present)
    · rw [List.mem_cons, List.mem_cons, ih]

/-- `dedup` repeats no id. -/
theorem nodup_dedup : ∀ (l : List Digest), (dedup l).Nodup
  | [] => List.nodup_nil
  | y :: rest => by
    rw [dedup]
    split
    · exact nodup_dedup rest
    · next absent => exact List.nodup_cons.mpr ⟨absent, nodup_dedup rest⟩

/-- The merge bases of `a` and `b`, without repeats: the common ancestors
that no other common ancestor descends from. -/
def mergeBases (h : History τ) (a b : Digest) : List Digest :=
  let walk := ancestors h.store h.count
  let common := (walk a).filter fun x => decide (x ∈ walk b)
  dedup (common.filter fun x => common.all fun y => y == x || !decide (x ∈ walk y))

/-- The executable merge bases are exactly the merge bases. -/
theorem mem_mergeBases {h : History τ} (sound : Sound h) {a b x : Digest} :
    x ∈ mergeBases h a b ↔ IsMergeBase h.store a b x := by
  simp only [mergeBases, mem_dedup, List.mem_filter, List.all_eq_true, decide_eq_true_eq,
    Bool.or_eq_true, beq_iff_eq, Bool.not_eq_true', decide_eq_false_iff_not, mem_ancestors sound,
    IsMergeBase]
  constructor
  · rintro ⟨⟨ha, hb⟩, maximal⟩
    refine ⟨ha, hb, fun y ya yb xy => ?_⟩
    rcases maximal y ⟨ya, yb⟩ with eq | notBelow
    · exact eq
    · exact absurd xy notBelow
  · rintro ⟨ha, hb, maximal⟩
    refine ⟨⟨ha, hb⟩, fun y ⟨ya, yb⟩ => ?_⟩
    by_cases xy : Reaches h.store x y
    · exact .inl (maximal y ya yb xy)
    · exact .inr xy

/-- The merge base, when there is exactly one. `none` means there is none or
there are several; `mergeBases` tells which. A merge proceeds only on `some`. -/
def mergeBase? (h : History τ) (a b : Digest) : Option Digest :=
  match mergeBases h a b with
  | [x] => some x
  | _ => none

/-- The single answer of `mergeBase?` is a merge base, and the only one. -/
theorem mergeBase?_unique {h : History τ} (sound : Sound h) {a b x : Digest}
    (found : mergeBase? h a b = some x) :
    IsMergeBase h.store a b x ∧ ∀ y, IsMergeBase h.store a b y → y = x := by
  have only : mergeBases h a b = [x] := by
    unfold mergeBase? at found
    split at found
    · next y eq => rw [eq, Option.some.inj found]
    · exact nomatch found
  refine ⟨(mem_mergeBases sound).mp (by simp [only]), fun y base => ?_⟩
  have mem := (mem_mergeBases sound).mpr base
  rw [only] at mem
  exact List.mem_singleton.mp mem

/-- Whether a ref at `target` can move to `fork` without a merge: `target` is
`fork` or one of its ancestors, so nothing the target has is left behind. A
plain branch update is accepted only when this holds from the old head to the
new one. -/
def fastForward (h : History τ) (target fork : Digest) : Bool :=
  decide (target ∈ ancestors h.store h.count fork)

/-- `fastForward` decides ancestry. -/
theorem fastForward_iff {h : History τ} (sound : Sound h) {target fork : Digest} :
    fastForward h target fork = true ↔ Reaches h.store target fork := by
  rw [fastForward, decide_eq_true_eq, mem_ancestors sound]

/-- When the target is an ancestor of the fork, the target is the one merge
base. -/
theorem fastForward_mergeBases {h : History τ} (sound : Sound h) {target fork : Digest}
    (forward : fastForward h target fork = true) : mergeBases h target fork = [target] := by
  have reaches := (fastForward_iff sound).mp forward
  have member : ∀ x, x ∈ mergeBases h target fork ↔ x = target := by
    intro x
    rw [mem_mergeBases sound]
    constructor
    · rintro ⟨toTarget, _, maximal⟩
      exact (maximal target (.self _) reaches toTarget).symm
    · rintro rfl
      exact ⟨.self _, reaches, fun y toX _ fromX => sound.antisymm toX fromX⟩
  have nodup : (mergeBases h target fork).Nodup := nodup_dedup _
  match bases : mergeBases h target fork with
  | [] => exact absurd ((member target).mpr rfl) (by simp [bases])
  | [x] => rw [(member x).mp (by simp [bases])]
  | x :: y :: _ =>
    rw [bases] at nodup
    have hx := (member x).mp (by simp [bases])
    have hy := (member y).mp (by simp [bases])
    simp [hx, hy] at nodup

/-! ## Fold -/

/-- What a fold computed: the content of the commit to write. The caller adds
the author, time, message, and signature, stores the commit, and appends a
signed WAL `RefOp` advancing the target ref from the head it folded onto. If a
concurrent writer already advanced the target ref, the fold starts over from
the new head. -/
structure Folded (τ : Type) where
  /-- The merge base that was used. -/
  base : Digest
  /-- The merged tree. -/
  tree : τ
  /-- The parents of the commit to write: the target's head, then the fork's. -/
  parents : List Digest

/-- Why a fold was refused. `ε` is what the merge reports on a conflict. -/
inductive FoldError (ε : Type) where
  /-- The two heads have no common ancestor. -/
  | unrelated
  /-- The two heads have several merge bases. The fold does not choose. -/
  | ambiguous (bases : List Digest)
  /-- A head or the base is not a stored commit. -/
  | unknown
  /-- The trees conflict under the merge's policy. -/
  | conflict (detail : ε)

/-- Folds the fork's head into the target's head: checks that both heads are
stored (returning `.error .unknown` if either is missing), finds the one merge
base, merges `(base tree, target tree, fork tree)` with the given three-way
merge, and names the parents `[target, fork]`. -/
def fold {ε : Type} (merge : τ → τ → τ → Except ε τ) (h : History τ) (target fork : Digest) :
    Except (FoldError ε) (Folded τ) :=
  match h.store target, h.store fork with
  | some t, some f =>
    match mergeBases h target fork with
    | [] => .error .unrelated
    | [base] =>
      match h.store base with
      | some b =>
        match merge b.tree t.tree f.tree with
        | .ok tree => .ok ⟨base, tree, [target, fork]⟩
        | .error detail => .error (.conflict detail)
      | none => .error .unknown
    | bases => .error (.ambiguous bases)
  | _, _ => .error .unknown

/-- A successful fold used the only merge base, merged the three stored
trees in the order base, target, fork, and names the parents target first. -/
theorem fold_ok {ε : Type} {merge : τ → τ → τ → Except ε τ} {h : History τ} (sound : Sound h)
    {target fork : Digest} {folded : Folded τ} (ok : fold merge h target fork = .ok folded) :
    folded.parents = [target, fork] ∧ mergeBase? h target fork = some folded.base ∧
      IsMergeBase h.store target fork folded.base ∧
      ∃ b t f, h.store folded.base = some b ∧ h.store target = some t ∧ h.store fork = some f ∧
        merge b.tree t.tree f.tree = .ok folded.tree := by
  unfold fold at ok
  split at ok
  · next t f ht hf =>
    split at ok
    · exact nomatch ok
    · next base only =>
      have unique : mergeBase? h target fork = some base := by simp [mergeBase?, only]
      split at ok
      · next b hb =>
        split at ok
        · next tree merged =>
          cases ok
          exact ⟨rfl, unique, (mergeBase?_unique sound unique).1, b, t, f, hb, ht, hf, merged⟩
        · exact nomatch ok
      · exact nomatch ok
    · exact nomatch ok
  · exact nomatch ok

/-- Folding when either head is absent from the store fails with `.unknown`
rather than `.unrelated`. -/
theorem fold_unknown_head {ε : Type} (merge : τ → τ → τ → Except ε τ) (h : History τ)
    {target fork : Digest} (missing : h.store target = none ∨ h.store fork = none) :
    fold merge h target fork = .error .unknown := by
  rcases missing with hT | hF
  · simp [fold, hT]
  · cases hT : h.store target <;> simp [fold, hT, hF]

/-- Storing a commit with parents `[target, fork]` puts both heads in its
history, so moving the target ref to it is a fast-forward and loses nothing
of either side. -/
theorem fold_advances {h : History τ} (sound : Sound h) {id target fork : Digest}
    {commit : Commit τ} (addable : Addable h.store id commit)
    (parents : commit.parents = [target, fork]) :
    fastForward (h.add id commit) target id = true ∧ Reaches (h.add id commit).store fork id := by
  have stored : (h.add id commit).store id = some commit := by simp [History.add]
  have sound' : Sound (h.add id commit) := (Step.add addable).sound sound
  refine ⟨(fastForward_iff sound').mpr (.step ⟨commit, stored, ?_⟩ (.self _)),
    .step ⟨commit, stored, ?_⟩ (.self _)⟩ <;> simp [parents]

/-! ## Descent

A ref write that replaces one commit with another either keeps the old
commit reachable or must retain it for the collector (`Refs.retiredAfter`).
`descends` is the test the writer and the gateway both compute. -/

/-- Reaching is being the same commit or an ancestor. -/
theorem reaches_iff {s : Store τ} {a c : Digest} : Reaches s a c ↔ a = c ∨ Ancestor s a c := by
  constructor
  · intro reaches
    cases reaches with
    | self => exact .inl rfl
    | step parent deeper => exact .inr ⟨_, parent, deeper⟩
  · rintro (rfl | ancestor)
    · exact .self _
    · exact ancestor.reaches

/-- Whether `new` descends from `old`: `old` is `new` or an ancestor of it.
A ref moved from `old` to `new` then still reaches `old`. -/
def descends (h : History τ) (old new : Digest) : Bool :=
  fastForward h old new

/-- `descends` decides ancestor-or-self. -/
theorem descends_iff {h : History τ} (sound : Sound h) {old new : Digest} :
    descends h old new = true ↔ old = new ∨ Ancestor h.store old new :=
  (fastForward_iff sound).trans reaches_iff

/-- A commit descends from each of its parents. An ordinary commit on top of
the head therefore descends from the head. -/
theorem commit_descends {h : History τ} (sound : Sound h) {id head : Digest} {commit : Commit τ}
    (addable : Addable h.store id commit) (parent : head ∈ commit.parents) :
    descends (h.add id commit) head id = true :=
  (fastForward_iff ((Step.add addable).sound sound)).mpr
    (.step ⟨commit, by simp [History.add], parent⟩ (.self _))

/-- A fold's commit descends from the target's head and from the fork's. -/
theorem fold_descends {h : History τ} (sound : Sound h) {id target fork : Digest}
    {commit : Commit τ} (addable : Addable h.store id commit)
    (parents : commit.parents = [target, fork]) :
    descends (h.add id commit) target id = true ∧ descends (h.add id commit) fork id = true :=
  ⟨commit_descends sound addable (by simp [parents]),
    commit_descends sound addable (by simp [parents])⟩

/-- Moving a ref back to an ancestor of its head (a rollback or a reset) does
not descend: the old head is no longer reachable and must be retained. -/
theorem rollback_not_descends {h : History τ} (sound : Sound h) {old new : Digest}
    (back : Ancestor h.store new old) : descends h old new = false := by
  refine Bool.eq_false_iff.mpr fun forward => ?_
  obtain ⟨p, parent, toParent⟩ := back
  exact sound.acyclic old ⟨p, parent, ((fastForward_iff sound).mp forward).trans toParent⟩

/-- Moving a ref to a commit that does not reach the old head (a reset to an
unrelated or sibling commit) does not descend. -/
theorem reset_not_descends {h : History τ} (sound : Sound h) {old new : Digest}
    (apart : ¬Reaches h.store old new) : descends h old new = false :=
  Bool.eq_false_iff.mpr fun forward => apart ((fastForward_iff sound).mp forward)

/-! ## Blame -/

variable {ν : Type}

/-- The value at `path` in the tree of commit `id`. `entryAt` is the tree's
lookup; `none` means the path is absent or the commit is not stored. -/
def valueAt (s : Store τ) (entryAt : τ → Path → Option ν) (id : Digest) (path : Path) :
    Option ν :=
  (s id).bind fun commit => entryAt commit.tree path

/-- The answer to a blame query. -/
structure Blame where
  /-- The commit that introduced the value: it holds the value and none of
  its parents does. -/
  introduced : Digest
  /-- The merge commits that carried the value towards the head across a parent
  disagreement, newest first: either the merge took the value through a second
  or later parent, or it kept the first parent's value while at least one later
  parent disagreed on `path`. -/
  carriedBy : List Digest
  deriving DecidableEq, Repr

/-- Walks back from `c`, which holds `value` at `path`. When the first parent
holds the value, the walk follows it, recording `c` in `carriedBy` unless EVERY
later parent also holds `value` AND has the exact same blame provenance
(`blameFrom ... q == earlier`). Requiring equal provenance across all parents
blocks the agreeing-parents evil revert-merge attack (`T1 → T2 → U_rev`,
`U_m = [T1, U_rev]`) while leaving unanimous same-origin merges clean.
Otherwise it follows the first later parent that holds it and records `c` in
`carriedBy`. When no parent holds the value, `c` introduced it.

**Implementation note for Rust implementers:** Because the unanimous-merge
check evaluates `blameFrom` on every parent of a merge commit, a naive
unmemoized recursion takes exponential time on chains of diamond merges.
Implementations MUST memoize `blameFrom` by commit ID (`HashMap<Digest, Blame>`)
for a given `(path, value)` query, giving linear `O(|V| + |E|)` time over the
reachable commit DAG. -/
def blameFrom [DecidableEq ν] (s : Store τ) (entryAt : τ → Path → Option ν) (path : Path)
    (value : ν) : Nat → Digest → Blame
  | 0, c => ⟨c, []⟩
  | fuel + 1, c =>
    let holds := fun p => decide (valueAt s entryAt p path = some value)
    match s c with
    | none => ⟨c, []⟩
    | some commit =>
      match commit.parents with
      | [] => ⟨c, []⟩
      | first :: others =>
        if holds first then
          let earlier := blameFrom s entryAt path value fuel first
          if others.all (fun q => holds q && blameFrom s entryAt path value fuel q == earlier) then
            earlier
          else ⟨earlier.introduced, c :: earlier.carriedBy⟩
        else
          match others.find? holds with
          | none => ⟨c, []⟩
          | some p =>
            let earlier := blameFrom s entryAt path value fuel p
            ⟨earlier.introduced, c :: earlier.carriedBy⟩

/-- Blame for `path` at `head`: `none` when the path is absent there. -/
def blame [DecidableEq ν] (h : History τ) (entryAt : τ → Path → Option ν) (head : Digest)
    (path : Path) : Option Blame :=
  (valueAt h.store entryAt head path).map fun value =>
    blameFrom h.store entryAt path value h.count head

/-- The merge `m` carried a value from `origin` towards `head`: `m` is `head`
or an ancestor of it, `m` is a merge commit (`2 ≤ commit.parents.length`), and
`origin` reaches one of `m`'s parents. -/
def Carried (s : Store τ) (origin m head : Digest) : Prop :=
  Reaches s m head ∧
    ∃ commit p, s m = some commit ∧ 2 ≤ commit.parents.length ∧
      p ∈ commit.parents ∧ Reaches s origin p

/-- What every blame walk guarantees, whatever the fuel. -/
theorem blameFrom_spec [DecidableEq ν] {s : Store τ} {entryAt : τ → Path → Option ν} {path : Path}
    {value : ν} : ∀ (fuel : Nat) (c : Digest), valueAt s entryAt c path = some value →
      let found := blameFrom s entryAt path value fuel c
      Reaches s found.introduced c ∧ valueAt s entryAt found.introduced path = some value ∧
        ∀ m ∈ found.carriedBy, Carried s found.introduced m c
  | 0, c, holds => ⟨.self c, holds, fun _ mem => nomatch mem⟩
  | fuel + 1, c, holds => by
    have stay : Reaches s c c ∧ valueAt s entryAt c path = some value ∧
        ∀ m ∈ ([] : List Digest), Carried s c m c := ⟨.self c, holds, fun _ mem => nomatch mem⟩
    simp only [blameFrom]
    split
    · exact stay
    · next commit hc =>
      split
      · exact stay
      · next first others parents =>
        split
        · next firstHolds =>
          have parent : Parent s first c := ⟨commit, hc, by simp [parents]⟩
          have ⟨reaches, same, carried⟩ :=
            blameFrom_spec fuel first (of_decide_eq_true firstHolds)
          split
          · exact ⟨.step parent reaches, same, fun m mem =>
              let ⟨between, later⟩ := carried m mem
              ⟨.step parent between, later⟩⟩
          · next disagree =>
            have hOthersNonempty : others ≠ [] := by
              intro hNil
              simp [hNil] at disagree
            have hLen : 2 ≤ commit.parents.length := by
              rw [parents]
              cases others with
              | nil => exact absurd rfl hOthersNonempty
              | cons _ _ => simp
            refine ⟨.step parent reaches, same, fun m inList => ?_⟩
            rcases List.mem_cons.mp inList with rfl | inEarlier
            · exact ⟨.self _, commit, first, hc, hLen, by simp [parents], reaches⟩
            · have ⟨between, later⟩ := carried m inEarlier
              exact ⟨.step parent between, later⟩
        · split
          · exact stay
          · next p found =>
            have mem : p ∈ others := List.mem_of_find?_eq_some found
            have parent : Parent s p c := ⟨commit, hc, by simp [parents, mem]⟩
            have hLen : 2 ≤ commit.parents.length := by
              rw [parents]
              cases others with
              | nil => cases mem
              | cons _ _ => simp
            have pHolds : valueAt s entryAt p path = some value := by
              simpa using List.find?_some found
            have ⟨reaches, same, carried⟩ := blameFrom_spec fuel p pHolds
            refine ⟨.step parent reaches, same, fun m inList => ?_⟩
            rcases List.mem_cons.mp inList with rfl | inEarlier
            · exact ⟨.self _, commit, p, hc, hLen, by simp [parents, mem], reaches⟩
            · have ⟨between, later⟩ := carried m inEarlier
              exact ⟨.step parent between, later⟩

/-- In a ranked history, `blameFrom` is independent of fuel once `rank c ≤ fuel`.
Supplying any fuel covering `rank c` (in particular any `fuel ≥ h.count` for a
stored commit) yields the exact same `Blame`. -/
theorem blameFrom_fuel_irrel [DecidableEq ν] {rank : Digest → Nat} {h : History τ}
    (ranked : Ranked rank h) {entryAt : τ → Path → Option ν} {path : Path} {value : ν} :
    ∀ (f₁ f₂ : Nat) (c : Digest), rank c ≤ f₁ → rank c ≤ f₂ →
      blameFrom h.store entryAt path value f₁ c = blameFrom h.store entryAt path value f₂ c
  | 0, 0, _, _, _ => rfl
  | 0, f₂ + 1, c, h₁, _ => by
    simp only [blameFrom]
    cases hc : h.store c with
    | none => rfl
    | some commit =>
      cases hp : commit.parents with
      | nil => simp [hp]
      | cons first others =>
        have hLt := ((ranked c commit hc).2 first (by simp [hp])).2
        omega
  | f₁ + 1, 0, c, _, h₂ => by
    simp only [blameFrom]
    cases hc : h.store c with
    | none => rfl
    | some commit =>
      cases hp : commit.parents with
      | nil => simp [hp]
      | cons first others =>
        have hLt := ((ranked c commit hc).2 first (by simp [hp])).2
        omega
  | f₁ + 1, f₂ + 1, c, h₁, h₂ => by
    simp only [blameFrom]
    cases hc : h.store c with
    | none => rfl
    | some commit =>
      cases hp : commit.parents with
      | nil => simp [hp]
      | cons first others =>
        simp only [hp]
        have hLower : ∀ q ∈ commit.parents, rank q ≤ f₁ ∧ rank q ≤ f₂ := fun q mem => by
          have hLt := ((ranked c commit hc).2 q mem).2
          omega
        have hFirstEq := blameFrom_fuel_irrel ranked (entryAt := entryAt) (path := path) (value := value)
          f₁ f₂ first (hLower first (by simp [hp])).1 (hLower first (by simp [hp])).2
        have hAllExt : ∀ (l : List Digest) (p q : Digest → Bool),
            (∀ x ∈ l, p x = q x) → l.all p = l.all q := by
          intro l p q hExt
          induction l with
          | nil => rfl
          | cons o os ih =>
            simp only [List.all_cons, hExt o List.mem_cons_self,
              ih (fun x hx => hExt x (List.mem_cons_of_mem _ hx))]
        have hAllEq :
            others.all (fun q => decide (valueAt h.store entryAt q path = some value) &&
              (blameFrom h.store entryAt path value f₁ q ==
                blameFrom h.store entryAt path value f₁ first)) =
            others.all (fun q => decide (valueAt h.store entryAt q path = some value) &&
              (blameFrom h.store entryAt path value f₂ q ==
                blameFrom h.store entryAt path value f₂ first)) := by
          refine hAllExt others _ _ fun q hq => ?_
          have hqEq := blameFrom_fuel_irrel ranked (entryAt := entryAt) (path := path) (value := value)
            f₁ f₂ q (hLower q (by simp [hp, hq])).1 (hLower q (by simp [hp, hq])).2
          rw [hqEq, hFirstEq]
        by_cases hFirst : decide (valueAt h.store entryAt first path = some value) = true
        · simp only [hFirst, ↓reduceIte]
          rw [hAllEq, hFirstEq]
        · simp only [hFirst]
          cases hFind : others.find? (fun q => decide (valueAt h.store entryAt q path = some value)) with
          | none => simp
          | some q =>
            have hqMem : q ∈ others := List.mem_of_find?_eq_some hFind
            have hqEq := blameFrom_fuel_irrel ranked (entryAt := entryAt) (path := path) (value := value)
              f₁ f₂ q (hLower q (by simp [hp, hqMem])).1 (hLower q (by simp [hp, hqMem])).2
            simp [hqEq]

/-- With fuel covering the rank of the starting commit, the walk stops only
at a commit none of whose parents holds the value. -/
theorem blameFrom_introduces [DecidableEq ν] {rank : Digest → Nat} {h : History τ}
    (ranked : Ranked rank h) {entryAt : τ → Path → Option ν} {path : Path} {value : ν} :
    ∀ (fuel : Nat) (c : Digest), rank c ≤ fuel →
      ∀ p, Parent h.store p (blameFrom h.store entryAt path value fuel c).introduced →
        valueAt h.store entryAt p path ≠ some value
  | 0, c, bound, p, parent => absurd (ranked.parent_lt parent) (by simp only [blameFrom]; omega)
  | fuel + 1, c, bound, p, parent => by
    simp only [blameFrom] at parent
    split at parent
    · next hc =>
      obtain ⟨_, stored, _⟩ := parent
      rw [hc] at stored
      exact nomatch stored
    · next commit hc =>
      split at parent
      · next parents =>
        obtain ⟨commit', stored, mem⟩ := parent
        rw [hc, Option.some.injEq] at stored
        rw [← stored, parents] at mem
        exact nomatch mem
      · next first others parents =>
        have lower : ∀ q ∈ commit.parents, rank q ≤ fuel := fun q mem =>
          have := ((ranked c commit hc).2 q mem).2
          by omega
        split at parent
        · split at parent
          · exact blameFrom_introduces ranked fuel first (lower first (by simp [parents])) p parent
          · exact blameFrom_introduces ranked fuel first (lower first (by simp [parents])) p parent
        · next firstMisses =>
          split at parent
          · next noneHolds =>
            obtain ⟨commit', stored, mem⟩ := parent
            rw [hc, Option.some.injEq] at stored
            rw [← stored, parents] at mem
            rcases List.mem_cons.mp mem with rfl | inOthers
            · exact fun holds => firstMisses (decide_eq_true holds)
            · exact fun holds =>
                List.find?_eq_none.mp noneHolds p inOthers (decide_eq_true holds)
          · next q found =>
            have mem : q ∈ others := List.mem_of_find?_eq_some found
            exact blameFrom_introduces ranked fuel q (lower q (by simp [parents, mem])) p parent

/-- Blame answers with a commit that is the head or an ancestor of it and
whose value at the path equals the head's. Every merge it lists in `carriedBy`
lies on the way from that commit to the head and carried the value across a
parent disagreement (either through a second-or-later parent or by keeping the
first parent's value when a later parent differed in value or blame provenance). -/
theorem blame_spec [DecidableEq ν] {h : History τ} {entryAt : τ → Path → Option ν} {head : Digest}
    {path : Path} {found : Blame} (answer : blame h entryAt head path = some found) :
    Reaches h.store found.introduced head ∧
      valueAt h.store entryAt found.introduced path = valueAt h.store entryAt head path ∧
      (valueAt h.store entryAt head path).isSome = true ∧
      ∀ m ∈ found.carriedBy, Carried h.store found.introduced m head := by
  unfold blame at answer
  cases holds : valueAt h.store entryAt head path with
  | none => simp [holds] at answer
  | some value =>
    rw [holds, Option.map_some, Option.some.injEq] at answer
    have ⟨reaches, same, carried⟩ := blameFrom_spec h.count head holds
    rw [answer] at reaches same carried
    exact ⟨reaches, same, rfl, carried⟩

/-- In a sound history, no parent of the introducing commit holds the head's
value: the answer is where the value first appeared on the walked line. -/
theorem blame_introduces [DecidableEq ν] {h : History τ} (sound : Sound h)
    {entryAt : τ → Path → Option ν} {head : Digest} {path : Path} {found : Blame}
    (answer : blame h entryAt head path = some found) {p : Digest}
    (parent : Parent h.store p found.introduced) :
    valueAt h.store entryAt p path ≠ valueAt h.store entryAt head path := by
  obtain ⟨rank, ranked⟩ := sound
  unfold blame at answer
  cases holds : valueAt h.store entryAt head path with
  | none => simp [holds] at answer
  | some value =>
    rw [holds, Option.map_some, Option.some.injEq] at answer
    -- The head holds a value, so it is stored and its rank is below the count.
    cases stored : h.store head with
    | none => simp [valueAt, stored] at holds
    | some commit =>
      have bound := Nat.le_of_lt (ranked head commit stored).1
      exact blameFrom_introduces ranked h.count head bound p (answer ▸ parent)

/-- General DAG cut-set helper on `blameFrom`: with fuel covering `rank c`,
every ancestor `t₂` of `c` that does not hold `value` at `path` is an ancestor
of at least one commit in `found.introduced :: found.carriedBy`. -/
theorem blameFrom_cut_set [DecidableEq ν] {rank : Digest → Nat} {h : History τ}
    (ranked : Ranked rank h) {entryAt : τ → Path → Option ν} {path : Path} {value : ν} :
    ∀ (fuel : Nat) (c : Digest), rank c ≤ fuel →
      ∀ t₂, Ancestor h.store t₂ c → valueAt h.store entryAt t₂ path ≠ some value →
      ∃ m ∈ (blameFrom h.store entryAt path value fuel c).introduced ::
            (blameFrom h.store entryAt path value fuel c).carriedBy,
        Ancestor h.store t₂ m
  | 0, c, bound, t₂, anc, _ => by
    obtain ⟨p, parent, _⟩ := anc
    exact absurd (ranked.parent_lt parent) (by omega)
  | fuel + 1, c, bound, t₂, anc, differs => by
    obtain ⟨p, ⟨commit, hc, hpMem⟩, hReach⟩ := anc
    have hAncC : Ancestor h.store t₂ c := ⟨p, ⟨commit, hc, hpMem⟩, hReach⟩
    cases hParents : commit.parents with
    | nil =>
      rw [hParents] at hpMem
      cases hpMem
    | cons first others =>
      simp only [blameFrom, hc, hParents]
      cases hFirst : decide (valueAt h.store entryAt first path = some value) with
      | true =>
        simp only [↓reduceIte]
        cases hUnan :
            others.all (fun q => decide (valueAt h.store entryAt q path = some value) &&
              (blameFrom h.store entryAt path value fuel q ==
                blameFrom h.store entryAt path value fuel first)) with
        | true =>
          simp only [↓reduceIte]
          rw [hParents] at hpMem
          have hpRank : rank p ≤ fuel := by
            have := ((ranked c commit hc).2 p (hParents ▸ hpMem)).2
            omega
          have ⟨hpHolds, hpBlame⟩ :
              valueAt h.store entryAt p path = some value ∧
                blameFrom h.store entryAt path value fuel p =
                  blameFrom h.store entryAt path value fuel first := by
            rcases List.mem_cons.mp hpMem with rfl | hpOthers
            · exact ⟨of_decide_eq_true hFirst, rfl⟩
            · have hAll := List.all_eq_true.mp hUnan p hpOthers
              simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hAll
              exact hAll
          have hAncP : Ancestor h.store t₂ p := by
            cases hReach with
            | self => exact absurd hpHolds differs
            | step parent' reach' => exact ⟨_, parent', reach'⟩
          have ih := blameFrom_cut_set ranked fuel p hpRank t₂ hAncP differs
          rw [hpBlame] at ih
          exact ih
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          exact ⟨c, List.mem_cons_of_mem _ List.mem_cons_self, hAncC⟩
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        cases hFind : others.find? (fun q => decide (valueAt h.store entryAt q path = some value)) with
        | none =>
          exact ⟨c, List.mem_cons_self, hAncC⟩
        | some q =>
          exact ⟨c, List.mem_cons_of_mem _ List.mem_cons_self, hAncC⟩

/-- **General DAG Cut-Set Theorem (`blame_cut_set`):**
In any sound history, if `blame h entryAt head path = some found`, then EVERY
ancestor `t₂` of `head` that does not hold `head`'s value at `path` (e.g., an
override, revert, or deletion `T2` on ANY branch of an arbitrary DAG) is an
ancestor of at least one commit in `found.introduced :: found.carriedBy`.
Thus no untrusted merge or revert-merge anywhere in the DAG can resurrect an
older value past `t₂` without placing at least one commit descending from `t₂`
in `found.introduced :: found.carriedBy` for `Trust.Selector.Admits` to check. -/
theorem blame_cut_set [DecidableEq ν] {h : History τ} (sound : Sound h)
    {entryAt : τ → Path → Option ν} {head : Digest} {path : Path} {found : Blame}
    (answer : blame h entryAt head path = some found)
    {t₂ : Digest} (anc : Ancestor h.store t₂ head)
    (differs : valueAt h.store entryAt t₂ path ≠ valueAt h.store entryAt head path) :
    ∃ m ∈ found.introduced :: found.carriedBy, Ancestor h.store t₂ m := by
  obtain ⟨rank, ranked⟩ := sound
  unfold blame at answer
  cases holds : valueAt h.store entryAt head path with
  | none => simp [holds] at answer
  | some value =>
    rw [holds, Option.map_some, Option.some.injEq] at answer
    rw [holds] at differs
    cases stored : h.store head with
    | none => simp [valueAt, stored] at holds
    | some commit =>
      have bound := Nat.le_of_lt (ranked head commit stored).1
      rw [← answer]
      exact blameFrom_cut_set ranked h.count head bound t₂ anc differs

/-! ## Building a history -/

/-- Stores a commit if it is addable. -/
def History.add? (h : History τ) (id : Digest) (commit : Commit τ) : Option (History τ) :=
  if Addable h.store id commit then some (h.add id commit) else none

/-- Stores commits in the order given. Fails with the id of the first commit
that is a duplicate or names a parent not stored before it. -/
def build (h : History τ) : List (Digest × Commit τ) → Except Digest (History τ)
  | [] => .ok h
  | (id, commit) :: rest =>
    match h.add? id commit with
    | some next => build next rest
    | none => .error id

/-- A history built from a sound one is sound. -/
theorem build_sound : ∀ {h : History τ} {commits : List (Digest × Commit τ)} {built : History τ},
    Sound h → build h commits = .ok built → Sound built
  | _, [], _, sound, ok => by
    cases ok
    exact sound
  | h, (id, commit) :: rest, _, sound, ok => by
    rw [build] at ok
    cases added : h.add? id commit with
    | none => simp [added] at ok
    | some next =>
      rw [added] at ok
      unfold History.add? at added
      split at added
      · next addable =>
        cases added
        exact build_sound ((Step.add addable).sound sound) ok
      · exact nomatch added

end Terrane.History
