import Terrane.Store

/-!
# Publishing a commit

A writer that has built a commit makes it visible in a fixed order:

1. For each object of the commit, ask the store `has`. An object the store
   resolves is skipped. The rest are split into a data pack (chunks) and a
   metadata pack (manifests, nodes, commits), so that walking history never
   downloads file bytes.
2. Upload each pack, then its index. An object becomes resolvable only when
   both exist.
3. Swap the ref from the value the writer started from to the new commit.
   The gateway accepts the swap only if the ref still holds that value and
   everything reachable from the new commit is resolvable.

`procedure` is that order as a list of `Effect`s, and `apply` is what the
store does with each. A crash is the procedure cut short: the store has seen
some prefix of the effects and nothing else.

The ref swap is the only effect that changes what a reader sees, and it is
last. So a crash anywhere leaves every ref as it was; what the crash leaves
behind is packs that no ref needs, which the collector removes in its normal
cycle (`Terrane.Collect`). A pack is named by the digest of its bytes, which
this module models by letting a pack be its member list; uploading it again
is a no-op, so a writer recovers from a crash by running the whole procedure
again from the first `has`.

This module holds one writer and no collector. `Terrane.Collect` proves the
same closure property when writers and the collector interleave; there the
`has` answers also start the writer's commit window.
`Terrane.Collect.Writer` reads this procedure's effects as steps of that
protocol and proves they are allowed, so the collector's guarantee covers a
publishing writer.

## Theorems

* `held_iff_resolvable`: the store's `Held` is `Store.Resolvable` of its pack view.
* `plan_covers`: every object the store lacks is in a planned pack.
* `put_idempotent`: a repeated or late duplicate upload changes nothing.
* `run_closed`: no sequence of effects breaks the closure invariant.
* `crash_safe`: after any prefix of the procedure the closure invariant holds and each ref is unchanged or names the new commit.
* `crash_residue`: after a crash before the swap, no ref moved and the store as it was before still serves every ref; the new packs are needed by nothing.
* `procedure_completes`: run to the end against truthful `has` answers, the procedure moves the ref.
* `rerun_after_crash`: after a crash at any point, running the procedure again from fresh `has` answers ends with the ref at the new commit.
-/

namespace Terrane.Publish

open Terrane.Store

/-- One request of a publishing writer. -/
inductive Effect (α ρ : Type) where
  /-- Upload the pack holding these objects. -/
  | putPack (members : List α)
  /-- Upload the index of the pack holding these objects. -/
  | putIndex (members : List α)
  /-- Swap a ref from `expect` to `commit`. -/
  | swapRef (ref : ρ) (expect : Option α) (commit : α)
  deriving DecidableEq, Repr

/-- The store as one writer sees it. A pack is identified by its content, so
it is represented by the list of objects it holds. -/
structure State (α ρ : Type) where
  /-- The pack objects that exist. -/
  packs : List (List α)
  /-- The index objects that exist, each naming its pack by content. -/
  indexes : List (List α)
  /-- The commit each ref names. -/
  refs : ρ → Option α

variable {α ρ : Type} {g : Graph α} {fuel : Nat}

/-- The store resolves an object: an index lists it and that index's pack
exists. -/
def Held (s : State α ρ) (o : α) : Prop :=
  ∃ members ∈ s.indexes, members ∈ s.packs ∧ o ∈ members

/-- The closure invariant: everything reachable from every ref is held. -/
def Closed (g : Graph α) (s : State α ρ) : Prop :=
  ∀ r c, s.refs r = some c → ∀ o, Reachable g [c] o → Held s o

/-- `t` has every pack and index of `s`. -/
def Grows (s t : State α ρ) : Prop :=
  (∀ members ∈ s.packs, members ∈ t.packs) ∧ (∀ members ∈ s.indexes, members ∈ t.indexes)

/-- A store has its own packs and indexes. -/
theorem Grows.refl (s : State α ρ) : Grows s s :=
  ⟨fun _ h => h, fun _ h => h⟩

/-- Growth composes. -/
theorem Grows.trans {s t u : State α ρ} (first : Grows s t) (second : Grows t u) : Grows s u :=
  ⟨fun m h => second.1 m (first.1 m h), fun m h => second.2 m (first.2 m h)⟩

/-- Adding packs and indexes keeps every object held. -/
theorem Held.mono {s t : State α ρ} {o : α} (grows : Grows s t) (h : Held s o) : Held t o :=
  let ⟨members, indexed, packed, ho⟩ := h
  ⟨members, grows.2 members indexed, grows.1 members packed, ho⟩

section Run

variable [DecidableEq α] [DecidableEq ρ]

/-- `Held` is decided by looking through the indexes. -/
instance (s : State α ρ) (o : α) : Decidable (Held s o) := by
  unfold Held; infer_instance

/-- The store's packs in the form `Store.Resolvable` reads: every indexed
pack that exists, with no tombstone. -/
def State.view (s : State α ρ) : List (Pack (List α) α) :=
  (s.indexes.filter fun members => decide (members ∈ s.packs)).map fun members =>
    ⟨members, members, 0, none⟩

omit [DecidableEq ρ] in
/-- `Held` is `has`: resolvability over the store's pack view. -/
theorem held_iff_resolvable {s : State α ρ} {o : α} : Held s o ↔ Resolvable s.view o := by
  simp only [Held, Resolvable, State.view, List.mem_map, List.mem_filter, decide_eq_true_eq]
  constructor
  · rintro ⟨members, indexed, packed, ho⟩
    exact ⟨_, ⟨members, ⟨indexed, packed⟩, rfl⟩, rfl, ho⟩
  · rintro ⟨p, ⟨members, ⟨indexed, packed⟩, rfl⟩, _, ho⟩
    exact ⟨members, indexed, packed, ho⟩

/-- The gateway's decision on a ref swap: the ref holds the expected value
and every object reachable from the new commit is held. A walk that runs out
of fuel refuses. -/
def accepts (g : Graph α) (fuel : Nat) (s : State α ρ) (r : ρ) (expect : Option α) (c : α) :
    Bool :=
  decide (s.refs r = expect) &&
    match closure? g fuel [c] with
    | some objects => objects.all fun o => decide (Held s o)
    | none => false

/-- What the store does with one effect. Packs and indexes are create-once:
a second upload of either changes nothing. A refused swap changes nothing. -/
def apply (g : Graph α) (fuel : Nat) (s : State α ρ) : Effect α ρ → State α ρ
  | .putPack members =>
    if members ∈ s.packs then s else { s with packs := s.packs ++ [members] }
  | .putIndex members =>
    if members ∈ s.indexes then s else { s with indexes := s.indexes ++ [members] }
  | .swapRef r expect c =>
    if accepts g fuel s r expect c then
      { s with refs := fun x => if x = r then some c else s.refs x }
    else s

/-- The store after a sequence of effects. -/
def run (g : Graph α) (fuel : Nat) (s : State α ρ) (effects : List (Effect α ρ)) : State α ρ :=
  effects.foldl (apply g fuel) s

/-- The packs of one commit: the objects the store does not have, data and
metadata apart, leaving out a pack that would be empty. -/
def plan (isData : α → Bool) (present : α → Bool) (objects : List α) : List (List α) :=
  let missing := objects.filter fun o => !present o
  [missing.filter isData, missing.filter fun o => !isData o].filter fun members =>
    !members.isEmpty

omit [DecidableEq α] [DecidableEq ρ] in
/-- Every object the store does not have is in one of the planned packs. -/
theorem plan_covers (isData : α → Bool) {present : α → Bool} {objects : List α} {o : α}
    (ho : o ∈ objects) (missing : present o = false) :
    ∃ members ∈ plan isData present objects, o ∈ members := by
  let members := (objects.filter fun o => !present o).filter fun x => isData x == isData o
  have inside : o ∈ members :=
    List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨ho, by simp [missing]⟩, by simp⟩
  refine ⟨members, ?_, inside⟩
  have nonempty : (!members.isEmpty) = true := by
    cases h : members with
    | nil => rw [h] at inside; cases inside
    | cons _ _ => rfl
  refine List.mem_filter.mpr ⟨?_, nonempty⟩
  cases data : isData o with
  | true =>
    refine List.mem_cons.mpr (.inl ?_)
    show List.filter _ _ = List.filter _ _
    exact List.filter_congr fun x _ => by simp [data]
  | false =>
    refine List.mem_cons_of_mem _ (List.mem_singleton.mpr ?_)
    show List.filter _ _ = List.filter _ _
    exact List.filter_congr fun x _ => by simp [data]

/-- The effects that publish commit `c` on ref `r`, in order. `objects` are
the objects of the commit, `present` the store's `has` answers for them, and
`isData` tells chunks from metadata. -/
def procedure (isData : α → Bool) (present : α → Bool) (objects : List α) (r : ρ)
    (expect : Option α) (c : α) : List (Effect α ρ) :=
  ((plan isData present objects).flatMap fun members => [.putPack members, .putIndex members]) ++
    [.swapRef r expect c]

/-- The packs none of whose objects is in `reached`. With `reached` the
closure of every ref, these are the packs a crash left behind and the
collector will remove. -/
def residue (s : State α ρ) (reached : List α) : List (List α) :=
  s.packs.filter fun members => members.all fun o => decide (o ∉ reached)

omit [DecidableEq ρ] in
/-- An accepted swap saw the expected value and a held closure. -/
theorem accepts_spec {s : State α ρ} {r : ρ} {expect : Option α} {c : α}
    (h : accepts g fuel s r expect c = true) :
    s.refs r = expect ∧ ∀ o, Reachable g [c] o → Held s o := by
  simp only [accepts, Bool.and_eq_true, decide_eq_true_eq] at h
  refine ⟨h.1, fun o reach => ?_⟩
  have all := h.2
  split at all
  · rename_i objects walked
    exact of_decide_eq_true (List.all_eq_true.mp all o ((closure?_spec walked o).mpr reach))
  · cases all

/-- No effect removes a pack or an index. -/
theorem apply_grows (s : State α ρ) (e : Effect α ρ) : Grows s (apply g fuel s e) := by
  cases e with
  | putPack members =>
    simp only [apply]
    split
    · exact Grows.refl s
    · exact ⟨fun _ h => List.mem_append_left _ h, fun _ h => h⟩
  | putIndex members =>
    simp only [apply]
    split
    · exact Grows.refl s
    · exact ⟨fun _ h => h, fun _ h => List.mem_append_left _ h⟩
  | swapRef r expect c =>
    simp only [apply]
    split <;> exact Grows.refl _

/-- No sequence of effects removes a pack or an index. -/
theorem run_grows (effects : List (Effect α ρ)) (s : State α ρ) :
    Grows s (run g fuel s effects) := by
  induction effects generalizing s with
  | nil => exact Grows.refl s
  | cons e rest ih => exact (apply_grows s e).trans (ih _)

/-- A ref changes only by an accepted swap of that ref. -/
theorem apply_refs (s : State α ρ) (e : Effect α ρ) (r : ρ) :
    (apply g fuel s e).refs r = s.refs r ∨
      ∃ expect c, e = .swapRef r expect c ∧ (apply g fuel s e).refs r = some c := by
  cases e with
  | putPack members => simp only [apply]; split <;> exact .inl rfl
  | putIndex members => simp only [apply]; split <;> exact .inl rfl
  | swapRef r' expect c =>
    simp only [apply]
    split
    · by_cases same : r = r'
      · subst same
        exact .inr ⟨expect, c, rfl, by simp⟩
      · exact .inl (by simp [same])
    · exact .inl rfl

/-- Uploading a pack or an index a second time changes nothing, so a retry
and a late duplicate request are harmless. -/
theorem put_idempotent (s : State α ρ) (members : List α) :
    apply g fuel (apply g fuel s (.putPack members)) (.putPack members) =
        apply g fuel s (.putPack members) ∧
      apply g fuel (apply g fuel s (.putIndex members)) (.putIndex members) =
        apply g fuel s (.putIndex members) := by
  constructor
  · by_cases present : members ∈ s.packs <;> simp [apply, present]
  · by_cases present : members ∈ s.indexes <;> simp [apply, present]

/-- No effect breaks the closure invariant: uploads only add, and the
gateway refuses a swap whose closure is not held. -/
theorem apply_closed {s : State α ρ} (closed : Closed g s) (e : Effect α ρ) :
    Closed g (apply g fuel s e) := by
  intro r c hc o reach
  rcases apply_refs (g := g) (fuel := fuel) s e r with same | ⟨expect, c', rfl, moved⟩
  · exact (closed r c (same ▸ hc) o reach).mono (apply_grows s e)
  · have new : c' = c := Option.some.inj (moved.symm.trans hc)
    subst new
    simp only [apply] at moved ⊢
    split
    · rename_i accepted
      exact (accepts_spec accepted).2 o reach
    · rename_i refused
      simp only [refused] at moved
      exact closed r c' moved o reach

/-- No sequence of effects breaks the closure invariant. -/
theorem run_closed (effects : List (Effect α ρ)) {s : State α ρ} (closed : Closed g s) :
    Closed g (run g fuel s effects) := by
  induction effects generalizing s with
  | nil => exact closed
  | cons e rest ih => exact ih (apply_closed closed e)

/-- After a sequence of effects a ref is unchanged or holds the commit of
some swap in the sequence. -/
theorem run_refs (effects : List (Effect α ρ)) (s : State α ρ) (r : ρ) :
    (run g fuel s effects).refs r = s.refs r ∨
      ∃ expect c, .swapRef r expect c ∈ effects ∧ (run g fuel s effects).refs r = some c := by
  induction effects generalizing s with
  | nil => exact .inl rfl
  | cons e rest ih =>
    rcases ih (apply g fuel s e) with same | ⟨expect, c, member, moved⟩
    · rcases apply_refs (g := g) (fuel := fuel) s e r with first | ⟨expect, c, rfl, moved⟩
      · exact .inl (same.trans first)
      · exact .inr ⟨expect, c, List.mem_cons_self, same.trans moved⟩
    · exact .inr ⟨expect, c, List.mem_cons_of_mem _ member, moved⟩

omit [DecidableEq α] [DecidableEq ρ] in
/-- The procedure's only swap is its last effect. -/
theorem swap_mem_procedure {isData present : α → Bool} {objects : List α} {r r' : ρ}
    {expect expect' : Option α} {c c' : α}
    (h : .swapRef r' expect' c' ∈ procedure isData present objects r expect c) :
    r' = r ∧ c' = c := by
  simp only [procedure, List.mem_append, List.mem_flatMap, List.mem_singleton] at h
  rcases h with ⟨members, _, h⟩ | h
  · simp at h
  · cases h
    exact ⟨rfl, rfl⟩

/-- An uploaded pack is in the store from then on, and so is an uploaded
index. -/
theorem mem_run_of_put (effects : List (Effect α ρ)) (s : State α ρ) (members : List α) :
    (.putPack members ∈ effects → members ∈ (run g fuel s effects).packs) ∧
      (.putIndex members ∈ effects → members ∈ (run g fuel s effects).indexes) := by
  induction effects generalizing s with
  | nil => exact ⟨(fun h => nomatch h), (fun h => nomatch h)⟩
  | cons e rest ih =>
    have later := run_grows (g := g) (fuel := fuel) rest (apply g fuel s e)
    constructor
    · intro h
      rcases List.mem_cons.mp h with rfl | h
      · refine later.1 members ?_
        simp only [apply]
        split
        · assumption
        · exact List.mem_append_right _ (List.mem_singleton.mpr rfl)
      · exact (ih _).1 h
    · intro h
      rcases List.mem_cons.mp h with rfl | h
      · refine later.2 members ?_
        simp only [apply]
        split
        · assumption
        · exact List.mem_append_right _ (List.mem_singleton.mpr rfl)
      · exact (ih _).2 h

/-- Crash safety. Cut the procedure after any number of effects: the closure
invariant holds, and every ref is as it was except that the published ref
may name the new commit. A reader never sees a ref whose objects are
missing. -/
theorem crash_safe {isData present : α → Bool} {objects : List α} {r : ρ} {expect : Option α}
    {c : α} {s : State α ρ} (closed : Closed g s) (k : Nat) :
    let crashed := run g fuel s ((procedure isData present objects r expect c).take k)
    Closed g crashed ∧ ∀ r', crashed.refs r' = s.refs r' ∨ (r' = r ∧ crashed.refs r' = some c) := by
  refine ⟨run_closed _ closed, fun r' => ?_⟩
  rcases run_refs (g := g) (fuel := fuel)
    ((procedure isData present objects r expect c).take k) s r' with same | ⟨_, c', member, moved⟩
  · exact .inl same
  · obtain ⟨rfl, rfl⟩ := swap_mem_procedure (List.mem_of_mem_take member)
    exact .inr ⟨rfl, moved⟩

/-- What a crash leaves behind. Cut the procedure anywhere before its last
effect: no ref has moved, nothing was removed, and every object any ref
reaches was already held before the procedure began. The packs the crash
added are needed by no ref. -/
theorem crash_residue {isData present : α → Bool} {objects : List α} {r : ρ} {expect : Option α}
    {c : α} {s : State α ρ} (closed : Closed g s) {k : Nat}
    (early : k < (procedure isData present objects r expect c).length) :
    let crashed := run g fuel s ((procedure isData present objects r expect c).take k)
    Grows s crashed ∧ (∀ r', crashed.refs r' = s.refs r') ∧
      ∀ r' c' o, crashed.refs r' = some c' → Reachable g [c'] o → Held s o := by
  have unmoved : ∀ r', (run g fuel s ((procedure isData present objects r expect c).take k)).refs r' =
      s.refs r' := by
    intro r'
    rcases run_refs (g := g) (fuel := fuel)
      ((procedure isData present objects r expect c).take k) s r' with same | ⟨e', c', member, _⟩
    · exact same
    · -- The swap is the last effect, and a strict prefix stops before it.
      exfalso
      simp only [procedure, List.length_append, List.length_singleton] at early
      rw [procedure, List.take_append_of_le_length (Nat.le_of_lt_succ early)] at member
      have := List.mem_of_mem_take member
      simp only [List.mem_flatMap] at this
      obtain ⟨members, _, h⟩ := this
      simp at h
  exact ⟨run_grows _ s, unmoved, fun r' c' o hc reach => closed r' c' (unmoved r' ▸ hc) o reach⟩

/-- Run to the end, the procedure publishes the commit. It needs the ref to
hold the value the writer started from, `objects` to contain everything
reachable from the commit, and every `has` answer of yes to be true. -/
theorem procedure_completes {isData present : α → Bool} {objects : List α} {r : ρ}
    {expect : Option α} {c : α} {s : State α ρ} {walked : List α}
    (current : s.refs r = expect) (covers : ∀ o, Reachable g [c] o → o ∈ objects)
    (truthful : ∀ o ∈ objects, present o = true → Held s o)
    (enough : closure? g fuel [c] = some walked) :
    (run g fuel s (procedure isData present objects r expect c)).refs r = some c := by
  let puts : List (Effect α ρ) :=
    (plan isData present objects).flatMap fun members => [.putPack members, .putIndex members]
  -- After the uploads every object of the commit is held.
  have held : ∀ o ∈ objects, Held (run g fuel s puts) o := by
    intro o ho
    by_cases has : present o = true
    · exact (truthful o ho has).mono (run_grows puts s)
    · obtain ⟨members, planned, inside⟩ := plan_covers isData ho (by simpa using has)
      have uploaded := mem_run_of_put (g := g) (fuel := fuel) puts s members
      exact ⟨members,
        uploaded.2 (List.mem_flatMap.mpr ⟨members, planned, by simp⟩),
        uploaded.1 (List.mem_flatMap.mpr ⟨members, planned, by simp⟩), inside⟩
  -- The uploads moved no ref, so the swap sees the expected value.
  have unmoved : (run g fuel s puts).refs r = expect := by
    rcases run_refs (g := g) (fuel := fuel) puts s r with same | ⟨_, _, member, _⟩
    · exact same.trans current
    · obtain ⟨members, _, h⟩ := List.mem_flatMap.mp member
      simp at h
  have accepted : accepts g fuel (run g fuel s puts) r expect c = true := by
    simp only [accepts, Bool.and_eq_true, decide_eq_true_eq, enough]
    exact ⟨unmoved, List.all_eq_true.mpr fun o ho =>
      decide_eq_true (held o (covers o ((closure?_spec enough o).mp ho)))⟩
  have last : run g fuel s (puts ++ [.swapRef r expect c]) =
      apply g fuel (run g fuel s puts) (.swapRef r expect c) := by
    simp [run, List.foldl_append]
  show (run g fuel s (puts ++ [.swapRef r expect c])).refs r = some c
  rw [last]
  simp [apply, accepted]

/-- Recovery. After a crash at any point, the writer asks `has` again and
runs the whole procedure again; the ref ends at the new commit. Nothing has
to be cleaned up first, and the writer does not need to know where the first
attempt stopped. -/
theorem rerun_after_crash {isData present present' : α → Bool} {objects : List α} {r : ρ}
    {expect : Option α} {c : α} {s : State α ρ} {walked : List α} (k : Nat)
    (current : s.refs r = expect) (covers : ∀ o, Reachable g [c] o → o ∈ objects)
    (enough : closure? g fuel [c] = some walked)
    (truthful : ∀ o ∈ objects, present' o = true →
      Held (run g fuel s ((procedure isData present objects r expect c).take k)) o) :
    (run g fuel (run g fuel s ((procedure isData present objects r expect c).take k))
      (procedure isData present' objects r expect c)).refs r = some c := by
  generalize crash : run g fuel s ((procedure isData present objects r expect c).take k) = crashed
    at truthful ⊢
  have state : crashed.refs r = s.refs r ∨ crashed.refs r = some c := by
    rw [← crash]
    rcases run_refs (g := g) (fuel := fuel)
      ((procedure isData present objects r expect c).take k) s r with same | ⟨_, c', member, moved⟩
    · exact .inl same
    · obtain ⟨_, rfl⟩ := swap_mem_procedure (List.mem_of_mem_take member)
      exact .inr moved
  rcases state with same | done
  · exact procedure_completes (same.trans current) covers truthful enough
  · -- The first attempt finished. The second can only leave the ref or set it again.
    rcases run_refs (g := g) (fuel := fuel) (procedure isData present' objects r expect c) crashed r
      with same | ⟨_, c', member, moved⟩
    · exact same.trans done
    · obtain ⟨_, rfl⟩ := swap_mem_procedure member
      exact moved

end Run

end Terrane.Publish
