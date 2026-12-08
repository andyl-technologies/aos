import Hub.Relation

/-!
# Rows held by two machines

Several identity rows are kept twice in the model: once in the identity
machine, which knows who owns a credential and whether the gate honors it,
and once in the protocol that owns its lifecycle (generations, lifetimes,
phases). A *link* pairs the identity machine's identifier with the
protocol's. This module is the bookkeeping every such pair of tables shares,
stated once, without reference to either machine.

One side is a predicate on identifiers, `usable`: whether the identity
machine still honors the row. The other is a predicate on the protocol's
state, `standing`: whether the protocol still treats its row as in force. The
two must agree on every link (`Agree`).

A transaction keeps them in agreement in two ways.

* **The identity machine ends rows in bulk.** Revoking a credential,
  deleting a principal, or purging an organization can end any number of
  rows. After such a step, every protocol row whose identity row is no longer
  usable is ended in the same transaction: `settle` applies the protocol's
  own ending step, `finish`, to each (`doomed` lists them). Nothing has to be
  enumerated by the caller, and no row is forgotten.
* **A protocol ends one row at a time.** A step of the protocol that ends a
  row is committed only together with an identity step that ends the linked
  identity row. That is a guard of the transaction, stated where the two
  machines are joined; here it appears as the hypothesis `forward`.

## What an implementer must do

Where the two rows are one row in the database, agreement is automatic for
that row. Where they are two (a refresh family and the login token behind
it; a session and its token), every statement batch that ends one must end
the other, and a batch that ends a principal or an organization must end
every dependent row by a statement keyed on the owner, not by a list the
caller assembled earlier.

## Theorems

* `standing_settle`: after settling, a row stands exactly when it stood
  before and was not among those ended.
* `settle_agrees`: if every usable link's row stands, then after ending the
  rows of the unusable links the two sides agree on every link.
* `settle_run`: settling is a run of the protocol's own steps.
* `settle_keeps`: settling preserves whatever every ending step preserves.
* `carried_iff`: what the transaction guard says of each link.
* `Kept.empty`, `Kept.step`: the agreement, with the bookkeeping that makes
  it inductive, holds of empty tables and is preserved by any transaction
  that links at most one new pair of rows, never makes an existing identity
  row usable again, carries every protocol-side ending, and then settles.
-/

namespace Hub.Iam.Linked

variable {π : Type}

/-- What an ending step must do: the row it names no longer stands, and it
changes whether no other row stands. -/
structure Ends (standing : π → Nat → Bool) (finish : π → Nat → π) : Prop where
  /-- The ended row does not stand. -/
  ended : ∀ p id, standing (finish p id) id = false
  /-- No other row is affected. -/
  others : ∀ p id other, other ≠ id → standing (finish p id) other = standing p other

/-- The protocol rows whose identity row is no longer usable. -/
def doomed (usable : Nat → Bool) (links : List (Nat × Nat)) : List Nat :=
  (links.filter fun link => !usable link.1).map (·.2)

/-- The protocol state after each of the given rows is ended. -/
def settle (finish : π → Nat → π) (p : π) (targets : List Nat) : π :=
  targets.foldl finish p

/-- The two sides agree on every link: the identity row is usable exactly
when the protocol row stands. -/
def Agree (usable : Nat → Bool) (standing : π → Nat → Bool) (p : π) (links : List (Nat × Nat)) :
    Prop :=
  ∀ link ∈ links, usable link.1 = standing p link.2

variable {standing : π → Nat → Bool} {finish : π → Nat → π}

/-- After settling, a row stands exactly when it stood before and was not one
of the rows ended. -/
theorem standing_settle (ends : Ends standing finish) (p : π) (targets : List Nat) (id : Nat) :
    standing (settle finish p targets) id = (standing p id && !targets.contains id) := by
  induction targets generalizing p with
  | nil => simp [settle]
  | cons first rest ih =>
    have step : settle finish p (first :: rest) = settle finish (finish p first) rest := rfl
    rw [step, ih]
    by_cases here : id = first
    · subst here
      simp [ends.ended]
    · simp [ends.others p first id here, here]

/-- If no two links name the same protocol row, and the row of every usable
link stands, then after the rows of the unusable links are ended the two
sides agree on every link. -/
theorem settle_agrees (ends : Ends standing finish) {usable : Nat → Bool} {p : π}
    {links : List (Nat × Nat)}
    (single : ∀ a ∈ links, ∀ b ∈ links, a.2 = b.2 → a.1 = b.1)
    (forward : ∀ link ∈ links, usable link.1 = true → standing p link.2 = true) :
    Agree usable standing (settle finish p (doomed usable links)) links := by
  intro link mem
  rw [standing_settle ends]
  cases honored : usable link.1 with
  | true =>
    have spared : (doomed usable links).contains link.2 = false := by
      cases listed : (doomed usable links).contains link.2 with
      | false => rfl
      | true =>
        simp only [doomed, List.contains_eq_mem, List.mem_map, List.mem_filter,
          Bool.not_eq_true', decide_eq_true_eq] at listed
        obtain ⟨other, ⟨held, unusable⟩, same⟩ := listed
        rw [single other held link mem same, honored] at unusable
        contradiction
    rw [forward link mem honored, spared]
    rfl
  | false =>
    have listed : (doomed usable links).contains link.2 = true := by
      simp only [doomed, List.contains_eq_mem, List.mem_map, List.mem_filter,
        Bool.not_eq_true', decide_eq_true_eq]
      exact ⟨link, ⟨mem, honored⟩, rfl⟩
    rw [listed, Bool.not_true, Bool.and_false]

/-- Settling is a run of the protocol when each ending step is a run of it. -/
theorem settle_run {step : π → π → Prop} (runs : ∀ p id, Star step p (finish p id)) (p : π)
    (targets : List Nat) : Star step p (settle finish p targets) := by
  induction targets generalizing p with
  | nil => exact .refl p
  | cons first rest ih => exact (runs p first).trans (ih (finish p first))

/-- Settling preserves whatever every ending step preserves. -/
theorem settle_keeps {keeps : π → Prop} (kept : ∀ p id, keeps p → keeps (finish p id)) {p : π}
    (holds : keeps p) (targets : List Nat) : keeps (settle finish p targets) := by
  induction targets generalizing p with
  | nil => exact holds
  | cons first rest ih => exact ih (kept p first holds)

/-- The transaction guard for one pair of tables: every linked protocol row
that stood before the transaction's own steps and does not stand after them
belongs to an identity row that is not usable after them. A protocol never
ends a row the identity machine still honors. -/
def carried (standing : π → Nat → Bool) (before after : π) (usable : Nat → Bool)
    (links : List (Nat × Nat)) : Bool :=
  links.all fun link => !standing before link.2 || standing after link.2 || !usable link.1

/-- The guard, link by link. -/
theorem carried_iff {before after : π} {usable : Nat → Bool} {links : List (Nat × Nat)} :
    carried standing before after usable links = true ↔
      ∀ link ∈ links, standing before link.2 = true → usable link.1 = true →
        standing after link.2 = true := by
  simp only [carried, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true']
  refine ⟨fun each link mem stood honored => ?_, fun each link mem => ?_⟩
  · rcases each link mem with (fell | stands) | unusable
    · rw [stood] at fell
      contradiction
    · exact stands
    · rw [honored] at unusable
      contradiction
  · cases stood : standing before link.2 with
    | false => exact .inl (.inl rfl)
    | true =>
      cases honored : usable link.1 with
      | false => exact .inr rfl
      | true => exact .inl (.inr (each link mem stood honored))

/-- What holds of one pair of linked tables in every reachable state: the two
sides agree on every link, no protocol row is linked twice, and every linked
identifier has been issued by its own counter. -/
structure Kept (usable : Nat → Bool) (standing : π → Nat → Bool) (p : π)
    (links : List (Nat × Nat)) (issued counter : Nat) : Prop where
  /-- The identity row is usable exactly when the protocol row stands. -/
  agree : Agree usable standing p links
  /-- No protocol row is linked to two identity rows. -/
  single : ∀ a ∈ links, ∀ b ∈ links, a.2 = b.2 → a.1 = b.1
  /-- Linked identifiers are within the two counters. -/
  within : ∀ link ∈ links, link.1 ≤ issued ∧ link.2 ≤ counter

/-- Tables with no links agree. -/
theorem Kept.empty (usable : Nat → Bool) (standing : π → Nat → Bool) (p : π) (issued counter : Nat) :
    Kept usable standing p [] issued counter where
  agree := by intro link mem; cases mem
  single := by intro link mem; cases mem
  within := by intro link mem; cases mem

/-- One transaction preserves the agreement. The transaction may link one new
pair of rows, whose protocol row stands; it never makes an identity row that
was already issued usable again (`stays`); every protocol row its own steps
ended is carried by the identity machine (`travels`); and it finishes by
ending the protocol rows of every link that is no longer usable. -/
theorem Kept.step (ends : Ends standing finish) {usable usable' : Nat → Bool} {p p' : π}
    {links links' : List (Nat × Nat)} {issued issued' counter counter' : Nat}
    (kept : Kept usable standing p links issued counter)
    (grows : links' = links ∨ ∃ id, links' = (id, counter + 1) :: links ∧ issued < id ∧
      id ≤ issued' ∧ standing p' (counter + 1) = true ∧ counter + 1 ≤ counter')
    (issuedLe : issued ≤ issued') (counterLe : counter ≤ counter')
    (stays : ∀ id, id ≤ issued → usable' id = true → usable id = true)
    (travels : carried standing p p' usable' links = true) :
    Kept usable' standing (settle finish p' (doomed usable' links')) links' issued' counter' := by
  have old : ∀ link ∈ links, usable' link.1 = true → standing p' link.2 = true := by
    intro link mem honored
    have before := stays link.1 (kept.within link mem).1 honored
    exact carried_iff.mp travels link mem (kept.agree link mem ▸ before) honored
  have widened : ∀ link ∈ links, link.1 ≤ issued' ∧ link.2 ≤ counter' := by
    intro link mem
    have := kept.within link mem
    exact ⟨by omega, by omega⟩
  rcases grows with rfl | ⟨id, rfl, above, below, stands, room⟩
  · exact ⟨settle_agrees ends kept.single old, kept.single, widened⟩
  · have single : ∀ a ∈ (id, counter + 1) :: links, ∀ b ∈ (id, counter + 1) :: links,
        a.2 = b.2 → a.1 = b.1 := by
      intro a amem b bmem same
      rcases List.mem_cons.mp amem with rfl | aold <;> rcases List.mem_cons.mp bmem with rfl | bold
      · rfl
      · have := (kept.within b bold).2
        simp only at same
        omega
      · have := (kept.within a aold).2
        simp only at same
        omega
      · exact kept.single a aold b bold same
    refine ⟨settle_agrees ends single fun link mem honored => ?_, single, fun link mem => ?_⟩
    · rcases List.mem_cons.mp mem with rfl | earlier
      · exact stands
      · exact old link earlier honored
    · rcases List.mem_cons.mp mem with rfl | earlier
      · exact ⟨below, room⟩
      · exact widened link earlier

end Hub.Iam.Linked
