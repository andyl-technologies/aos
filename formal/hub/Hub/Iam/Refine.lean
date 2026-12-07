import Hub.Relation

/-!
# Refinement between machines

One machine *refines* another through a projection when every step of the
first, seen through the projection, is a step of the second or changes
nothing the second can see. Everything that holds of every run of the second
machine then holds of the projection of every run of the first: an invariant
proved once for a protocol on its own is an invariant of any larger machine
that embeds it.

`Hub.Iam.Joined` uses this to carry the theorems of each identity protocol,
proved in its own module, over to the machine that runs them together.

## Theorems

* `Refines.star`: a run of the refining machine projects to a run of the
  refined one.
* `Refines.invariant`: an invariant of the refined machine holds along every
  run of the refining one.
* `part_refines`: applying an optional step of a machine is a step of it or
  changes nothing.
* `Refines.many`, `RefinesMany.star`, `RefinesMany.invariant`: the same for a
  machine whose one step is a run of several steps of the other, which is
  what a transaction that cascades is.
-/

namespace Hub.Iam

variable {σ τ ε : Type}

/-- Every step of `concrete`, seen through `view`, is a step of `abstract` or
leaves the view unchanged. -/
def Refines (concrete : σ → σ → Prop) (abstract : τ → τ → Prop) (view : σ → τ) : Prop :=
  ∀ s t, concrete s t → abstract (view s) (view t) ∨ view t = view s

/-- A run of the refining machine projects to a run of the refined one. -/
theorem Refines.star {concrete : σ → σ → Prop} {abstract : τ → τ → Prop} {view : σ → τ}
    (refines : Refines concrete abstract view) {s t : σ} (run : Star concrete s t) :
    Star abstract (view s) (view t) := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    rcases refines _ _ step with moved | same
    · exact .tail ih moved
    · rw [same]
      exact ih

/-- An invariant of the refined machine holds of the view along every run of
the refining machine. -/
theorem Refines.invariant {concrete : σ → σ → Prop} {abstract : τ → τ → Prop} {view : σ → τ}
    (refines : Refines concrete abstract view) {inv : τ → Prop}
    (preserve : ∀ a b, inv a → abstract a b → inv b) {s t : σ} (run : Star concrete s t)
    (init : inv (view s)) : inv (view t) :=
  Star.invariant preserve (refines.star run) init

/-- Every step of `concrete`, seen through `view`, is a run of zero or more
steps of `abstract`. A transaction that ends several rows of one protocol at
once is such a step: each row ends by that protocol's own step. -/
def RefinesMany (concrete : σ → σ → Prop) (abstract : τ → τ → Prop) (view : σ → τ) : Prop :=
  ∀ s t, concrete s t → Star abstract (view s) (view t)

/-- A machine that refines another step for step refines it run for step. -/
theorem Refines.many {concrete : σ → σ → Prop} {abstract : τ → τ → Prop} {view : σ → τ}
    (refines : Refines concrete abstract view) : RefinesMany concrete abstract view := by
  intro s t step
  rcases refines s t step with moved | same
  · exact .single moved
  · rw [same]
    exact .refl _

/-- A run of the refining machine projects to a run of the refined one. -/
theorem RefinesMany.star {concrete : σ → σ → Prop} {abstract : τ → τ → Prop} {view : σ → τ}
    (refines : RefinesMany concrete abstract view) {s t : σ} (run : Star concrete s t) :
    Star abstract (view s) (view t) := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (refines _ _ step)

/-- An invariant of the refined machine holds of the view along every run of
the refining machine. -/
theorem RefinesMany.invariant {concrete : σ → σ → Prop} {abstract : τ → τ → Prop} {view : σ → τ}
    (refines : RefinesMany concrete abstract view) {inv : τ → Prop}
    (preserve : ∀ a b, inv a → abstract a b → inv b) {s t : σ} (run : Star concrete s t)
    (init : inv (view s)) : inv (view t) :=
  Star.invariant preserve (refines.star run) init

/-- Whether an optional step is allowed: no step always is. -/
def partAllowed (allowed : ε → Prop) : Option ε → Prop
  | none => True
  | some e => allowed e

/-- Whether an optional step is allowed can be computed when the step's guard
can. -/
instance (allowed : ε → Prop) [inst : ∀ e, Decidable (allowed e)] (part : Option ε) :
    Decidable (partAllowed allowed part) := by
  cases part with
  | none => exact isTrue trivial
  | some e => exact inst e

/-- The state after an optional step. -/
def partApply (apply : τ → ε → τ) (s : τ) : Option ε → τ
  | none => s
  | some e => apply s e

/-- Applying an allowed optional step of a machine is a step of the machine or
changes nothing. -/
theorem part_refines {allowed : τ → ε → Prop} {apply : τ → ε → τ} {s : τ} {part : Option ε}
    (ok : partAllowed (allowed s) part) :
    (∃ e, allowed s e ∧ partApply apply s part = apply s e) ∨ partApply apply s part = s := by
  cases part with
  | none => exact .inr rfl
  | some e => exact .inl ⟨e, ok, rfl⟩

end Hub.Iam
