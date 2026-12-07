import Hub.Relation

/-!
# Simulation

Several rows of `Hub.Publish` are instances of a general pattern proved
elsewhere: the pointer slot is a fenced lease (`Hub.Lease`), recovery of a
failed publication is a durable job (`Hub.Job`), and a pointer write in
transit is an effect with an unknown outcome (`Hub.Effect`). This module
states what "is an instance of" means, so that each claim is a theorem and
not a citation.

A relation `R` between the states of a concrete machine and the states of a
pattern is a **simulation** when every step of the concrete machine, taken
from related states, is matched by a run of the pattern (zero or more of its
steps) that ends in related states. Then every run of the concrete machine is
matched by a run of the pattern (`Simulates.run`), so whatever holds in every
reachable state of the pattern holds of the pattern state related to any
reachable concrete state (`Simulates.transport`). The relation says how to
read the pattern's state off the concrete rows; the theorems of the pattern
then speak about those rows.

A simulation does not say the concrete machine can do everything the pattern
can. Where a row is deliberately stricter than its pattern (the pointer slot
is not handed over when its expiry passes), the module that proves the
simulation states the difference and proves what the row needs directly.

## Theorems

* `Simulates.run`: a run of the concrete machine is matched by a run of the
  pattern that ends in related states.
* `Simulates.transport`: an invariant of the pattern holds of the pattern
  state related to every reachable concrete state.
-/

namespace Hub.Publish

variable {σ α : Type}

/-- `R` is a simulation of the concrete step relation by the pattern's: every
concrete step from related states is matched by a run of the pattern ending
in related states. -/
def Simulates (concrete : σ → σ → Prop) (pattern : α → α → Prop) (R : σ → α → Prop) : Prop :=
  ∀ s t a, R s a → concrete s t → ∃ b, Star pattern a b ∧ R t b

/-- A run of the concrete machine is matched by a run of the pattern that
ends in related states. -/
theorem Simulates.run {concrete : σ → σ → Prop} {pattern : α → α → Prop} {R : σ → α → Prop}
    (sim : Simulates concrete pattern R) {s t : σ} {a : α} (run : Star concrete s t)
    (related : R s a) : ∃ b, Star pattern a b ∧ R t b := by
  induction run with
  | refl => exact ⟨a, .refl a, related⟩
  | tail _ step ih =>
    obtain ⟨b, runB, relB⟩ := ih
    obtain ⟨c, runC, relC⟩ := sim _ _ b relB step
    exact ⟨c, runB.trans runC, relC⟩

/-- An invariant of the pattern holds of the pattern state related to every
reachable concrete state. -/
theorem Simulates.transport {concrete : σ → σ → Prop} {pattern : α → α → Prop}
    {R : σ → α → Prop} (sim : Simulates concrete pattern R) {inv : α → Prop}
    (preserve : ∀ a b, inv a → pattern a b → inv b) {s t : σ} {a : α}
    (run : Star concrete s t) (related : R s a) (init : inv a) :
    ∃ b, Star pattern a b ∧ R t b ∧ inv b := by
  obtain ⟨b, runB, relB⟩ := sim.run run related
  exact ⟨b, runB, relB, Star.invariant preserve runB init⟩

end Hub.Publish
