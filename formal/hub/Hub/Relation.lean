/-!
# Transition systems

A model in this library is a step relation over states. `Star` is the
reflexive transitive closure of a step relation. `Star.invariant` is the
induction principle behind every safety theorem: a predicate that holds in the
first state and is preserved by every step holds in every reachable state.

The Hub must run for years, so the library also states what can still happen.
`CanReach step good s` says some run from `s` reaches a state satisfying
`good`. A theorem of that shape over every reachable state says the protocol
never traps itself: no record, lease, or fence is left without an exit. It
needs no fairness assumption and promises no schedule; it rules out the stuck
state, which is the failure a long-lived service accumulates.

## Theorems

* `Star.invariant`: an inductive invariant holds in every reachable state.
* `Star.single`, `Star.trans`, `Star.head`: runs compose.
* `CanReach.now`, `CanReach.after`, `CanReach.extend`: a goal that holds now,
  or after one step, or from a later state, can be reached.
-/

namespace Hub

/-- The reflexive transitive closure of a step relation. -/
inductive Star {σ : Type} (step : σ → σ → Prop) : σ → σ → Prop where
  /-- The run of no steps. -/
  | refl (s : σ) : Star step s s
  /-- A run followed by one more step. -/
  | tail {s t u : σ} : Star step s t → step t u → Star step s u

namespace Star

variable {σ : Type} {step : σ → σ → Prop}

/-- A predicate preserved by every step holds in every state reachable from a
state that satisfies it. -/
theorem invariant {inv : σ → Prop} (preserve : ∀ s t, inv s → step s t → inv t)
    {s t : σ} (reach : Star step s t) (init : inv s) : inv t := by
  induction reach with
  | refl => exact init
  | tail _ last ih => exact preserve _ _ ih last

/-- One step is a run. -/
theorem single {s t : σ} (one : step s t) : Star step s t :=
  .tail (.refl s) one

/-- Runs compose. -/
theorem trans {s t u : σ} (first : Star step s t) (second : Star step t u) : Star step s u := by
  induction second with
  | refl => exact first
  | tail _ last ih => exact .tail ih last

/-- A step followed by a run is a run. -/
theorem head {s t u : σ} (first : step s t) (rest : Star step t u) : Star step s u :=
  trans (single first) rest

end Star

/-- Some run from `s` reaches a state satisfying `good`. -/
def CanReach {σ : Type} (step : σ → σ → Prop) (good : σ → Prop) (s : σ) : Prop :=
  ∃ t, Star step s t ∧ good t

namespace CanReach

variable {σ : Type} {step : σ → σ → Prop} {good : σ → Prop}

/-- A goal that already holds can be reached. -/
theorem now {s : σ} (holds : good s) : CanReach step good s :=
  ⟨s, .refl s, holds⟩

/-- A goal reachable from a later state is reachable from an earlier one. -/
theorem extend {s t : σ} (run : Star step s t) (later : CanReach step good t) :
    CanReach step good s :=
  let ⟨u, rest, holds⟩ := later
  ⟨u, run.trans rest, holds⟩

/-- A goal reachable after one step is reachable. -/
theorem after {s t : σ} (one : step s t) (later : CanReach step good t) : CanReach step good s :=
  extend (.single one) later

end CanReach

end Hub
