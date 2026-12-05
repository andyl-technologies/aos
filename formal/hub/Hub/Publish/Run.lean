import Hub.Base

/-!
# Replaying events

Every protocol in `Hub.Publish` is a guard `Allowed : State → Event → Prop`
and a total `apply : State → Event → State`. This module holds the three
definitions they all share, so that each protocol states its own guard and
effect and nothing else.

* `checkWith` turns a decidable guard and a function naming the first failed
  condition into the executable decision the reference executable calls.
* `traceWith` replays a list of events, recording a verdict for each. A
  refused event changes nothing and the replay continues, which is what a
  database does with a transaction whose guard fails.
* `accepted` and `run` replay a list of events that must all be allowed.
  `star_run` turns such a list into a run of the step relation, which is how
  the counterexample theorems exhibit their concrete schedules.

## Theorems

* `checkWith_iff`: the executable decision accepts exactly the allowed events.
* `traceWith_nil`, `traceWith_cons`: the trace of a list, unfolded.
* `star_run`: a list of events that are each allowed in turn is a run.
-/

namespace Hub.Publish

variable {σ ε ρ : Type}

/-- Decides whether an event is allowed, and names the first failed condition
when it is not. -/
def checkWith (allowed : σ → ε → Prop) [∀ s e, Decidable (allowed s e)] (reason : σ → ε → ρ)
    (s : σ) (e : ε) : Except ρ Unit :=
  if allowed s e then .ok () else .error (reason s e)

/-- The executable decision accepts exactly the allowed events. -/
theorem checkWith_iff {allowed : σ → ε → Prop} [∀ s e, Decidable (allowed s e)]
    {reason : σ → ε → ρ} {s : σ} {e : ε} :
    checkWith allowed reason s e = .ok () ↔ allowed s e := by
  unfold checkWith
  split <;> simp_all

/-- Replays events, recording for each whether it was accepted. A refused
event changes nothing and the replay continues. -/
def traceWith (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ) :
    List ε → List (Except ρ Unit) × σ
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () =>
      let (verdicts, final) := traceWith check apply (apply s e) rest
      (.ok () :: verdicts, final)
    | .error why =>
      let (verdicts, final) := traceWith check apply s rest
      (.error why :: verdicts, final)

/-- The trace of no events is empty and leaves the state alone. -/
@[simp] theorem traceWith_nil (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ) :
    traceWith check apply s [] = ([], s) := rfl

/-- The trace of a list starts with the verdict on its first event. -/
theorem traceWith_cons (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ) (e : ε)
    (rest : List ε) :
    (traceWith check apply s (e :: rest)).1.head? = some (check s e) := by
  simp only [traceWith]
  split <;> simp_all

/-- The state after applying every event of a list in order. -/
def run (apply : σ → ε → σ) (s : σ) : List ε → σ
  | [] => s
  | e :: rest => run apply (apply s e) rest

/-- Whether every event of a list is allowed in the state it meets. -/
def accepted (allowed : σ → ε → Prop) [∀ s e, Decidable (allowed s e)] (apply : σ → ε → σ)
    (s : σ) : List ε → Bool
  | [] => true
  | e :: rest => decide (allowed s e) && accepted allowed apply (apply s e) rest

/-- A list of events that are each allowed in turn is a run of the step
relation. -/
theorem star_run {allowed : σ → ε → Prop} [∀ s e, Decidable (allowed s e)] {apply : σ → ε → σ}
    {s : σ} {events : List ε} (ok : accepted allowed apply s events = true) :
    Star (fun a b => ∃ e, allowed a e ∧ b = apply a e) s (run apply s events) := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [accepted, Bool.and_eq_true, decide_eq_true_eq] at ok
    exact Star.head ⟨e, ok.1, rfl⟩ (ih ok.2)

end Hub.Publish
