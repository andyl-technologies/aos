import Hub.Base

/-!
# Replaying a list of steps

Every protocol in this area is a guard `Allowed`, a total `apply`, and an
executable `check` that decides the guard and names a reason when it refuses.
`replay` runs a list of steps through one such triple. A refused step changes
nothing and the replay continues, so one input can show a refusal followed by
the accepted retry. The reference executable prints what `replay` returns.

`firstFailure` picks the reason reported for a refusal: the reason attached to
the first diagnostic that fails. Reasons only explain. Whether a step is
accepted is decided by the guard itself, so a wrong diagnostic can never admit
a step.

## Theorems

* `replay_reaches`: a replay takes only steps the guard allows, so every
  theorem about reachable states holds of its result.
* `attempt_reaches`: one attempted step is a step of the protocol or changes
  nothing.
* `replay_length`: a replay reports one verdict per step.
-/

namespace Hub.Iam

/-- The reason attached to the first diagnostic that fails, or `fallback` when
every diagnostic passes. -/
def firstFailure {ρ : Type} (fallback : ρ) : List (Bool × ρ) → ρ
  | [] => fallback
  | (ok, why) :: rest => if ok then firstFailure fallback rest else why

variable {σ ε ρ : Type}

/-- Tries one step: the verdict, and the state afterwards. The reference
executable uses it to interleave steps of several protocols. -/
def attempt (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ) (e : ε) :
    Option ρ × σ :=
  match check s e with
  | .ok () => (none, apply s e)
  | .error why => (some why, s)

/-- Runs steps in order. Each verdict is `none` for an accepted step or the
refusal reason; a refused step leaves the state unchanged. -/
def replay (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) :
    σ → List ε → List (Option ρ) × σ
  | s, [] => ([], s)
  | s, e :: rest =>
    match check s e with
    | .ok () =>
      let later := replay check apply (apply s e) rest
      (none :: later.1, later.2)
    | .error why =>
      let later := replay check apply s rest
      (some why :: later.1, later.2)

/-- A replay takes only allowed steps. -/
theorem replay_reaches {check : σ → ε → Except ρ Unit} {apply : σ → ε → σ}
    {allowed : σ → ε → Prop} (sound : ∀ s e, check s e = .ok () → allowed s e)
    (s : σ) (events : List ε) :
    Star (fun a b => ∃ e, allowed a e ∧ b = apply a e) s (replay check apply s events).2 := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [replay]
    cases decided : check s e with
    | ok done => exact Star.head ⟨e, sound s e decided, rfl⟩ (ih (apply s e))
    | error why => exact ih s

/-- An attempted step is a step of the protocol or changes nothing. -/
theorem attempt_reaches {check : σ → ε → Except ρ Unit} {apply : σ → ε → σ}
    {allowed : σ → ε → Prop} (sound : ∀ s e, check s e = .ok () → allowed s e) (s : σ) (e : ε) :
    Star (fun a b => ∃ e, allowed a e ∧ b = apply a e) s (attempt check apply s e).2 := by
  unfold attempt
  cases decided : check s e with
  | ok done => exact Star.single ⟨e, sound s e decided, rfl⟩
  | error why => exact .refl s

/-- A replay reports one verdict per step. -/
theorem replay_length (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ)
    (events : List ε) : (replay check apply s events).1.length = events.length := by
  induction events generalizing s with
  | nil => rfl
  | cons e rest ih =>
    simp only [replay]
    cases check s e with
    | ok done => simp [ih]
    | error why => simp [ih]

end Hub.Iam
