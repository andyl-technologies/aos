import Hub.Base

/-!
# Checked runs

Every lifecycle protocol in this directory has the same shape: a state, a list
of events, a proposition saying when an event is allowed, a total function
applying it, and an executable check that decides the proposition and names the
reason for a refusal. This module holds what those protocols share, so each one
states its own rules and nothing else.

* `firstFailure` turns an ordered list of named conditions into the first
  reason that applies. A protocol's `check` is one such list per event, so the
  order of the list is the order in which an implementation must report
  refusals.
* `StepOf allowed apply` is the step relation of a protocol: some allowed event
  takes the first state to the second.
* `replay` runs events and stops at the first refusal, reporting its position
  and reason. `trace` runs events, skips each refused one without changing the
  state, and reports every verdict; it is what the reference executable prints.
* `accepts` and `run` are the boolean form used to exhibit concrete runs in
  counterexample theorems: a list of events every one of which is permitted is
  a run of the protocol.

## Theorems

* `firstFailure_nil`: the empty list of conditions passes.
* `firstFailure_cons`: a list of conditions passes exactly when its first
  condition holds and the rest pass.
* `star_project`: a run of a machine built from several protocols is a run
  of each of them, when every step of the machine is a step of the part or
  leaves the part alone.
* `replay_reaches`: a replay that succeeds took only steps of the protocol.
* `trace_reaches`: the state a trace ends in is reachable by steps of the
  protocol, whatever was refused along the way.
* `run_star`: a list of permitted events is a run of the protocol.
-/

namespace Hub.Lifecycle

/-! ## Naming the first refusal -/

/-- The reason attached to the first condition that fails, or `none` when every
condition holds. -/
def firstFailure {ρ : Type} : List (Bool × ρ) → Option ρ
  | [] => none
  | (ok, why) :: rest => if ok then firstFailure rest else some why

/-- A list of conditions passes exactly when its first condition holds and the
rest pass. -/
theorem firstFailure_cons {ρ : Type} {ok : Bool} {why : ρ} {rest : List (Bool × ρ)} :
    firstFailure ((ok, why) :: rest) = none ↔ ok = true ∧ firstFailure rest = none := by
  cases ok <;> simp [firstFailure]

/-- The empty list of conditions passes. -/
theorem firstFailure_nil {ρ : Type} : firstFailure ([] : List (Bool × ρ)) = none := rfl

/-! ## Steps and runs -/

/-- The step relation of a protocol: some allowed event takes `s` to `t`. -/
def StepOf {σ ε : Type} (allowed : σ → ε → Prop) (apply : σ → ε → σ) (s t : σ) : Prop :=
  ∃ e, allowed s e ∧ t = apply s e

/-- Runs events in order and stops at the first one `check` refuses, reporting
its position, counted from `index`, and the reason. -/
def replayFrom {σ ε ρ : Type} (check : σ → ε → Option ρ) (apply : σ → ε → σ) (index : Nat) :
    σ → List ε → Except (Nat × ρ) σ
  | s, [] => .ok s
  | s, e :: rest =>
    match check s e with
    | some why => .error (index, why)
    | none => replayFrom check apply (index + 1) (apply s e) rest

/-- Runs events in order and stops at the first one `check` refuses, reporting
its position, counted from zero, and the reason. -/
def replay {σ ε ρ : Type} (check : σ → ε → Option ρ) (apply : σ → ε → σ) :
    σ → List ε → Except (Nat × ρ) σ :=
  replayFrom check apply 0

/-- Runs events in order. A refused event changes nothing and the run goes on.
The result is the verdict of every event, `none` for an accepted one, and the
final state. -/
def trace {σ ε ρ : Type} (check : σ → ε → Option ρ) (apply : σ → ε → σ) :
    σ → List ε → List (Option ρ) × σ
  | s, [] => ([], s)
  | s, e :: rest =>
    match check s e with
    | some why => (some why :: (trace check apply s rest).1, (trace check apply s rest).2)
    | none =>
      (none :: (trace check apply (apply s e) rest).1, (trace check apply (apply s e) rest).2)

/-- The state after applying every event in order, with no check. -/
def run {σ ε : Type} (apply : σ → ε → σ) : σ → List ε → σ
  | s, [] => s
  | s, e :: rest => run apply (apply s e) rest

/-- Whether every event of a list is permitted in the state it meets. -/
def accepts {σ ε : Type} (permit : σ → ε → Bool) (apply : σ → ε → σ) : σ → List ε → Bool
  | _, [] => true
  | s, e :: rest => permit s e && accepts permit apply (apply s e) rest

/-- A replay that succeeds took only steps of the protocol. -/
theorem replay_reaches {σ ε ρ : Type} {allowed : σ → ε → Prop} {check : σ → ε → Option ρ}
    {apply : σ → ε → σ} (sound : ∀ s e, check s e = none → allowed s e) :
    ∀ {events : List ε} {index : Nat} {s t : σ},
      replayFrom check apply index s events = .ok t → Star (StepOf allowed apply) s t := by
  intro events
  induction events with
  | nil =>
    intro index s t h
    simp only [replayFrom, Except.ok.injEq] at h
    exact h ▸ .refl s
  | cons e rest ih =>
    intro index s t h
    simp only [replayFrom] at h
    split at h
    · cases h
    · rename_i accepted
      exact Star.head ⟨e, sound s e accepted, rfl⟩ (ih h)

/-- The state a trace ends in is reachable by steps of the protocol. -/
theorem trace_reaches {σ ε ρ : Type} {allowed : σ → ε → Prop} {check : σ → ε → Option ρ}
    {apply : σ → ε → σ} (sound : ∀ s e, check s e = none → allowed s e) :
    ∀ (events : List ε) (s : σ), Star (StepOf allowed apply) s (trace check apply s events).2 := by
  intro events
  induction events with
  | nil => intro s; exact .refl s
  | cons e rest ih =>
    intro s
    simp only [trace]
    split
    · exact ih s
    · rename_i accepted
      exact Star.head ⟨e, sound s e accepted, rfl⟩ (ih (apply s e))

/-- A list of permitted events is a run of the protocol. -/
theorem run_star {σ ε : Type} {allowed : σ → ε → Prop} {permit : σ → ε → Bool}
    {apply : σ → ε → σ} (sound : ∀ s e, permit s e = true → allowed s e) :
    ∀ {events : List ε} {s : σ},
      accepts permit apply s events = true →
        Star (StepOf allowed apply) s (run apply s events) := by
  intro events
  induction events with
  | nil => intro s _; exact .refl s
  | cons e rest ih =>
    intro s h
    simp only [accepts, Bool.and_eq_true] at h
    exact Star.head ⟨e, sound s e h.1, rfl⟩ (ih h.2)

/-- A run of a composed machine projects to a run of one of its parts: if
every step of the whole is a step of the part or leaves the part unchanged,
every state the whole reaches holds a state the part reaches. -/
theorem star_project {σ τ : Type} {whole : σ → σ → Prop} {part : τ → τ → Prop} (view : σ → τ)
    (steps : ∀ a b, whole a b → part (view a) (view b) ∨ view b = view a) {a b : σ}
    (run : Star whole a b) : Star part (view a) (view b) := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    rcases steps _ _ step with moved | same
    · exact .tail ih moved
    · rw [same]; exact ih

end Hub.Lifecycle
