import Crucible.Core.Relation

/-!
# Guarded step machines

Every stateful protocol in this library packages its semantics as a
`StepMachine`: a state type `σ`, an event type `ε`, a refusal type `ρ`, a
guard predicate `Allowed`, a total transition function `apply`, an executable
`check` function returning `Except ρ Unit`, and a proof `check_sound` that
every accepted event satisfies `Allowed`.

Because `replay` and `attempt` drive transitions exclusively through `check`,
every state reached by replaying a trace is guaranteed by `replay_reaches` to
be reachable in the machine's step relation, so all inductive invariants proved
about `StepMachine.step` hold automatically on replayed runs.

## Theorems

* `checkWith_iff`: the executable check accepts exactly the allowed events.
* `StepMachine.attempt_reaches`, `StepMachine.replay_reaches`,
  `StepMachine.replay_length`: replaying events takes only valid steps and
  produces one verdict per event.
* `star_run`: a list of individually allowed events forms a valid run.
* `Refines.star`, `Refines.invariant`: projection refinement preserves runs
  and invariants.
* `Simulates.run`, `Simulates.transport`: relational simulation transports
  runs and invariants.
-/

namespace Crucible

variable {σ τ ε ρ : Type}

/-! ## Step relations and executable guards -/

/-- The step relation induced by a guard predicate and transition function. -/
abbrev StepOf (allowed : σ → ε → Prop) (apply : σ → ε → σ) (s t : σ) : Prop :=
  ∃ e, allowed s e ∧ t = apply s e

/-- Decides whether an event is allowed and names the refusal when it is not. -/
def checkWith (allowed : σ → ε → Prop) [∀ s e, Decidable (allowed s e)] (reason : σ → ε → ρ)
    (s : σ) (e : ε) : Except ρ Unit :=
  if allowed s e then .ok () else .error (reason s e)

/-- The executable check accepts exactly the allowed events. -/
theorem checkWith_iff {allowed : σ → ε → Prop} [∀ s e, Decidable (allowed s e)]
    {reason : σ → ε → ρ} {s : σ} {e : ε} :
    checkWith allowed reason s e = .ok () ↔ allowed s e := by
  unfold checkWith
  split <;> simp_all

/-- Returns the reason attached to the first condition that fails, or `fallback`
when every condition holds. -/
def firstFailure (fallback : ρ) : List (Bool × ρ) → ρ
  | [] => fallback
  | (ok, why) :: rest => if ok then firstFailure fallback rest else why

/-! ## Reusable `StepMachine` -/

/-- A guarded deterministic state machine with a sound executable checker. -/
structure StepMachine (σ ε ρ : Type) where
  /-- Proposition stating when an event is permitted in a state. -/
  Allowed : σ → ε → Prop
  /-- Total transition function applied to permitted events. -/
  apply : σ → ε → σ
  /-- Executable decision procedure returning a structured refusal on rejection. -/
  check : σ → ε → Except ρ Unit
  /-- Every event accepted by `check` satisfies `Allowed`. -/
  check_sound : ∀ s e, check s e = .ok () → Allowed s e

namespace StepMachine

/-- One-step relation of a `StepMachine`. -/
abbrev step (m : StepMachine σ ε ρ) (s t : σ) : Prop :=
  StepOf m.Allowed m.apply s t

/-- Attempts a single event, leaving the state unchanged if refused. -/
def attempt (m : StepMachine σ ε ρ) (s : σ) (e : ε) : Option ρ × σ :=
  match m.check s e with
  | .ok () => (none, m.apply s e)
  | .error why => (some why, s)

/-- An attempted step is either a valid step of `m` or leaves `s` unchanged. -/
theorem attempt_reaches (m : StepMachine σ ε ρ) (s : σ) (e : ε) :
    Star m.step s (m.attempt s e).2 := by
  unfold attempt
  cases h : m.check s e with
  | ok _ => exact Star.single ⟨e, m.check_sound s e h, rfl⟩
  | error _ => exact .refl s

/-- Replays a list of events in order, recording `none` for accepted events
and `some reason` for refused events. Refused events leave state unchanged. -/
def replay (m : StepMachine σ ε ρ) : σ → List ε → List (Option ρ) × σ
  | s, [] => ([], s)
  | s, e :: rest =>
    match m.check s e with
    | .ok () =>
      let later := m.replay (m.apply s e) rest
      (none :: later.1, later.2)
    | .error why =>
      let later := m.replay s rest
      (some why :: later.1, later.2)

/-- Replaying any list of events takes only valid steps of `m`. -/
theorem replay_reaches (m : StepMachine σ ε ρ) (s : σ) (events : List ε) :
    Star m.step s (m.replay s events).2 := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [replay]
    cases h : m.check s e with
    | ok _ => exact Star.head ⟨e, m.check_sound s e h, rfl⟩ (ih (m.apply s e))
    | error _ => exact ih s

/-- Replaying reports one verdict per input event. -/
theorem replay_length (m : StepMachine σ ε ρ) (s : σ) (events : List ε) :
    (m.replay s events).1.length = events.length := by
  induction events generalizing s with
  | nil => rfl
  | cons e rest ih =>
    simp only [replay]
    cases m.check s e <;> simp [ih]

/-- Replays events and stops at the first refusal, returning its zero-based
index and refusal reason. -/
def replayStrict (m : StepMachine σ ε ρ) (index : Nat := 0) :
    σ → List ε → Except (Nat × ρ) σ
  | s, [] => .ok s
  | s, e :: rest =>
    match m.check s e with
    | .ok () => m.replayStrict (index + 1) (m.apply s e) rest
    | .error why => .error (index, why)

/-- Every state produced by `replayStrict` is reachable in `m`. -/
theorem replayStrict_reaches (m : StepMachine σ ε ρ) {index : Nat} {s t : σ} {events : List ε}
    (ok : m.replayStrict index s events = .ok t) : Star m.step s t := by
  induction events generalizing index s with
  | nil =>
    simp only [replayStrict, Except.ok.injEq] at ok
    exact ok ▸ .refl s
  | cons e rest ih =>
    simp only [replayStrict] at ok
    cases h : m.check s e with
    | ok _ =>
      rw [h] at ok
      exact Star.head ⟨e, m.check_sound s e h, rfl⟩ (ih ok)
    | error _ =>
      rw [h] at ok
      cases ok

end StepMachine

/-! ## Exhibiting concrete runs -/

/-- State after applying a list of events in order. -/
def run (apply : σ → ε → σ) (s : σ) : List ε → σ
  | [] => s
  | e :: rest => run apply (apply s e) rest

/-- Decides whether every event in a list is allowed in the state it encounters. -/
def accepted (allowed : σ → ε → Prop) [∀ s e, Decidable (allowed s e)] (apply : σ → ε → σ)
    (s : σ) : List ε → Bool
  | [] => true
  | e :: rest => decide (allowed s e) && accepted allowed apply (apply s e) rest

/-- A list of events that are each allowed in turn forms a valid run. -/
theorem star_run {allowed : σ → ε → Prop} [∀ s e, Decidable (allowed s e)] {apply : σ → ε → σ}
    {s : σ} {events : List ε} (ok : accepted allowed apply s events = true) :
    Star (StepOf allowed apply) s (run apply s events) := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [accepted, Bool.and_eq_true, decide_eq_true_eq] at ok
    exact Star.head ⟨e, ok.1, rfl⟩ (ih ok.2)

/-! ## Refinement and simulation -/

/-- Every concrete step projects to an abstract step or stutters. -/
def Refines (concrete : σ → σ → Prop) (abstract : τ → τ → Prop) (view : σ → τ) : Prop :=
  ∀ s t, concrete s t → abstract (view s) (view t) ∨ view t = view s

/-- A concrete run projects to an abstract run. -/
theorem Refines.star {concrete : σ → σ → Prop} {abstract : τ → τ → Prop} {view : σ → τ}
    (ref : Refines concrete abstract view) {s t : σ} (r : Star concrete s t) :
    Star abstract (view s) (view t) := by
  induction r with
  | refl => exact .refl _
  | tail _ step ih =>
    rcases ref _ _ step with moved | same
    · exact .tail ih moved
    · rw [same]
      exact ih

/-- An invariant of the abstract machine holds on the view of every concrete run. -/
theorem Refines.invariant {concrete : σ → σ → Prop} {abstract : τ → τ → Prop} {view : σ → τ}
    (ref : Refines concrete abstract view) {inv : τ → Prop}
    (preserve : ∀ a b, inv a → abstract a b → inv b) {s t : σ} (r : Star concrete s t)
    (init : inv (view s)) : inv (view t) :=
  Star.invariant preserve (ref.star r) init

/-- Relational simulation between concrete and abstract step relations. -/
def Simulates (concrete : σ → σ → Prop) (abstract : τ → τ → Prop) (R : σ → τ → Prop) : Prop :=
  ∀ s t a, R s a → concrete s t → ∃ b, Star abstract a b ∧ R t b

/-- Runs of a simulated concrete machine lift to abstract runs. -/
theorem Simulates.run {concrete : σ → σ → Prop} {abstract : τ → τ → Prop} {R : σ → τ → Prop}
    (sim : Simulates concrete abstract R) {s t : σ} {a : τ} (r : Star concrete s t)
    (rel : R s a) : ∃ b, Star abstract a b ∧ R t b := by
  induction r with
  | refl => exact ⟨a, .refl a, rel⟩
  | tail _ step ih =>
    obtain ⟨b, runB, relB⟩ := ih
    obtain ⟨c, runC, relC⟩ := sim _ _ b relB step
    exact ⟨c, runB.trans runC, relC⟩

/-- Invariants transport across a simulation relation. -/
theorem Simulates.transport {concrete : σ → σ → Prop} {abstract : τ → τ → Prop}
    {R : σ → τ → Prop} (sim : Simulates concrete abstract R) {inv : τ → Prop}
    (preserve : ∀ a b, inv a → abstract a b → inv b) {s t : σ} {a : τ}
    (r : Star concrete s t) (rel : R s a) (init : inv a) :
    ∃ b, Star abstract a b ∧ R t b ∧ inv b := by
  obtain ⟨b, runB, relB⟩ := sim.run r rel
  exact ⟨b, runB, relB, Star.invariant preserve runB init⟩

end Crucible
