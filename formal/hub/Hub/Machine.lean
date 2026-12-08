import Hub.Relation

/-!
# Guarded machines

Every protocol in this library is written the same way: a state, a list of
events, a proposition saying when an event is allowed, a total function that
applies it, and an executable check that decides the proposition and names the
reason for a refusal. This module holds what those protocols share, so each
one states its own rules and nothing else.

* `StepOf allowed apply` is the step relation of a protocol: some allowed
  event takes the first state to the second.
* `checkWith` builds the executable check from a decidable guard and a
  function naming the refusal.
* `firstFailure` turns an ordered list of named conditions into the first
  reason that applies, so the order of the list is the order in which an
  implementation must report refusals.
* `traceWith` replays events, skips each refused one without changing the
  state, and reports every verdict. It is what the reference executable
  prints. `replay` is the same with each verdict as an optional refusal, and
  `replayFrom` stops at the first refusal and reports its position.
* `run` and `accepted` are the form used to exhibit concrete runs in
  counterexample theorems.
* `Refines`, `RefinesMany`, and `Simulates` relate two machines, so a theorem
  proved once of a protocol on its own holds of any larger machine that
  contains it.

## Theorems

* `checkWith_iff`: the executable check accepts exactly the allowed events.
* `traceWith_reaches`, `replayFrom_reaches`, `replay_reaches`, `attempt_reaches`: replaying takes
  only steps of the protocol, whatever was refused along the way.
* `traceWith_length`, `replay_length`: one verdict per event.
* `star_run`: a list of events each allowed in turn is a run.
* `Refines.star`, `Refines.invariant`: a run of the refining machine projects
  to a run of the refined one, and carries its invariants.
* `Refines.many`, `RefinesMany.star`, `RefinesMany.invariant`: the same when
  one step is a run of several steps of the other, which is what a
  transaction that cascades is.
* `Simulates.run`, `Simulates.transport`: the same through a relation instead
  of a projection.
* `part_refines`: applying an optional step of a machine is a step of it or
  changes nothing.
-/

namespace Hub

variable {σ τ ε ρ : Type}

/-! ## Steps and checks -/

/-- The step relation of a protocol: some allowed event takes `s` to `t`. -/
abbrev StepOf (allowed : σ → ε → Prop) (apply : σ → ε → σ) (s t : σ) : Prop :=
  ∃ e, allowed s e ∧ t = apply s e

/-- Decides whether an event is allowed, and names the refusal when it is
not. -/
def checkWith (allowed : σ → ε → Prop) [∀ s e, Decidable (allowed s e)] (reason : σ → ε → ρ)
    (s : σ) (e : ε) : Except ρ Unit :=
  if allowed s e then .ok () else .error (reason s e)

/-- The executable check accepts exactly the allowed events. -/
theorem checkWith_iff {allowed : σ → ε → Prop} [∀ s e, Decidable (allowed s e)]
    {reason : σ → ε → ρ} {s : σ} {e : ε} :
    checkWith allowed reason s e = .ok () ↔ allowed s e := by
  unfold checkWith
  split <;> simp_all

/-- The reason attached to the first condition that fails, or `fallback` when
every condition holds. -/
def firstFailure (fallback : ρ) : List (Bool × ρ) → ρ
  | [] => fallback
  | (ok, why) :: rest => if ok then firstFailure fallback rest else why

/-! ## Replaying events -/

/-- Replays events, recording for each whether it was accepted. A refused
event changes nothing and the replay continues. -/
def traceWith (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ) :
    List ε → List (Except ρ Unit) × σ
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () =>
      let later := traceWith check apply (apply s e) rest
      (.ok () :: later.1, later.2)
    | .error why =>
      let later := traceWith check apply s rest
      (.error why :: later.1, later.2)

/-- The trace of no events is empty and leaves the state alone. -/
@[simp] theorem traceWith_nil (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ) :
    traceWith check apply s [] = ([], s) := rfl

/-- The trace of a list starts with the verdict on its first event. -/
theorem traceWith_cons (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ) (e : ε)
    (rest : List ε) :
    (traceWith check apply s (e :: rest)).1.head? = some (check s e) := by
  simp only [traceWith]
  split <;> simp_all

/-- A trace takes only steps of the protocol. -/
theorem traceWith_reaches {check : σ → ε → Except ρ Unit} {apply : σ → ε → σ}
    {allowed : σ → ε → Prop} (sound : ∀ s e, check s e = .ok () → allowed s e)
    (s : σ) (events : List ε) :
    Star (StepOf allowed apply) s (traceWith check apply s events).2 := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [traceWith]
    cases decided : check s e with
    | ok done => exact Star.head ⟨e, sound s e decided, rfl⟩ (ih (apply s e))
    | error why => exact ih s

/-- A trace reports one verdict per event. -/
theorem traceWith_length (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ)
    (events : List ε) : (traceWith check apply s events).1.length = events.length := by
  induction events generalizing s with
  | nil => rfl
  | cons e rest ih =>
    simp only [traceWith]
    cases check s e with
    | ok done => simp [ih]
    | error why => simp [ih]

/-- Replays events and stops at the first one refused, reporting its position,
counted from `index`, and the reason. -/
def replayFrom (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (index : Nat) :
    σ → List ε → Except (Nat × ρ) σ
  | s, [] => .ok s
  | s, e :: rest =>
    match check s e with
    | .ok () => replayFrom check apply (index + 1) (apply s e) rest
    | .error why => .error (index, why)

/-- A replay that finishes took only steps of the protocol, so every theorem
about reachable states holds of its result. -/
theorem replayFrom_reaches {check : σ → ε → Except ρ Unit} {apply : σ → ε → σ}
    {allowed : σ → ε → Prop} (sound : ∀ s e, check s e = .ok () → allowed s e)
    {events : List ε} {index : Nat} {s t : σ}
    (done : replayFrom check apply index s events = .ok t) : Star (StepOf allowed apply) s t := by
  induction events generalizing index s with
  | nil =>
    simp only [replayFrom, Except.ok.injEq] at done
    exact done ▸ .refl s
  | cons e rest ih =>
    simp only [replayFrom] at done
    cases decided : check s e with
    | ok accepted =>
      rw [decided] at done
      exact Star.head ⟨e, sound s e decided, rfl⟩ (ih done)
    | error why =>
      rw [decided] at done
      cases done

/-- Tries one step: the refusal if any, and the state afterwards. The
reference executable uses it to interleave steps of several protocols. -/
def attempt (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ) (e : ε) :
    Option ρ × σ :=
  match check s e with
  | .ok () => (none, apply s e)
  | .error why => (some why, s)

/-- An attempted step is a step of the protocol or changes nothing. -/
theorem attempt_reaches {check : σ → ε → Except ρ Unit} {apply : σ → ε → σ}
    {allowed : σ → ε → Prop} (sound : ∀ s e, check s e = .ok () → allowed s e) (s : σ) (e : ε) :
    Star (StepOf allowed apply) s (attempt check apply s e).2 := by
  unfold attempt
  cases decided : check s e with
  | ok done => exact Star.single ⟨e, sound s e decided, rfl⟩
  | error why => exact .refl s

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

/-- A replay takes only steps of the protocol. -/
theorem replay_reaches {check : σ → ε → Except ρ Unit} {apply : σ → ε → σ}
    {allowed : σ → ε → Prop} (sound : ∀ s e, check s e = .ok () → allowed s e)
    (s : σ) (events : List ε) :
    Star (StepOf allowed apply) s (replay check apply s events).2 := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [replay]
    cases decided : check s e with
    | ok done => exact Star.head ⟨e, sound s e decided, rfl⟩ (ih (apply s e))
    | error why => exact ih s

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

/-! ## Exhibiting runs -/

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
    Star (StepOf allowed apply) s (run apply s events) := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [accepted, Bool.and_eq_true, decide_eq_true_eq] at ok
    exact Star.head ⟨e, ok.1, rfl⟩ (ih ok.2)

/-! ## Refinement through a projection -/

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
theorem RefinesMany.invariant {concrete : σ → σ → Prop} {abstract : τ → τ → Prop}
    {view : σ → τ} (refines : RefinesMany concrete abstract view) {inv : τ → Prop}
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

/-! ## Simulation through a relation -/

/-- `R` is a simulation of the concrete step relation by the pattern's: every
concrete step from related states is matched by a run of the pattern ending
in related states. -/
def Simulates (concrete : σ → σ → Prop) (pattern : τ → τ → Prop) (R : σ → τ → Prop) : Prop :=
  ∀ s t a, R s a → concrete s t → ∃ b, Star pattern a b ∧ R t b

/-- A run of the concrete machine is matched by a run of the pattern that
ends in related states. -/
theorem Simulates.run {concrete : σ → σ → Prop} {pattern : τ → τ → Prop} {R : σ → τ → Prop}
    (sim : Simulates concrete pattern R) {s t : σ} {a : τ} (run : Star concrete s t)
    (related : R s a) : ∃ b, Star pattern a b ∧ R t b := by
  induction run with
  | refl => exact ⟨a, .refl a, related⟩
  | tail _ step ih =>
    obtain ⟨b, runB, relB⟩ := ih
    obtain ⟨c, runC, relC⟩ := sim _ _ b relB step
    exact ⟨c, runB.trans runC, relC⟩

/-- An invariant of the pattern holds of the pattern state related to every
reachable concrete state. -/
theorem Simulates.transport {concrete : σ → σ → Prop} {pattern : τ → τ → Prop}
    {R : σ → τ → Prop} (sim : Simulates concrete pattern R) {inv : τ → Prop}
    (preserve : ∀ a b, inv a → pattern a b → inv b) {s t : σ} {a : τ}
    (run : Star concrete s t) (related : R s a) (init : inv a) :
    ∃ b, Star pattern a b ∧ R t b ∧ inv b := by
  obtain ⟨b, runB, relB⟩ := sim.run run related
  exact ⟨b, runB, relB, Star.invariant preserve runB init⟩

end Hub
