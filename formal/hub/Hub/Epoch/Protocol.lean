import Hub.Base

/-!
# The epoch-fenced collector: state and steps

The resource, its epoch, the collectors' captures, the steps writers and
collectors may take, and the decision procedure the reference executable
runs. `Hub.Epoch` explains the design and what backs each guard; this module
is its definition.

* `System` is the resource being collected, abstractly: how a mutation
  changes it, how a plan changes it, and when a plan is valid for a state.
* `System.Harmless` and `Sound` state the rule for skipping the bump: only a
  mutation that cannot invalidate any plan may leave the epoch alone.
* `State` is the resource, its epoch, each collector's volatile capture, and
  the history of applied plans that the theorems speak about.
* `Event` is one step of a writer or a collector. `Allowed` says when the
  step may happen and `apply` what it does. `Step` is any allowed step.
* `check` decides `Allowed` and names the reason for a refusal. `replay`
  stops at the first refusal; `trace` records each step's outcome and carries
  on, a refused step changing nothing.

## Theorems

* `ready_iff`: a collector may apply when it holds a plan captured at the
  current epoch.
* `check_sound`, `check_complete`: the decision accepts exactly the allowed
  steps.
* `replayFrom_reaches`, `replay_reaches`, `trace_reaches`: a replay takes
  only steps of the protocol.
-/

namespace Hub.Epoch

/-! ## The resource -/

/-- The resource a collector works on, abstractly. `σ` is its state, `μ` the
mutations writers make, and `π` the plans collectors compute. -/
structure System (σ μ π : Type) where
  /-- What a writer's mutation does to the resource. -/
  act : μ → σ → σ
  /-- What applying a collector's plan does to the resource. -/
  run : π → σ → σ
  /-- Whether a plan is valid for a state: applying it there does only what
  the collector intended. A plan computed from a state is valid for that
  state; a later mutation may make it invalid. -/
  valid : π → σ → Bool

variable {σ μ π κ : Type}

/-- A mutation that cannot invalidate any plan: whatever was valid before it
is valid after it. -/
def System.Harmless (sys : System σ μ π) (m : μ) : Prop :=
  ∀ p st, sys.valid p st = true → sys.valid p (sys.act m st) = true

/-- The rule for the mutations that skip the bump: every mutation classed as
quiet is harmless. This is a proof obligation on whoever instantiates the
module, discharged once per mutation class. -/
def Sound (sys : System σ μ π) (quiet : μ → Bool) : Prop :=
  ∀ m, quiet m = true → sys.Harmless m

/-! ## State -/

/-- What a collector remembers between capturing the epoch and applying. -/
structure Capture (π : Type) where
  /-- The epoch the collector read before it looked at anything else. -/
  epoch : Nat
  /-- The plan it has computed since, if it has finished computing one. -/
  plan : Option π
  deriving DecidableEq, Repr

/-- The record of one applied plan. Proof bookkeeping, except that an
implementation will usually keep the same facts as its collection history. -/
structure Applied (κ π : Type) where
  /-- The collector that applied. -/
  collector : κ
  /-- The epoch the plan was captured at, which was the current epoch when it
  was applied. -/
  epoch : Nat
  /-- The plan. -/
  plan : π
  /-- Whether the plan was valid for the resource at the moment it was
  applied. The protocol guarantees `true`; the counterexample reaches
  `false`. -/
  valid : Bool
  deriving DecidableEq, Repr

/-- The resource, its epoch, the collectors, and the history. -/
structure State (σ π κ : Type) where
  /-- The resource. Durable. -/
  resource : σ
  /-- The epoch: a counter on the resource's own state row. Durable. -/
  epoch : Nat
  /-- Each collector's capture. Volatile: lost in a crash. (A collector that
  persists its plan for review keeps the same two fields durably; the
  theorems do not depend on which.) -/
  captures : Map κ (Capture π)
  /-- Every applied plan, newest first. -/
  applied : List (Applied κ π)

/-- One step of a writer or a collector. -/
inductive Event (μ π κ : Type) where
  /-- A writer's mutation, which bumps the epoch in the same atomic step.
  With `expect`, the mutation also compares the epoch with the value the
  writer read: use this when the mutation's own precondition was evaluated
  from reads that a collection could have changed. -/
  | mutate (m : μ) (expect : Option Nat)
  /-- A mutation that leaves the epoch alone. Allowed only for a mutation
  class that cannot invalidate a plan. -/
  | quiet (m : μ)
  /-- A collector reads the epoch, before it reads anything it will plan
  from. -/
  | capture (c : κ)
  /-- A collector finishes computing a plan from what it has read since its
  capture. -/
  | plan (c : κ) (p : π)
  /-- A collector applies its plan, comparing the epoch with its capture and
  bumping it, in one atomic step with the plan's changes. -/
  | apply (c : κ)
  /-- A collector's process dies or is stopped: it forgets its capture. -/
  | crash (c : κ)

/-! ## Guards -/

/-- Whether a mutation's expected epoch, if it names one, is the current
epoch. -/
def expected (epoch : Nat) : Option Nat → Bool
  | some e => decide (e = epoch)
  | none => true

/-- Whether a collector has captured an epoch. -/
def capturing (s : State σ π κ) (c : κ) : Bool :=
  (s.captures c).isSome

/-- Whether a collector may apply: it holds a plan, and the epoch it captured
is still the current epoch. -/
def ready (s : State σ π κ) (c : κ) : Bool :=
  match s.captures c with
  | some cap => cap.plan.isSome && decide (cap.epoch = s.epoch)
  | none => false

/-- A collector may apply when it holds a plan captured at the current
epoch. -/
theorem ready_iff {s : State σ π κ} {c : κ} :
    ready s c = true ↔
      ∃ cap p, s.captures c = some cap ∧ cap.plan = some p ∧ cap.epoch = s.epoch := by
  cases hc : s.captures c with
  | none => simp [ready, hc]
  | some cap => cases hp : cap.plan <;> simp [ready, hc, hp]

/-- When a step may happen.

* `mutate`: always, or when the expected epoch is current. Backed by
  `UPDATE state SET epoch = epoch + 1 WHERE id = :resource [AND epoch = :read]`
  expecting one row, in the same transaction as the mutation's own writes.
* `quiet`: only for a mutation class the instantiation has shown harmless.
* `capture`: always. It is a read.
* `plan`: the collector has a capture, and the plan is valid for the resource
  as it now is. The second condition is not a database guard: it says the
  collector computed its plan correctly from what it read after its capture.
* `apply`: the collector holds a plan and its captured epoch is current.
  Backed by `UPDATE state SET epoch = epoch + 1 WHERE id = :resource AND
  epoch = :captured` expecting one row, in the same transaction as the plan's
  changes.
* `crash`: always. -/
def Allowed (sys : System σ μ π) (quiet : μ → Bool) (s : State σ π κ) : Event μ π κ → Prop
  | .mutate _ expect => expected s.epoch expect = true
  | .quiet m => quiet m = true
  | .capture _ => True
  | .plan c p => capturing s c = true ∧ sys.valid p s.resource = true
  | .apply c => ready s c = true
  | .crash _ => True

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (sys : System σ μ π) (quiet : μ → Bool) (s : State σ π κ) (e : Event μ π κ) :
    Decidable (Allowed sys quiet s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. A mutation and an apply bump the epoch with their
change. A capture records the epoch and forgets any earlier plan. An apply
records the plan it applied and whether it was valid at that moment. -/
def apply [DecidableEq κ] (sys : System σ μ π) (s : State σ π κ) : Event μ π κ → State σ π κ
  | .mutate m _ => { s with resource := sys.act m s.resource, epoch := s.epoch + 1 }
  | .quiet m => { s with resource := sys.act m s.resource }
  | .capture c => { s with captures := s.captures.set c ⟨s.epoch, none⟩ }
  | .plan c p =>
    match s.captures c with
    | some cap => { s with captures := s.captures.set c ⟨cap.epoch, some p⟩ }
    | none => s
  | .apply c =>
    match s.captures c with
    | some cap =>
      match cap.plan with
      | some p =>
        { resource := sys.run p s.resource
          epoch := s.epoch + 1
          captures := s.captures.erase c
          applied := ⟨c, cap.epoch, p, sys.valid p s.resource⟩ :: s.applied }
      | none => s
    | none => s
  | .crash c => { s with captures := s.captures.erase c }

/-- One step of the system: any participant takes any step it is allowed. -/
def Step [DecidableEq κ] (sys : System σ μ π) (quiet : μ → Bool) (s t : State σ π κ) : Prop :=
  ∃ e, Allowed sys quiet s e ∧ t = apply sys s e

/-- A resource before any mutation or collection. -/
def State.initial (resource : σ) : State σ π κ :=
  { resource := resource, epoch := 0, captures := Map.empty, applied := [] }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- A compared mutation or an apply named an epoch that is no longer
  current: something committed in between. The actor must read again. -/
  | staleEpoch
  /-- A mutation that can invalidate a plan tried to skip the bump. -/
  | mustBump
  /-- Plan or apply: the collector has no capture. -/
  | noCapture
  /-- Apply: the collector has a capture and no plan. -/
  | noPlan
  /-- Plan: the plan is not valid for the resource as it now is. -/
  | planInvalid
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State σ π κ) : Event μ π κ → Refusal
  | .mutate _ _ => .staleEpoch
  | .quiet _ => .mustBump
  | .capture _ => .noCapture
  | .plan c _ => if capturing s c then .planInvalid else .noCapture
  | .apply c =>
    match s.captures c with
    | some cap => if cap.plan.isSome then .staleEpoch else .noPlan
    | none => .noCapture
  | .crash _ => .noCapture

variable {sys : System σ μ π} {quiet : μ → Bool}

/-- Decides whether a step is allowed, and says why not. -/
def check (sys : System σ μ π) (quiet : μ → Bool) (s : State σ π κ) (e : Event μ π κ) :
    Except Refusal Unit :=
  if Allowed sys quiet s e then .ok () else .error (reason s e)

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State σ π κ} {e : Event μ π κ}
    (accepted : check sys quiet s e = .ok ()) : Allowed sys quiet s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State σ π κ} {e : Event μ π κ} (allowed : Allowed sys quiet s e) :
    check sys quiet s e = .ok () := by
  simp [check, allowed]

/-- Replays steps from a state, stopping at the first refusal with its
position and reason. -/
def replayFrom [DecidableEq κ] (sys : System σ μ π) (quiet : μ → Bool) (index : Nat)
    (s : State σ π κ) : List (Event μ π κ) → Except (Nat × Refusal) (State σ π κ)
  | [] => .ok s
  | e :: rest =>
    match check sys quiet s e with
    | .ok () => replayFrom sys quiet (index + 1) (apply sys s e) rest
    | .error why => .error (index, why)

/-- Replays steps from a state, stopping at the first refusal. -/
def replay [DecidableEq κ] (sys : System σ μ π) (quiet : μ → Bool) (s : State σ π κ)
    (events : List (Event μ π κ)) : Except (Nat × Refusal) (State σ π κ) :=
  replayFrom sys quiet 0 s events

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace [DecidableEq κ] (sys : System σ μ π) (quiet : μ → Bool) (s : State σ π κ) :
    List (Event μ π κ) → List (Except Refusal Unit) × State σ π κ
  | [] => ([], s)
  | e :: rest =>
    match check sys quiet s e with
    | .ok () =>
      (.ok () :: (trace sys quiet (apply sys s e) rest).1,
        (trace sys quiet (apply sys s e) rest).2)
    | .error why => (.error why :: (trace sys quiet s rest).1, (trace sys quiet s rest).2)

/-- A replay that finishes took only steps of the protocol. -/
theorem replayFrom_reaches [DecidableEq κ] :
    ∀ (events : List (Event μ π κ)) (index : Nat) (s t : State σ π κ),
      replayFrom sys quiet index s events = .ok t → Star (Step sys quiet) s t
  | [], _, s, t, done => by
    simp only [replayFrom, Except.ok.injEq] at done
    exact done ▸ .refl s
  | e :: rest, index, s, t, done => by
    simp only [replayFrom] at done
    split at done
    · next accepted =>
      exact Star.head ⟨e, check_sound accepted, rfl⟩ (replayFrom_reaches rest _ _ t done)
    · cases done

/-- A replay that finishes took only steps of the protocol, so every theorem
about reachable states holds of its result. -/
theorem replay_reaches [DecidableEq κ] {events : List (Event μ π κ)} {s t : State σ π κ}
    (done : replay sys quiet s events = .ok t) : Star (Step sys quiet) s t :=
  replayFrom_reaches events 0 s t done

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches [DecidableEq κ] :
    ∀ (events : List (Event μ π κ)) (s : State σ π κ),
      Star (Step sys quiet) s (trace sys quiet s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

end Hub.Epoch
