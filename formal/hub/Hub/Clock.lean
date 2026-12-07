import Hub.Base

/-!
# Clocks

A Hub deployment is several identical processes and no shared clock. No SQL
statement reads database time: every `now`, every lease expiry, and every
grace comparison is the wall clock of the process that makes it, passed to the
database as a value. Two replicas therefore disagree about the time, and a
replica that stalls (a long garbage-collection pause, a suspended virtual
machine, a slow provider call) acts on a reading that is already old.

This module is the vocabulary for reasoning about that.

* A **reading** is a number of seconds (a `Hub.Time`, written `Nat` in the
  signatures here so that arithmetic goals stay in the form the `omega`
  decision procedure reads) taken from one actor's clock. Protocol events
  carry the reading their actor used, so a protocol's theorems quantify over
  every reading an actor could have had.
* `Skew` is the one platform assumption about clocks: a bound on how far two
  actors' readings, taken at the same instant, differ. `Agree k a b` says two
  simultaneous readings respect it. Nothing in the model proves a skew bound;
  it is a fact about the deployment (time synchronization on every replica),
  and a theorem that needs it takes `Agree` as a named hypothesis.
* `expired`, `expiredForAll`, and `liveForAll` are the three questions an actor
  asks about an expiry time: is it past by my clock; is it past by every clock
  within the bound; is it still in the future by every clock within the bound.
  Between the last two lies a window of `2 * bound` seconds in which actors may
  disagree, and a correct protocol does not rely on either answer there.
* `Clocks`, `Event`, and `Step` describe clocks as a transition system: each
  actor's clock only moves forward, on its own, and time passing for everyone
  keeps a bound that already holds.

## Which results need the skew bound

A design decision runs through `Hub.Lease`, `Hub.Epoch`, and `Hub.Job`: safety
never rests on clocks.

* **Needs no clock assumption.** Every *fenced* design: a write that names its
  lease token, a collector apply that names its captured epoch, a job
  completion that names its claim number, each compared in the same atomic step
  as the write. Their safety theorems (`Hub.Lease.fenced_out`,
  `Hub.Lease.one_writer_per_generation`, `Hub.Epoch.applied_plans_valid`,
  `Hub.Job.result_recorded_once`, and the rest) hold for arbitrary readings:
  clocks that run fast, run slow, jump, or step backwards. A replica with a
  fast clock can take a lease over early; the old holder's writes are then
  refused, so the cost is wasted work, never a double write.
* **Needs the skew bound.** Two things only.
  1. *Effects the database cannot fence*: a provider call, an object-store
     copy, an outbound request. Nothing compares a token when such an effect
     lands, so the holder must stop early by its own clock. The rule is
     `liveForAll`: act only while the expiry is more than the skew bound away,
     and start an effect only if it will have landed by then
     (`liveForAll_not_expired`, `effect_lands_live`, and
     `Hub.Lease.no_takeover_while_acting`).
  2. *Liveness*: how soon a crashed holder's lease can be taken over. A lease
     that has expired by every clock within the bound (`expiredForAll`) can be
     taken by any replica; with unbounded skew a slow replica may wait
     arbitrarily long, but nothing unsafe happens.
* **Unfenced designs need it for safety**, which is why the model rejects them:
  `Hub.Lease.admission_only_double_write` shows a lease that only gates
  admission letting two holders write as soon as one reading is stale.

## What an implementer must do

Read the clock once per decision and pass that reading to the statement that
uses it. Never treat "my lease has not expired by my clock" as permission for
a database write: put the token comparison in the write's own transaction. For
an effect outside the database, check `liveForAll` (or `Hub.Lease.mayStart`
with the effect's time budget) immediately before starting it, and bound the
effect with a deadline measured on the same clock.

## Theorems

* `Agree.refl`, `Agree.symm`, `Agree.weaken`: a reading agrees with itself;
  agreement is symmetric; a looser bound still holds.
* `standard_agree_example`: the deployed bound is satisfiable and not trivial.
* `expiredForAll_expired`: an expiry past by the bound on my clock is past on
  every agreeing clock.
* `liveForAll_not_expired`: a holder that stops acting `bound` seconds before
  the expiry by its own clock has stopped before any agreeing clock considers
  the lease expired.
* `expired_stops_holder`: when any agreeing clock considers the lease expired,
  the holder's own rule has already told it to stop.
* `effect_lands_live`: an effect started with a budget that ends `bound`
  seconds before the expiry lands before any agreeing clock considers the
  lease expired, provided the effect takes no longer than its budget.
* `expiredForAll_not_live`: no reading is both past for all and live for all.
* `disagreement_window`: inside the window around the expiry, two agreeing
  clocks can answer differently.
* `step_monotone`, `reach_monotone`: no actor's clock moves backwards in a run.
* `elapse_keeps_within`: time passing for everyone keeps the bound.
* `advance_can_break_within`: one clock moving on its own can break the bound,
  so the bound is an assumption about the platform, not a consequence.

## The deployment's bound

`Skew.standard` is the one skew bound of a deployment. Every area's own skew
constant must be tied to it: `Hub.Clock.Deployment` (a separate module,
because it reads the lease, job, and settlement timings) states what the
bound must be smaller than (`Skew.Valid`), proves the deployed value valid,
and gives the rule and the list of constants for the other areas. The time
axis itself (how many seconds until a takeover, a retry, or a settlement) is
in `Hub.Lease.Timed`, `Hub.Job.Timed`, and `Hub.Effect.Fair`, built on the
fair-run theory of `Hub.Fair`.
-/

namespace Hub.Clock

/-! ## The skew bound -/

/-- The platform's bound on clock disagreement. -/
structure Skew where
  /-- The most two actors' readings of the same instant may differ, in
  seconds. -/
  bound : Nat
  deriving DecidableEq, Repr

/-- The bound the Hub assumes between its own processes: five seconds, the
tolerance the signed plans exchanged between the native process and the Worker
already allow for a timestamp from the future. -/
def Skew.standard : Skew := ⟨5⟩

/-- Two readings taken at the same instant respect the bound: neither is more
than `bound` seconds ahead of the other. -/
def Agree (k : Skew) (a b : Nat) : Prop :=
  a ≤ b + k.bound ∧ b ≤ a + k.bound

/-- Agreement is decided by two comparisons. -/
instance (k : Skew) (a b : Nat) : Decidable (Agree k a b) := by
  unfold Agree; infer_instance

/-- A reading agrees with itself. -/
theorem Agree.refl (k : Skew) (a : Nat) : Agree k a a :=
  ⟨Nat.le_add_right a k.bound, Nat.le_add_right a k.bound⟩

/-- Agreement does not depend on which reading is named first. -/
theorem Agree.symm {k : Skew} {a b : Nat} (h : Agree k a b) : Agree k b a :=
  ⟨h.2, h.1⟩

/-- Readings that respect a bound respect every looser bound. -/
theorem Agree.weaken {k wider : Skew} {a b : Nat} (h : Agree k a b)
    (looser : k.bound ≤ wider.bound) : Agree wider a b := by
  have ⟨ab, ba⟩ := h
  exact ⟨by omega, by omega⟩

/-- Under the deployed bound, readings five seconds apart agree and readings
six seconds apart do not. -/
theorem standard_agree_example :
    Agree Skew.standard 100 105 ∧ ¬ Agree Skew.standard 100 106 := by
  decide

/-! ## Questions about an expiry -/

/-- Expired by my clock: the expiry is not after my reading. A lease is live
strictly before its expiry and expired from the expiry on. -/
def expired (now expires : Nat) : Bool :=
  decide (expires ≤ now)

/-- Expired by every clock within the bound: my reading is at least `bound`
seconds past the expiry. -/
def expiredForAll (k : Skew) (now expires : Nat) : Bool :=
  decide (expires + k.bound ≤ now)

/-- Live by every clock within the bound: the expiry is more than `bound`
seconds after my reading. This is the test a holder applies before any effect
that nothing else fences. -/
def liveForAll (k : Skew) (now expires : Nat) : Bool :=
  decide (now + k.bound < expires)

/-- An expiry that is past by the bound on my clock is past on every clock
that agrees with mine. -/
theorem expiredForAll_expired {k : Skew} {now other expires : Nat}
    (past : expiredForAll k now expires = true) (agree : Agree k now other) :
    expired other expires = true := by
  have ⟨_, _⟩ := agree
  simp only [expiredForAll, expired, decide_eq_true_eq] at *
  omega

/-- A holder that stops acting `bound` seconds before the expiry, by its own
clock, has stopped before any clock that agrees with its own considers the
lease expired. -/
theorem liveForAll_not_expired {k : Skew} {now other expires : Nat}
    (live : liveForAll k now expires = true) (agree : Agree k now other) :
    expired other expires = false := by
  have ⟨_, _⟩ := agree
  simp only [liveForAll, decide_eq_true_eq] at live
  simp only [expired, decide_eq_false_iff_not]
  omega

/-- When any agreeing clock considers the lease expired, the holder's own rule
has already told it to stop. -/
theorem expired_stops_holder {k : Skew} {now other expires : Nat}
    (past : expired other expires = true) (agree : Agree k now other) :
    liveForAll k now expires = false := by
  have ⟨_, _⟩ := agree
  simp only [expired, decide_eq_true_eq] at past
  simp only [liveForAll, decide_eq_false_iff_not]
  omega

/-- An effect that nothing fences is safe to start when its whole budget ends
`bound` seconds before the expiry. If the effect lands when the holder's clock
reads `landed`, no later than the budget allows, then no clock agreeing with
the holder's at that instant considers the lease expired. The hypothesis
`within` is the platform fact the rule rests on: the effect is bounded by a
deadline on the holder's own clock. -/
theorem effect_lands_live {k : Skew} {now budget landed other expires : Nat}
    (room : liveForAll k (now + budget) expires = true) (within : landed ≤ now + budget)
    (agree : Agree k landed other) : expired other expires = false := by
  have ⟨_, _⟩ := agree
  simp only [liveForAll, decide_eq_true_eq] at room
  simp only [expired, decide_eq_false_iff_not]
  omega

/-- No reading is both past for every clock and live for every clock. -/
theorem expiredForAll_not_live {k : Skew} {now expires : Nat}
    (past : expiredForAll k now expires = true) : liveForAll k now expires = false := by
  simp only [expiredForAll, decide_eq_true_eq] at past
  simp only [liveForAll, decide_eq_false_iff_not]
  omega

/-- Inside the window around the expiry two agreeing clocks can answer
differently: with the deployed bound and an expiry at 300, a clock reading 298
calls the lease live while a clock reading 302 calls it expired. Neither
answer may be relied on there, which is why the holder stops at
`liveForAll` and a database write is fenced by token instead. -/
theorem disagreement_window :
    Agree Skew.standard 298 302 ∧ expired 298 300 = false ∧ expired 302 300 = true ∧
      liveForAll Skew.standard 298 300 = false ∧ expiredForAll Skew.standard 302 300 = false := by
  decide

/-! ## Clocks as a transition system -/

/-- Each actor's current reading. -/
abbrev Clocks (α : Type) := α → Nat

/-- Every pair of actors' readings respects the bound. -/
def Within {α : Type} (k : Skew) (c : Clocks α) : Prop :=
  ∀ a b, Agree k (c a) (c b)

/-- How clocks change. -/
inductive Event (α : Type) where
  /-- One actor's clock moves to a later reading on its own: a correction, a
  drift, or a process that was stalled catching up. -/
  | advance (actor : α) (to : Nat)
  /-- Time passes: every actor's clock moves forward by the same amount. -/
  | elapse (seconds : Nat)

variable {α : Type}

/-- When a clock change may happen: an actor's clock never moves backwards. -/
def Allowed (c : Clocks α) : Event α → Prop
  | .advance a to => c a ≤ to
  | .elapse _ => True

/-- The readings after a change. -/
def apply [DecidableEq α] (c : Clocks α) : Event α → Clocks α
  | .advance a to => fun b => if b = a then to else c b
  | .elapse seconds => fun b => c b + seconds

/-- One change of the clocks. -/
def Step [DecidableEq α] (c d : Clocks α) : Prop :=
  ∃ e, Allowed c e ∧ d = apply c e

/-- No actor's clock moves backwards in one change. -/
theorem step_monotone [DecidableEq α] {c d : Clocks α} (step : Step c d) (a : α) :
    c a ≤ d a := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | advance b to =>
    simp only [apply]
    split
    · next same => rw [same]; exact allowed
    · exact Nat.le_refl _
  | elapse seconds => exact Nat.le_add_right _ _

/-- No actor's clock moves backwards in a run. -/
theorem reach_monotone [DecidableEq α] {c d : Clocks α} (run : Star Step c d) (a : α) :
    c a ≤ d a := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih => exact Nat.le_trans ih (step_monotone step a)

/-- Time passing for everyone keeps a bound that already holds. -/
theorem elapse_keeps_within [DecidableEq α] {k : Skew} {c : Clocks α} (within : Within k c)
    (seconds : Nat) : Within k (apply c (.elapse seconds)) := by
  intro a b
  have ⟨_, _⟩ := within a b
  simp only [apply, Agree]
  omega

/-- One clock moving on its own can break the bound: two clocks that agree
stop agreeing when one jumps ahead. The bound is therefore an assumption about
the platform, to be kept by time synchronization, and never a consequence of
the protocol. -/
theorem advance_can_break_within :
    ∃ (c : Clocks Bool) (e : Event Bool),
      Within Skew.standard c ∧ Allowed c e ∧ ¬ Within Skew.standard (apply c e) := by
  refine ⟨fun _ => 0, .advance true 60, fun a b => Agree.refl _ _, Nat.zero_le _, fun within => ?_⟩
  have h := (within true false).1
  simp [apply, Skew.standard] at h

end Hub.Clock
