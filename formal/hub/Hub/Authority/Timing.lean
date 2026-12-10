import Hub.Clock

/-!
# Authority timing and clock readings

A *physical storage authority* is the permanent identity of one bucket or
prefix. Three independent durable stores cooperate to decide whether work may
be sent to it: the SQL database (what an operator reviewed), the ledger (what
was actually published), and the per-authority issuer (which signs short-lived
execution leases). None of them shares a clock with another, or with the
object guards that check leases. This module is the vocabulary for time that
the rest of `Hub.Authority` uses.

**Readings.** Every actor reads its own wall clock. A `Reading` is the value
read together with the *qualified uncertainty* of that clock: the operator's
reviewed bound on how far the reading can be from the true instant. An actor
never uses the bare reading. It uses `Reading.latest` (the true instant is no
later than this) when the question is "has this expired", and
`Reading.earliest` (the true instant is no earlier than this) when the
question is "has enough time passed". A reading is `admissible` only when it
is not behind the actor's durable clock floor, its uncertainty is within the
reviewed profile, and the lower bound does not underflow.

**The platform assumption.** `Reading.Qualified instant r` says the true
instant lies within the reading's stated uncertainty. Nothing in the model
proves it; it is what clock qualification of the issuer and of every guard
executor must establish. Two qualified readings of one instant differ by at
most `Timing.skew` (`qualified_agree`), which is the bound between the
issuer's clock and a guard's clock that the bounded-revocation theorems of
`Hub.Authority.Revocation` rest on. The model's `instant` is a reasoning
device: no actor reads it.

**The dispatch pause.** A guard checks a lease's expiry and then calls the
provider. The process can be paused between the two. `Timing.dispatchPause`
bounds that pause; it is the second platform assumption, and the reason the
admission cutoff is later than the largest expiry issued.

**Constants.** `Timing.standard` uses the Hub's deployed values: signed
control requests live at most thirty seconds and tolerate a timestamp five
seconds in the future; the lease profile allows a lifetime of at most 120
seconds and a clock uncertainty of two seconds. The dispatch pause of five
seconds is this specification's proposal: the code has no such constant yet.

## What an implementer must do

Read the clock once per decision, refuse a reading behind the durable floor,
and persist the reading as the new floor in the same write as the decision it
supported. Compare expiries against `latest` and waits against `earliest`.
Never compare a reading of one actor with a reading of another.

## Theorems

* `Timing.standard_valid`: the deployed constants satisfy every requirement.
* `Timing.standard_skew_within_deployment`: the skew the lease profile implies
  is within the five seconds the rest of the Hub assumes.
* `Reading.admissible_iff`: what an admissible reading satisfies.
* `Reading.earliest_le_instant`, `Reading.instant_le_latest`: a qualified
  reading brackets the true instant.
* `Reading.qualified_agree`: two qualified readings of one instant respect the
  skew bound.
* `Reading.exact_qualified`, `Reading.exact_admissible`: a reading with no
  uncertainty taken at the instant is qualified, and admissible once the
  instant has reached the floor.
* `requestTimely_iff`: what a timely control request satisfies.
* `requestTimely_bounded`: a timely request is accepted for less than its
  lifetime plus the future allowance.
* `request_not_from_future`: a request stamped by a sender whose clock agrees
  with the receiver's is never refused as coming from the future.
-/

namespace Hub.Authority

/-! ## Constants -/

/-- The durations the authority protocol depends on, in seconds. -/
structure Timing where
  /-- The longest lifetime of one execution lease: the reviewed profile's
  `maximum_lifetime`. -/
  maxLifetime : Nat
  /-- The largest qualified uncertainty any reading may claim: the reviewed
  profile's `maximum_clock_uncertainty`. -/
  clockUncertainty : Nat
  /-- The longest a guard's executor can be paused between checking a lease's
  expiry and invoking the provider. -/
  dispatchPause : Nat
  /-- The longest a signed control request stays valid. -/
  requestLifetime : Nat
  /-- How far in the future a control request's timestamp may be when it is
  received. -/
  futureSkew : Nat
  deriving DecidableEq, Repr

/-- The most two qualified readings of one instant can differ: each is within
`clockUncertainty` of the instant. This is the bound between the issuer's
clock and a guard's clock. -/
def Timing.skew (tm : Timing) : Nat :=
  2 * tm.clockUncertainty

/-- What the constants must satisfy. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A lease has a positive lifetime even after the issuer's own uncertainty
  is subtracted, so issuance is possible. -/
  lifetime : tm.clockUncertainty < tm.maxLifetime
  /-- The future allowance for control requests covers the skew between two
  qualified clocks. -/
  skewCovered : tm.skew ≤ tm.futureSkew
  /-- A control request outlives the future allowance, so a request stamped
  ahead of the receiver is still valid when the receiver's clock catches up. -/
  requestOutlivesSkew : tm.futureSkew < tm.requestLifetime

/-- The deployed constants: 120-second leases, two seconds of clock
uncertainty, a five-second dispatch pause, thirty-second control requests
with a five-second future allowance. -/
def Timing.standard : Timing :=
  { maxLifetime := 120, clockUncertainty := 2, dispatchPause := 5, requestLifetime := 30,
    futureSkew := 5 }

/-- The deployed constants are valid. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide, by decide, by decide⟩

/-- The skew implied by the lease profile is within the bound the rest of the
Hub assumes between its processes. -/
theorem Timing.standard_skew_within_deployment :
    Timing.standard.skew ≤ Hub.Clock.Skew.standard.bound := by
  decide

/-! ## Readings -/

/-- One reading of one actor's clock, with its qualified uncertainty. -/
structure Reading where
  /-- The seconds the actor's clock showed. -/
  observed : Nat
  /-- The qualified bound on how far `observed` is from the true instant. -/
  uncertainty : Nat
  deriving DecidableEq, Repr

namespace Reading

/-- The earliest the true instant can be. -/
def earliest (r : Reading) : Nat :=
  r.observed - r.uncertainty

/-- The latest the true instant can be. -/
def latest (r : Reading) : Nat :=
  r.observed + r.uncertainty

/-- Whether an actor may act on a reading: it is not behind the actor's
durable clock floor, its uncertainty is within the reviewed profile, and its
lower bound is not negative. -/
def admissible (tm : Timing) (floor : Nat) (r : Reading) : Bool :=
  decide (floor ≤ r.observed) && decide (r.uncertainty ≤ tm.clockUncertainty) &&
    decide (r.uncertainty ≤ r.observed)

/-- The platform assumption about clocks: the true instant lies within the
reading's stated uncertainty. -/
def Qualified (instant : Nat) (r : Reading) : Prop :=
  r.observed ≤ instant + r.uncertainty ∧ instant ≤ r.observed + r.uncertainty

/-- Whether a reading brackets an instant is decided by two comparisons. -/
instance (instant : Nat) (r : Reading) : Decidable (r.Qualified instant) := by
  unfold Qualified; infer_instance

/-- A reading with no uncertainty. -/
def exact (observed : Nat) : Reading :=
  ⟨observed, 0⟩

/-- An admissible reading is at or past the floor, within the profile's
uncertainty, and has a lower bound. -/
theorem admissible_iff {tm : Timing} {floor : Nat} {r : Reading} :
    r.admissible tm floor = true ↔
      floor ≤ r.observed ∧ r.uncertainty ≤ tm.clockUncertainty ∧ r.uncertainty ≤ r.observed := by
  simp [admissible, and_assoc]

/-- The lower bound of a qualified reading is not after the true instant. -/
theorem earliest_le_instant {instant : Nat} {r : Reading} (q : r.Qualified instant) :
    r.earliest ≤ instant := by
  have ⟨_, _⟩ := q
  simp only [earliest]
  omega

/-- The true instant is not after the upper bound of a qualified reading. -/
theorem instant_le_latest {instant : Nat} {r : Reading} (q : r.Qualified instant) :
    instant ≤ r.latest :=
  q.2

/-- Two qualified readings of one instant, each within the profile's
uncertainty, respect the skew bound. This is the named bound between the
issuer's clock and a guard's clock. -/
theorem qualified_agree {tm : Timing} {instant : Nat} {a b : Reading}
    (qa : a.Qualified instant) (qb : b.Qualified instant)
    (ua : a.uncertainty ≤ tm.clockUncertainty) (ub : b.uncertainty ≤ tm.clockUncertainty) :
    Hub.Clock.Agree ⟨tm.skew⟩ a.observed b.observed := by
  have ⟨_, _⟩ := qa
  have ⟨_, _⟩ := qb
  simp only [Hub.Clock.Agree, Timing.skew]
  omega

/-- A reading of exactly the instant is qualified. -/
theorem exact_qualified (instant : Nat) : (exact instant).Qualified instant :=
  ⟨Nat.le_refl _, Nat.le_refl _⟩

/-- A reading of exactly the instant is admissible once the instant has
reached the floor. -/
theorem exact_admissible (tm : Timing) {floor instant : Nat} (reached : floor ≤ instant) :
    (exact instant).admissible tm floor = true := by
  simp [admissible, exact, reached]

end Reading

/-! ## Control request lifetime -/

/-- Whether a receiver whose clock reads `now` accepts a signed control
request stamped `issued` and expiring at `expires`: the stamp is at most the
future allowance ahead, the request has not expired, and its lifetime is
within the limit. -/
def requestTimely (tm : Timing) (now issued expires : Nat) : Bool :=
  decide (issued ≤ now + tm.futureSkew) && decide (now < expires) &&
    decide (expires ≤ issued + tm.requestLifetime)

/-- A timely request satisfies the three comparisons. -/
theorem requestTimely_iff {tm : Timing} {now issued expires : Nat} :
    requestTimely tm now issued expires = true ↔
      issued ≤ now + tm.futureSkew ∧ now < expires ∧ expires ≤ issued + tm.requestLifetime := by
  simp [requestTimely, and_assoc]

/-- A timely request is accepted only while the receiver's clock is less than
the request lifetime past the stamp: a captured request cannot be replayed
later than that. -/
theorem requestTimely_bounded {tm : Timing} {now issued expires : Nat}
    (timely : requestTimely tm now issued expires = true) : now < issued + tm.requestLifetime := by
  have ⟨_, _, _⟩ := requestTimely_iff.mp timely
  omega

/-- A request stamped with the sender's reading is never refused as coming
from the future by a receiver whose clock agrees with the sender's within the
future allowance. -/
theorem request_not_from_future {tm : Timing} {sender receiver : Nat}
    (agree : Hub.Clock.Agree ⟨tm.futureSkew⟩ sender receiver) :
    sender ≤ receiver + tm.futureSkew :=
  agree.1

end Hub.Authority
