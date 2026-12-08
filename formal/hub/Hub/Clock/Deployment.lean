import Hub.Clock
import Hub.Lease.Protocol
import Hub.Job.Protocol
import Hub.Effect.Guard

/-!
# One skew bound for the deployment

Every module that compares one actor's clock reading with a time another actor
wrote assumes a bound on how far two clocks differ. A deployment has one such
bound, because it has one set of machines and one time-synchronization
service. This module fixes it: the deployment's bound is
`Hub.Clock.Skew.standard`, five seconds, and `Skew.Valid` states what it must
be smaller than for the shared timings to mean what their modules say.

## The rule for every area

An area's timing structure may carry its own `skew` field, so that its
theorems can be stated for any value. Its *standard* value must be tied to the
deployment's bound in one of two ways, and the area must prove which:

* **It assumes a bound** (`Skew.Assumes`): its theorems take as a hypothesis
  that two readings differ by at most its constant. Then its constant must be
  at least the deployment's bound. `assumed_sound` shows the area's hypothesis
  then follows from the deployment's; `tighter_assumption_unsound` shows a
  smaller constant assumes something the deployment does not provide.
  Assuming more than five seconds is sound and only costs time: the area
  waits longer than it must.
* **It establishes a bound** (`Skew.Establishes`): the area qualifies its
  clocks more strictly (an uncertainty on each reading) and derives how far
  two readings can differ. Then its derived value must be at most the
  deployment's bound. `established_sound` shows readings that agree within the
  derived value agree within the deployment's.

Where each area's constant lives, and which case it is:

```text
Hub.Lease.Timing.skew              5   assumes   (controller, placementScan)
Hub.Control.Webhook.Posting.skew   5   assumes
Hub.Runtime.Egress.Timing.skew     5   assumes
Hub.Upload.Session.Timing.skew     5   assumes
Hub.Cache.Objects.Timing.skew      Hub.Clock.Skew.standard.bound   assumes
Hub.Iam.Timing.skew               30   assumes   (looser: sound, slower)
Hub.Authority.Timing.skew          4   establishes (2 * clockUncertainty)
```

`identity_assumes` and `authority_establishes` check the two values that are
not five. An area that changes its constant must keep the matching inequality,
and a deployment that loosens the bound must re-prove `Skew.Valid` and every
`Assumes`.

## What the bound must be smaller than

`Skew.Valid k lease job effect` is the list, for the three shared timing
structures:

* the lease's own `skew` field is this bound, and its stop-early margin
  covers it (`Hub.Lease.Timing.Valid.skew_covered` then holds of this bound);
* a holder that renews on schedule is never taken over: two heartbeats plus
  the bound fit strictly inside the lifetime (`on_schedule_never_lapsed`);
* a job claim outlasts the bound, so a claim just granted is not at once
  reclaimable by a worker whose clock runs ahead (`fresh_claim_not_reclaimable`);
* the shortest retry delay outlasts the bound, so a backoff is never erased
  by a fast clock (`retry_delay_respected`);
* the settlement wait covers the provider timeout, the continuation pause,
  and the bound, so a request that an agreeing clock could still consider in
  flight is never settled (`settled_past_landing_for_all`); and the receipt
  wait outlasts the bound.

`Skew.standard_valid` proves the deployed constants satisfy all of them, for
the controller lease and webhook jobs; `Skew.standard_valid_placementScan`
for the placement scan's lease and jobs.

## Theorems

* `assumed_sound`: readings within the deployment's bound are within any
  area constant that is at least as large.
* `established_sound`: readings within an area's derived bound are within the
  deployment's when the derived bound is no larger.
* `tighter_assumption_unsound`: readings five seconds apart satisfy the
  deployment's bound and not a four second assumption.
* `identity_assumes`, `authority_establishes`: identity's thirty seconds and
  the storage authority's four seconds are on the sound side.
* `Skew.standard_valid`, `Skew.standard_valid_placementScan`: the deployed
  bound is valid against the deployed lease, job, and settlement timings.
* `Skew.Valid.lease_valid`: with a valid bound, the lease's remaining
  inequalities are the lease's own validity.
* `on_schedule_never_lapsed`: a holder that renewed within two heartbeats is
  not expired on any agreeing clock.
* `fresh_claim_not_reclaimable`: a claim granted at an instant is not
  reclaimable at that instant by any agreeing clock.
* `retry_delay_respected`: a retry is not due on any agreeing clock at the
  instant its failure is recorded.
* `settled_past_landing_for_all`: when the guard may settle, the request's
  landing bound is past on every agreeing clock.
* `Skew.violations_nil_iff`: the executable check reports nothing exactly
  when the bound is valid.
-/

namespace Hub.Clock

/-! ## Assuming and establishing a bound -/

/-- An area that assumes its readings differ by at most `constant` is
consistent with the deployment when the deployment's bound is no larger. -/
def Skew.Assumes (k : Skew) (constant : Nat) : Prop :=
  k.bound ≤ constant

/-- An area that derives that its readings differ by at most `derived` meets
the deployment's bound when the derived value is no larger. -/
def Skew.Establishes (k : Skew) (derived : Nat) : Prop :=
  derived ≤ k.bound

/-- Whether an assumption is consistent is one comparison. -/
instance (k : Skew) (constant : Nat) : Decidable (k.Assumes constant) := by
  unfold Skew.Assumes; infer_instance

/-- Whether a derived bound suffices is one comparison. -/
instance (k : Skew) (derived : Nat) : Decidable (k.Establishes derived) := by
  unfold Skew.Establishes; infer_instance

/-- An area whose constant is at least the deployment's bound may use its own
agreement hypothesis: the deployment provides it. -/
theorem assumed_sound {k : Skew} {constant : Nat} (assumes : k.Assumes constant) {a b : Nat}
    (agree : Agree k a b) : Agree ⟨constant⟩ a b :=
  agree.weaken assumes

/-- An area that qualifies its clocks to within a smaller bound provides the
deployment's agreement. -/
theorem established_sound {k : Skew} {derived : Nat} (establishes : k.Establishes derived)
    {a b : Nat} (agree : Agree ⟨derived⟩ a b) : Agree k a b :=
  agree.weaken establishes

/-- An area that assumed less than the deployment's bound would assume
something false of the deployment: readings five seconds apart are within the
deployed bound and not within four seconds. -/
theorem tighter_assumption_unsound :
    ¬ Skew.standard.Assumes 4 ∧ Agree Skew.standard 100 105 ∧ ¬ Agree ⟨4⟩ 100 105 := by
  decide

/-- Identity assumes thirty seconds (`Hub.Iam.Timing.standard.skew`), which is
looser than the deployment's bound and therefore sound. -/
theorem identity_assumes : Skew.standard.Assumes 30 := by
  decide

/-- The storage authority derives four seconds from two seconds of
uncertainty per reading (`Hub.Authority.Timing.standard.skew`), which is
within the deployment's bound. -/
theorem authority_establishes : Skew.standard.Establishes 4 := by
  decide

/-! ## What the bound must be smaller than -/

/-- The inequalities between the deployment's skew bound and the shared
timings. -/
structure Skew.Valid (k : Skew) (lease : Lease.Timing) (job : Job.Timing)
    (effect : Effect.Timing) : Prop where
  /-- The lease's own skew constant is the deployment's bound. -/
  lease_agrees : lease.skew = k.bound
  /-- The holder's stop-early margin covers the bound. -/
  lease_margin : k.bound ≤ lease.margin
  /-- Two heartbeats and the bound fit strictly inside the lease lifetime. -/
  lease_schedule : 2 * lease.heartbeat + k.bound < lease.ttl
  /-- A job claim outlasts the bound. -/
  job_lease : k.bound < job.lease
  /-- The shortest retry delay outlasts the bound. -/
  job_backoff : k.bound < job.backoffBase
  /-- The settlement wait covers the landing bound and the skew bound. -/
  settle_slack : effect.providerTimeout + effect.continuation + k.bound ≤ effect.dispatchLag
  /-- The receipt wait outlasts the bound. -/
  receipt_slack : k.bound < effect.callLag

/-- The deployed bound is valid for the controller lease, webhook jobs, and
the standard settlement timing. -/
theorem Skew.standard_valid :
    Skew.standard.Valid Lease.Timing.controller Job.Timing.webhook Effect.Timing.standard :=
  ⟨by decide, by decide, by decide, by decide, by decide, by decide, by decide⟩

/-- The deployed bound is valid for the placement scan's lease and jobs. -/
theorem Skew.standard_valid_placementScan :
    Skew.standard.Valid Lease.Timing.placementScan Job.Timing.placementScan
      Effect.Timing.standard :=
  ⟨by decide, by decide, by decide, by decide, by decide, by decide, by decide⟩

/-- With a valid bound, the lease's `skew_covered` inequality holds, so the
lease's own validity needs only its heartbeat and renewal inequalities. -/
theorem Skew.Valid.lease_valid {k : Skew} {lease : Lease.Timing} {job : Job.Timing}
    {effect : Effect.Timing} (valid : k.Valid lease job effect) (beats : 0 < lease.heartbeat)
    (renews : 2 * lease.heartbeat + lease.margin ≤ lease.ttl) : lease.Valid :=
  ⟨beats, by rw [valid.lease_agrees]; exact valid.lease_margin, renews⟩

/-- A holder that renewed within the last two heartbeats, by its own clock,
is not expired on any clock that agrees with its own: no replica can take the
lease from a holder that is on schedule or one heartbeat late. -/
theorem on_schedule_never_lapsed {k : Skew} {lease : Lease.Timing} {job : Job.Timing}
    {effect : Effect.Timing} (valid : k.Valid lease job effect) {renewed mine other : Nat}
    (recent : mine ≤ renewed + 2 * lease.heartbeat) (agree : Agree k mine other) :
    expired other (renewed + lease.ttl) = false := by
  have ⟨_, near⟩ := agree
  have := valid.lease_schedule
  simp only [expired, decide_eq_false_iff_not]
  omega

/-- A job claim granted when the claimer's clock read `claimed` is not
reclaimable at that instant by any agreeing clock: skew alone never hands a
fresh claim to a second worker. -/
theorem fresh_claim_not_reclaimable {k : Skew} {lease : Lease.Timing} {job : Job.Timing}
    {effect : Effect.Timing} (valid : k.Valid lease job effect) {claimed other : Nat}
    (agree : Agree k claimed other) : expired other (claimed + job.lease) = false := by
  have ⟨_, near⟩ := agree
  have := valid.job_lease
  simp only [expired, decide_eq_false_iff_not]
  omega

/-- A retry is not due, on any agreeing clock, at the instant its failure is
recorded: every backoff is at least the base delay, which outlasts the bound. -/
theorem retry_delay_respected {k : Skew} {lease : Lease.Timing} {job : Job.Timing}
    {effect : Effect.Timing} (valid : k.Valid lease job effect) (timing : job.Valid)
    {failed other : Nat} (failures : Nat) (agree : Agree k failed other) :
    expired other (failed + Job.backoff job failures) = false := by
  have ⟨_, near⟩ := agree
  have skew := valid.job_backoff
  have base : job.backoffBase ≤ Job.backoff job failures := by
    have cap := timing.base_le_cap
    have power : 0 < 2 ^ failures := Nat.pow_pos (by decide)
    have : job.backoffBase ≤ job.backoffBase * 2 ^ failures := Nat.le_mul_of_pos_right _ power
    simp only [Job.backoff]
    omega
  simp only [expired, decide_eq_false_iff_not]
  omega

/-- When the guard may settle an intent dispatched at `sent` (its own clock
is past the settlement wait), the request's landing bound is past on every
clock that agrees with the guard's. Settlement therefore never races a
request that any actor within the bound could still consider in flight. -/
theorem settled_past_landing_for_all {k : Skew} {lease : Lease.Timing} {job : Job.Timing}
    {effect : Effect.Timing} (valid : k.Valid lease job effect) {sent mine other : Nat}
    (settleable : sent + effect.dispatchLag < mine) (agree : Agree k mine other) :
    effect.landBy sent < other := by
  have ⟨near, _⟩ := agree
  have := valid.settle_slack
  simp only [Effect.Timing.landBy, Hub.Time] at *
  omega

/-! ## Checking a configuration -/

/-- One inequality of `Skew.Valid` that a configuration breaks. -/
inductive Violation where
  /-- The lease's own skew constant differs from the deployment's bound. -/
  | leaseSkewDiffers
  /-- The lease's stop-early margin is smaller than the bound. -/
  | marginTooSmall
  /-- Two heartbeats and the bound do not fit inside the lease lifetime. -/
  | scheduleTooTight
  /-- A job claim does not outlast the bound. -/
  | claimTooShort
  /-- The shortest retry delay does not outlast the bound. -/
  | backoffTooShort
  /-- The settlement wait does not cover the landing bound plus the bound. -/
  | settlementTooSoon
  /-- The receipt wait does not outlast the bound. -/
  | receiptTooSoon
  deriving DecidableEq, Repr

/-- The violation, unless the condition holds. -/
private def unless_ (condition : Prop) [Decidable condition] (v : Violation) : List Violation :=
  if condition then [] else [v]

/-- No violation is reported exactly when the condition holds. -/
private theorem unless_nil {condition : Prop} [Decidable condition] {v : Violation} :
    unless_ condition v = [] ↔ condition := by
  unfold unless_
  split <;> simp [*]

/-- Every inequality of `Skew.Valid` that the configuration breaks, in the
order of the structure's fields. A deployment tool runs this over its
configured constants and refuses to start on a non-empty answer. -/
def Skew.violations (k : Skew) (lease : Lease.Timing) (job : Job.Timing)
    (effect : Effect.Timing) : List Violation :=
  unless_ (lease.skew = k.bound) .leaseSkewDiffers ++
    unless_ (k.bound ≤ lease.margin) .marginTooSmall ++
    unless_ (2 * lease.heartbeat + k.bound < lease.ttl) .scheduleTooTight ++
    unless_ (k.bound < job.lease) .claimTooShort ++
    unless_ (k.bound < job.backoffBase) .backoffTooShort ++
    unless_ (effect.providerTimeout + effect.continuation + k.bound ≤ effect.dispatchLag)
      .settlementTooSoon ++
    unless_ (k.bound < effect.callLag) .receiptTooSoon

/-- The check reports nothing exactly when the bound is valid. -/
theorem Skew.violations_nil_iff {k : Skew} {lease : Lease.Timing} {job : Job.Timing}
    {effect : Effect.Timing} :
    k.violations lease job effect = [] ↔ k.Valid lease job effect := by
  simp only [Skew.violations, List.append_eq_nil_iff, unless_nil]
  constructor
  · intro ⟨⟨⟨⟨⟨⟨a, b⟩, c⟩, d⟩, e⟩, f⟩, g⟩
    exact ⟨a, b, c, d, e, f, g⟩
  · intro ⟨a, b, c, d, e, f, g⟩
    exact ⟨⟨⟨⟨⟨⟨a, b⟩, c⟩, d⟩, e⟩, f⟩, g⟩

end Hub.Clock
