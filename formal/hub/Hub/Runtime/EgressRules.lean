import Hub.Runtime.Egress

/-!
# The egress gateway with one rule dropped

`Hub.Runtime.Egress` specifies the gateway. This module restates it with its
one clock-dependent rule as a switch, so that the reference executable can
replay the same steps under the specified rule and under the weaker rule
that the surveyed implementation uses, and so that the difference between
them is a theorem about one definition instead of two.

## The rule

**Skew margin.** A nonce row is deleted only when its expiry is more than
the skew bound in the past on the deleting replica's clock
(`Hub.Iam.Nonce.forgettable`). With the rule dropped, a row is deleted as
soon as its expiry is not after the deleting replica's own clock
(`Hub.Iam.Nonce.eagerPrune`), which is what a `DELETE ... WHERE expires_at
<= now()` issued by the accepting replica does.

Nothing else differs: admission, sending, crashes, and the passage of time
are those of `Hub.Runtime.Egress` under either setting.

## What an implementer must do

Write the deleting statement as `DELETE ... WHERE expires_at + :skew <
:now`, with `:skew` the deployment's bound on clock disagreement between
gateway replicas. The margin is the whole of the fix.

## What backs each guard

As in `Hub.Runtime.Egress`: the nonce's absence is backed by the table's
primary key. The deleting statement has no guard; its predicate is on the
rows it deletes.

## Theorems

* `specified_apply`, `specified_allowed`: with the rule kept, the switched
  protocol is `Hub.Runtime.Egress`.
* `runUnder_specified`: a replay under the specified rules is a replay of
  `Hub.Runtime.Egress`.
* `prune_keeps_within_margin`: the specified deletion keeps every row whose
  expiry is not more than the skew bound in the past.
* `prune_removes_only_expired_everywhere`: a row the specified deletion
  removes has expired on the clock of every replica within the skew bound.
* `eager_run_sends_twice`: under the weaker rule, a replayed run sends one
  request to the upstream twice.
* `specified_run_refuses_second`: the same run under the specified rule
  refuses the second admission and sends once.
-/

namespace Hub.Runtime.Egress

open Hub.Iam

/-- The rules of the gateway that can be dropped to obtain a weaker
design. -/
structure Rules where
  /-- Delete a nonce row only when it is expired by more than the skew
  bound on the deleting replica's clock. -/
  skewMargin : Bool
  deriving DecidableEq, Repr

/-- Every rule kept: the specification. -/
def Rules.specified : Rules := ⟨true⟩

/-- The surveyed implementation: rows are deleted as soon as they are
expired on the deleting replica's own clock. -/
def Rules.eager : Rules := ⟨false⟩

/-- What a step does under a choice of rules. Only deletion differs. -/
def applyUnder (rules : Rules) (tm : Timing) (s : State) : Event → State
  | .prune clock =>
    if rules.skewMargin then apply tm s (.prune clock)
    else { s with nonces := Nonce.eagerPrune s.nonces clock }
  | e => apply tm s e

/-- Decides a step under a choice of rules. The guards do not depend on the
rules: the weaker design accepts and refuses the same steps and differs in
what a deletion removes. -/
def checkUnder (_rules : Rules) (tm : Timing) (s : State) (e : Event) : Except Refusal Unit :=
  check tm s e

/-- Replays steps under a choice of rules; a refused step changes
nothing. -/
def runUnder (rules : Rules) (tm : Timing) (s : State) (events : List Event) :
    List (Option Refusal) × State :=
  Hub.Iam.replay (checkUnder rules tm) (applyUnder rules tm) s events

/-- With the rule kept, a step does what the specification says. -/
theorem specified_apply (tm : Timing) (s : State) (e : Event) :
    applyUnder .specified tm s e = apply tm s e := by
  cases e <;> rfl

/-- With the rule kept, a step is accepted exactly when the specification
allows it. -/
theorem specified_allowed {tm : Timing} {s : State} {e : Event} :
    checkUnder .specified tm s e = .ok () ↔ Allowed tm s e :=
  check_iff

/-- A replay under the specified rules is a replay of the specification. -/
theorem runUnder_specified (tm : Timing) (s : State) (events : List Event) :
    runUnder .specified tm s events = run tm s events := by
  have same : applyUnder .specified tm = apply tm := by
    funext s e
    exact specified_apply tm s e
  simp only [runUnder, run, same]
  rfl

/-- The specified deletion keeps every row whose expiry is not more than the
skew bound in the past on the deleting replica's clock. -/
theorem prune_keeps_within_margin (tm : Timing) (s : State) (clock : Nat) {row : Nat × Nat}
    (held : row ∈ s.nonces.rows) (within : clock ≤ row.2 + tm.skew) :
    row ∈ (apply tm s (.prune clock)).nonces.rows := by
  refine List.mem_filter.mpr ⟨held, ?_⟩
  have : ¬ row.2 + tm.nonce.skew < clock := by
    simp only [Timing.nonce]
    omega
  simp [Nonce.forgettable, this]

/-- A row the specified deletion removes has expired on the clock of every
replica that agrees with the deleting replica within the skew bound, so no
such replica would admit the request again. -/
theorem prune_removes_only_expired_everywhere (tm : Timing) (s : State) (clock : Nat)
    {row : Nat × Nat} (held : row ∈ s.nonces.rows)
    (gone : row ∉ (apply tm s (.prune clock)).nonces.rows) {other : Nat}
    (agrees : clock ≤ other + tm.skew) : row.2 < other := by
  have past : row.2 + tm.nonce.skew < clock := by
    apply Decidable.byContradiction
    intro kept
    exact gone (List.mem_filter.mpr ⟨held, by simp [Nonce.forgettable, kept]⟩)
  simp only [Timing.nonce] at past
  omega

/-! ## The two rules on one run -/

/-- A run in which a replica reading 100 admits and sends the request with
nonce 1 that expires at 103, a replica reading 105 deletes expired rows, and
the first replica, now reading 101, is offered the same request again. -/
def replayedRequest : List Event :=
  [.admit 1 103 100, .send 1 103, .prune 105, .admit 1 103 101, .send 1 103]

/-- The gateway when the slowest replica's clock reads 100. -/
def at100 : State := ⟨⟨100, [], []⟩, [], []⟩

/-- Under the weaker rule the replica reading 105 deletes the row, the
second admission is accepted, and the request reaches the upstream twice. -/
theorem eager_run_sends_twice :
    (runUnder .eager Timing.standard at100 replayedRequest).1 = [none, none, none, none, none] ∧
      (runUnder .eager Timing.standard at100 replayedRequest).2.sent = [(1, 103), (1, 103)] := by
  decide

/-- Under the specified rule the row survives the deletion at 105, because
103 is not yet 5 seconds in the past, the second admission is refused as a
replay, and the request reaches the upstream once. -/
theorem specified_run_refuses_second :
    (runUnder .specified Timing.standard at100 replayedRequest).1 =
        [none, none, none, some (.nonce .replayed), some .notAdmitted] ∧
      (runUnder .specified Timing.standard at100 replayedRequest).2.sent = [(1, 103)] := by
  decide

end Hub.Runtime.Egress
