import Hub.Runtime.Drain

/-!
# The drain guard with its freshness rule dropped

`Hub.Runtime.Drain` lets a placement leave service only when every live
object has a *fresh* presence row on another placement in service: a row
verified within the durability window. This module makes that rule a
switch and shows what the weaker guard, which accepts any presence row,
permits.

The weaker guard is the natural one to write: "every live object has a
presence row on another active placement" is a single SQL predicate, and a
presence row was true when it was written. It is unsound because a provider
can lose an object after the row was written and before any scan notices.
The row then names a copy that does not exist, and the drain it justifies
removes the copy that does.

An implementer must therefore evaluate the drain guard over
`verified_at`, not over the existence of a row, and must re-verify (a
controller pass of `observe`) when the evidence is older than the window.

## Theorems

* `specified_check`: with the rule kept, the switched check accepts exactly
  the allowed steps.
* `StaleRow.stale_row_drain_loses_last_copy`: a drain that accepts a stale
  row leaves a live object on no placement at all; the specified drain is
  refused and the object stays in service.
-/

namespace Hub.Runtime.Drain

section Rules

variable {π κ ω : Type} [DecidableEq π] [DecidableEq κ] {tm : Hub.Job.Timing}

/-! ## The drain guard, weakened -/

/-- The rules that can be dropped to obtain a weaker design. -/
structure Rules where
  /-- A drain accepts only fresh rows as evidence of copies elsewhere. -/
  freshWitness : Bool
  deriving DecidableEq, Repr

/-- Every rule kept: the specification. -/
def Rules.specified : Rules := ⟨true⟩

/-- Whether a step is permitted under a choice of rules. With the rule
dropped, a drain accepts any presence row on another in-service placement,
whenever it was verified. -/
def permitUnder (rules : Rules) (tm : Hub.Job.Timing) (s : State π κ ω) (e : Event π κ ω) :
    Bool :=
  match e with
  | .startDrain p operation claim =>
    decide (Owns s operation claim) && decide (s.status p = .inService) &&
      decide (p ∉ s.desired) && s.live.all fun k => witnessed rules.freshWitness s p k
  | e => decide (Allowed tm s e)

/-- Decides a step under a choice of rules. -/
def checkUnder (rules : Rules) (tm : Hub.Job.Timing) (s : State π κ ω) (e : Event π κ ω) :
    Except Refusal Unit :=
  if permitUnder rules tm s e then .ok () else .error (reason tm s e)

/-- Replays steps under a choice of rules; a refused step changes
nothing. -/
def runUnder (rules : Rules) (tm : Hub.Job.Timing) (s : State π κ ω) :
    List (Event π κ ω) → List (Option Refusal) × State π κ ω
  | [] => ([], s)
  | e :: rest =>
    match checkUnder rules tm s e with
    | .ok () =>
      (none :: (runUnder rules tm (apply tm s e) rest).1, (runUnder rules tm (apply tm s e) rest).2)
    | .error why => (some why :: (runUnder rules tm s rest).1, (runUnder rules tm s rest).2)

/-- With the rule kept, a step is permitted exactly when it is allowed. -/
theorem specified_check {s : State π κ ω} {e : Event π κ ω} :
    checkUnder .specified tm s e = .ok () ↔ Allowed tm s e := by
  have permit : permitUnder .specified tm s e = true ↔ Allowed tm s e := by
    cases e with
    | startDrain p operation claim =>
      simp [permitUnder, Allowed, Rules.specified, and_assoc]
    | _ => simp [permitUnder]
  unfold checkUnder
  split
  · next yes => simp [permit.mp yes]
  · next no => exact ⟨(fun h => nomatch h), fun allowed => absurd (permit.mpr allowed) no⟩

end Rules

/-! ## A drain that trusts a stale row -/

namespace StaleRow

/-- Placements 1 and 2; one object, 7; one controller operation on
placement 1, claimed by worker 0 under claim number 1. The object is
uploaded to both placements, verified on both, and published. Then the
verification on placement 2 ages, placement 2 loses the object (placement 1
still holds it), and the policy drops placement 1. -/
def before : List (Event Nat Nat Nat) :=
  [.job (.submit (1, 0) () []), .job (.claim (1, 0) 0 100),
   .upload 1 7, .upload 2 7, .observe 1 (1, 0) 1 7, .observe 2 (1, 0) 1 7, .admit 7 1,
   .age 2 7, .lose 2 7, .setPolicy [2]]

/-- The controller drains placement 1 and deletes it. -/
def drain : List (Event Nat Nat Nat) :=
  [.startDrain 1 (1, 0) 1, .remove 1 (1, 0) 1]

/-- **A drain must not trust a stale row.** Placement 2 still has its row
for the object and no longer has the object. A drain that accepts the row
takes placement 1, the only real copy, out of service and deletes it: the
object is live and no placement holds it. The specified drain asks for a
fresh row, finds none, and is refused; the object stays on placement 1 in
service. -/
theorem stale_row_drain_loses_last_copy :
    let loose := (runUnder ⟨false⟩ Hub.Job.Timing.placementScan (State.initial [1, 2])
      (before ++ drain)).2
    let kept := runUnder .specified Hub.Job.Timing.placementScan (State.initial [1, 2])
      (before ++ drain)
    7 ∈ loose.live ∧ loose.holds 1 = [] ∧ loose.holds 2 = [] ∧ 7 ∈ loose.rows 2 ∧
      kept.1.drop 10 = [some .lastCopy, some .notDraining] ∧
      kept.2.status 1 = .inService ∧ 7 ∈ kept.2.holds 1 := by
  decide

end StaleRow

end Hub.Runtime.Drain
