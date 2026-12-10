import Hub.Lease.Invariant

/-!
# Acting under a lease

The token comparison fences every write to the database. It cannot fence an
effect that lands somewhere else: an object-store copy, a provider call, an
outbound request. For those the holder must stop early by its own clock, and
that needs the one clock assumption of `Hub.Clock`: a bound on how far two
replicas' readings of the same instant differ.

The rule, for a holder that remembers its claim's expiry:

* `mayAct`: act only while the expiry is more than `margin` seconds past the
  holder's reading. `Timing.Valid` requires `skew ≤ margin`.
* `mayStart`: start an effect with a time budget only if the whole budget
  fits before that point, and bound the effect by a deadline on the same
  clock. The deadline is a platform fact the theorems take as the hypothesis
  `within`.
* `mustRenew`: renew once the expiry is within a heartbeat of that point.
  `Timing.Valid` leaves room for one missed heartbeat.

A holder for which `mayAct` is false must treat itself as superseded: stop
starting effects, and let its remaining database writes be judged by the
token comparison.

## Theorems

* `mayAct_liveForAll`: a holder permitted to act sees the lease live for
  every clock within the skew bound.
* `mayStart_mayAct`: an effect that keeps to its budget lands while acting is
  still permitted.
* `on_schedule_may_act`: a holder that renewed within the last two heartbeats
  may act.
* `not_due_may_act`: a holder not yet due to renew may act.
* `no_takeover_while_acting`: while the rule lets the holder act, no replica
  whose clock agrees within the bound can acquire.
* `no_takeover_while_effect_lands`: an effect started under `mayStart` lands
  before any agreeing replica can acquire.
-/

namespace Hub.Lease

open Hub.Clock

variable {α τ ρ : Type} [DecidableEq α] [DecidableEq τ] {tm : Timing}

/-! ## Acting under a lease: the rule for effects nothing fences -/

/-- Whether the holder may act on work that the token comparison does not
fence: its remembered expiry is more than `margin` seconds past its reading. -/
def mayAct (tm : Timing) (now expires : Nat) : Bool :=
  decide (now + tm.margin < expires)

/-- Whether the holder may start an effect that takes up to `budget` seconds:
the whole budget fits before the point where `mayAct` turns false. -/
def mayStart (tm : Timing) (now budget expires : Nat) : Bool :=
  decide (now + budget + tm.margin < expires)

/-- Whether the holder is due to renew: its remembered expiry is within one
heartbeat of the point where `mayAct` turns false. -/
def mustRenew (tm : Timing) (now expires : Nat) : Bool :=
  decide (expires ≤ now + tm.heartbeat + tm.margin)

/-- The acting rule implies the clock rule: a holder permitted to act sees
the lease live for every clock within the skew bound. -/
theorem mayAct_liveForAll {now expires : Nat} (valid : tm.Valid)
    (may : mayAct tm now expires = true) : liveForAll tm.bound now expires = true := by
  have := valid.skew_covered
  simp only [mayAct, decide_eq_true_eq] at may
  simp only [liveForAll, decide_eq_true_eq]
  show now + tm.skew < expires
  omega

/-- An effect started under `mayStart` lands while acting is still permitted,
provided it takes no longer than its budget on the holder's clock. -/
theorem mayStart_mayAct {now budget landed expires : Nat}
    (may : mayStart tm now budget expires = true) (within : landed ≤ now + budget) :
    mayAct tm landed expires = true := by
  simp only [mayStart, mayAct, decide_eq_true_eq] at *
  omega

/-- A holder that renewed at `renewed` may act for the next two heartbeats.
Renewing every heartbeat, it may always act, and one missed heartbeat does
not stop it. -/
theorem on_schedule_may_act {renewed now : Nat} (valid : tm.Valid)
    (recent : now < renewed + 2 * tm.heartbeat) : mayAct tm now (renewed + tm.ttl) = true := by
  have := valid.renew_in_time
  simp only [mayAct, decide_eq_true_eq]
  omega

/-- A holder that is not yet due to renew may act. -/
theorem not_due_may_act {now expires : Nat} (valid : tm.Valid)
    (early : mustRenew tm now expires = false) : mayAct tm now expires = true := by
  have := valid.heartbeat_pos
  simp only [mustRenew, decide_eq_false_iff_not] at early
  simp only [mayAct, decide_eq_true_eq]
  omega

omit [DecidableEq α] in
/-- While the acting rule lets the holder act, no replica whose clock agrees
with the holder's within the skew bound can take the lease. This is what
protects an effect the database cannot fence, and it is the only safety
statement in this module that assumes anything about clocks. -/
theorem no_takeover_while_acting {s : State α τ ρ} (inv : Inv s) (valid : tm.Valid) {a : α}
    {c : Claim τ} (remembers : s.memory a = some c) (holding : holds s a = true)
    {now other : Nat} (may : mayAct tm now c.expires = true) (agree : Agree tm.bound now other)
    (b : α) (t : τ) : ¬ Allowed s (.acquire b other t) := by
  intro allowed
  obtain ⟨c', h, hm, hh, tok⟩ := holds_iff.mp holding
  rw [remembers] at hm
  cases hm
  have same := inv.memory_current a c h remembers hh tok
  subst same
  have live := liveForAll_not_expired (mayAct_liveForAll valid may) agree
  have past := allowed.1
  simp only [hh, lapsed] at past
  simp only [expired] at live
  rw [past] at live
  cases live

omit [DecidableEq α] in
/-- An effect started under `mayStart` lands before any agreeing replica can
take the lease, provided it takes no longer than its budget. The hypothesis
`within` is the platform fact: the effect has a deadline on the holder's
clock. -/
theorem no_takeover_while_effect_lands {s : State α τ ρ} (inv : Inv s) (valid : tm.Valid)
    {a : α} {c : Claim τ} (remembers : s.memory a = some c) (holding : holds s a = true)
    {now budget landed other : Nat} (may : mayStart tm now budget c.expires = true)
    (within : landed ≤ now + budget) (agree : Agree tm.bound landed other) (b : α) (t : τ) :
    ¬ Allowed s (.acquire b other t) :=
  no_takeover_while_acting inv valid remembers holding (mayStart_mayAct may within) agree b t

end Hub.Lease
