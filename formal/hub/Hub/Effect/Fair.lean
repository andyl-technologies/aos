import Hub.Fair
import Hub.Effect.Receipt

/-!
# Settlement on every fair run, and by a deadline

`Hub.Effect.Invariant` proves that the fence of a pending intent *can* end
(`fence_ends`): some run clears it. This module proves the stronger statements
an operator relies on.

**Every fair run settles.** The guard has a recovery loop: whenever an intent
is pending and may be settled, it settles it. Its clock moves. Under exactly
those two scheduling assumptions, a pending intent is cleared on *every* run,
whatever else happens in between: requests landing or being lost, crashes,
replays, receipts being released and retired, database restores
(`pending_settles`). The two assumptions are stated as weak fairness of two
actions (`Fair.settle`, `Fair.tick`); nothing is assumed about the provider,
the callers, or the live continuation, so the exit does not depend on a reply
ever arriving.

The measure that proves it is the time left on the guard's own clock
(`remaining`, a definition; `ranking` is the record of obligations and is
also a definition): an intent that was never dispatched may be settled at once; a
dispatched intent may be settled when the clock has passed the dispatch mark
by more than `Timing.dispatchLag`, and until then every passing second lowers
the measure. The only step that changes the measure otherwise is `dispatch`,
which happens at most once per intent and lowers it.

**By a deadline.** The wait is exact. Settlement of a dispatched intent is
refused while the guard's clock reads at most `sent + dispatchLag`
(`settle_refused_before`) and allowed from the next second on
(`settle_allowed_after`); the dispatch mark of a pending intent never changes
(`step_keeps_dispatched`), so on any run an intent that is still pending when
the guard's clock passes `sent + dispatchLag` can be settled at that position
and at every later one until it is (`settle_enabled_by`). An unknown outcome
therefore lasts at most `dispatchLag` seconds of the guard's clock plus the
time the recovery loop takes to run. The deadline is not earlier than is
safe: under `Timing.Valid` it is past the last instant the request can take
effect (`deadline_after_landing`), and for the proposed constants the wait is
fifteen minutes against a ten minute platform bound
(`standard_settles_within`).

Every time here is read from the guard's clock. No reading of another actor
is compared with it, so no skew bound enters; what an implementer must supply
is that this clock measures elapsed time and that the recovery loop runs.

## Theorems

* `State.land_now`, `State.record_now`: a request taking effect and the
  recording of an outcome leave the guard's clock as it was.
* `step_now_monotone`, `run_now_monotone`: the guard's clock never moves
  backwards.
* `step_keeps_pending`: a step that leaves an intent pending leaves the same
  operation and attempt pending, and a dispatch mark once written stays.
* `step_keeps_dispatched`: a dispatched pending intent is unchanged by any
  step that does not clear it.
* `settle_allowed_after`, `settle_refused_before`: the settlement deadline is
  exactly `sent + dispatchLag` on the guard's clock.
* `settle_clears`: settlement leaves no pending intent.
* `deadline_after_landing`: at the deadline the request can no longer take
  effect.
* `standard_settles_within`: the proposed constants give a 900 second wait
  that covers the 600 second platform bound.
* `Fair.action_step`: each fair action is a step of the protocol.
* `secondsLeft_zero_iff`, `secondsLeft_monotone`, `secondsLeft_tick`,
  `secondsLeft_fresh`: arithmetic of the time left to a deadline.
* `ranking`: the obligations of `Hub.Fair.Ranking` for settlement.
* `pending_settles`: on every run with a fair recovery loop and a fair clock,
  the key eventually has no pending intent.
* `fence_ends_fairly`: the reachability exit follows from the same record.
* `run_keeps_dispatched`: along a run a dispatched intent stays the same
  intent for as long as one is pending.
* `settle_enabled_by`: on any run, an intent still pending when the clock
  passes its deadline can be settled there.
-/

namespace Hub.Effect

open Hub.Fair

/-! ## The clock and the pending intent along a run -/

/-- A request taking effect does not move the guard's clock. -/
theorem State.land_now (s : State) (attempt : Nat) (f : Flight) :
    (s.land attempt f).now = s.now := by
  obtain ⟨sent, kind⟩ := f
  cases kind <;> rfl

/-- Recording an outcome does not move the guard's clock. -/
theorem State.record_now (s : State) (i : Intent) (out : Option Outcome) :
    (s.record i out).now = s.now := by
  cases out <;> rfl

/-- No step moves the guard's clock backwards. -/
theorem step_now_monotone {cfg : Timing} {s t : State} (h : Step cfg s t) : s.now ≤ t.now := by
  obtain ⟨e, _, rfl⟩ := h
  cases e with
  | advance elapsed => exact Nat.le_add_right _ _
  | land attempt =>
    simp only [apply]
    split
    · rw [State.land_now]; exact Nat.le_refl _
    · exact Nat.le_refl _
  | dispatch => simp only [apply]; split <;> exact Nat.le_refl _
  | acknowledge =>
    simp only [apply]
    split
    · rw [State.record_now]; exact Nat.le_refl _
    · exact Nat.le_refl _
  | settle =>
    simp only [apply]
    split
    · rw [State.record_now]; exact Nat.le_refl _
    · exact Nat.le_refl _
  | release id => simp only [apply]; split <;> exact Nat.le_refl _
  | _ => exact Nat.le_refl _

/-- The guard's clock never moves backwards along a run. -/
theorem run_now_monotone {cfg : Timing} {s t : State} (run : Star (Step cfg) s t) :
    s.now ≤ t.now := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ h ih => exact Nat.le_trans ih (step_now_monotone h)

/-- What one step does to a pending intent: it clears it, or leaves it as it
was, or (a dispatch, or the passage of time) leaves the same intent with the
clock possibly later and the dispatch mark possibly written. A dispatch mark
that was written is never rewritten. -/
theorem step_keeps_pending {cfg : Timing} {s t : State} {i : Intent} (h : Step cfg s t)
    (pending : s.pending = some i) :
    t.pending = none ∨
      (t.pending = some i ∧ s.now ≤ t.now) ∨
      (i.dispatched = none ∧ t.pending = some { i with dispatched := some s.now } ∧
        t.now = s.now) := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | «begin» id kind =>
    have idle := allowed.1
    rw [pending] at idle
    cases idle
  | dispatch =>
    obtain ⟨j, hj, unsent, _⟩ := allowed
    rw [pending] at hj
    cases hj
    refine .inr (.inr ⟨unsent, ?_, ?_⟩) <;> simp only [apply, pending]
  | land attempt =>
    refine .inr (.inl ?_)
    simp only [apply]
    split
    · rename_i f _
      exact ⟨(s.land_kept attempt f).1.trans pending, Nat.le_of_eq (s.land_now attempt f).symm⟩
    · exact ⟨pending, Nat.le_refl _⟩
  | drop attempt => exact .inr (.inl ⟨pending, Nat.le_refl _⟩)
  | acknowledge =>
    obtain ⟨_, _, out, landed⟩ := allowed
    refine .inl ?_
    simp only [apply, pending, landed]
    exact State.record_pending s i _
  | replay id kind => exact .inr (.inl ⟨pending, Nat.le_refl _⟩)
  | crash => exact .inr (.inl ⟨pending, Nat.le_refl _⟩)
  | settle =>
    refine .inl ?_
    simp only [apply, pending]
    exact State.record_pending s i _
  | advance elapsed => exact .inr (.inl ⟨pending, Nat.le_add_right _ _⟩)
  | finish id => exact .inr (.inl ⟨pending, Nat.le_refl _⟩)
  | release id =>
    refine .inr (.inl ?_)
    simp only [apply]
    split <;> exact ⟨pending, Nat.le_refl _⟩
  | retire id => exact .inr (.inl ⟨pending, Nat.le_refl _⟩)
  | restoreSql done => exact .inr (.inl ⟨pending, Nat.le_refl _⟩)

/-- A dispatched pending intent is unchanged by every step that does not
clear it: its dispatch mark, and with it its settlement deadline, is fixed. -/
theorem step_keeps_dispatched {cfg : Timing} {s t : State} {i : Intent} {sent : Time}
    (h : Step cfg s t) (pending : s.pending = some i) (marked : i.dispatched = some sent)
    (still : t.pending ≠ none) : t.pending = some i := by
  rcases step_keeps_pending h pending with cleared | kept | redispatched
  · exact absurd cleared still
  · exact kept.1
  · rw [marked] at redispatched
    cases redispatched.1

/-! ## The deadline -/

/-- Once the guard's clock has passed the dispatch mark by more than the
settlement wait, the pending intent may be settled. -/
theorem settle_allowed_after {cfg : Timing} {s : State} {i : Intent} {sent : Time}
    (pending : s.pending = some i) (marked : i.dispatched = some sent)
    (past : sent + cfg.dispatchLag < s.now) : Allowed cfg s .settle :=
  ⟨i, pending, by simp only [Intent.Settleable, marked]; exact past⟩

/-- Until then, settlement of a dispatched intent is refused: the guard never
decides an unknown outcome early. -/
theorem settle_refused_before {cfg : Timing} {s : State} {i : Intent} {sent : Time}
    (pending : s.pending = some i) (marked : i.dispatched = some sent)
    (early : s.now ≤ sent + cfg.dispatchLag) : ¬Allowed cfg s .settle := by
  rintro ⟨j, hj, settleable⟩
  rw [pending] at hj
  cases hj
  simp only [Intent.Settleable, marked] at settleable
  exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le settleable early)

/-- Settlement leaves no pending intent. -/
theorem settle_clears {cfg : Timing} {s : State} (allowed : Allowed cfg s .settle) :
    (apply s .settle).pending = none := by
  obtain ⟨i, pending, _⟩ := allowed
  simp only [apply, pending]
  exact State.record_pending s i _

/-- The deadline is not earlier than is safe: when settlement of a dispatched
intent is allowed, the platform bound for its request has passed, so the
request can no longer take effect. -/
theorem deadline_after_landing {cfg : Timing} (valid : cfg.Valid) {sent now : Nat}
    (past : sent + cfg.dispatchLag < now) : cfg.landBy sent < now := by
  have covers := valid.covers
  simp only [Timing.landBy, Time] at *
  omega

/-- The proposed constants: an unknown outcome may be settled 900 seconds
after its dispatch, and the request can take effect for at most 600. -/
theorem standard_settles_within (sent : Nat) :
    Timing.standard.landBy sent = sent + 600 ∧
      sent + Timing.standard.dispatchLag = sent + 900 :=
  ⟨rfl, rfl⟩

/-! ## The fair actions -/

/-- The actors whose continued operation the exit needs. -/
inductive Fair where
  /-- The guard's recovery loop: settle the pending intent when it may be
  settled. -/
  | settle
  /-- The guard's clock: at least one second passes. -/
  | tick
  deriving DecidableEq, Repr

/-- The relation of each fair action. -/
def Fair.action (cfg : Timing) : Fair → State → State → Prop
  | .settle => fun s t => Allowed cfg s .settle ∧ t = apply s .settle
  | .tick => fun s t => ∃ elapsed, 0 < elapsed ∧ t = apply s (.advance elapsed)

/-- Every fair action is a step of the protocol. -/
theorem Fair.action_step {cfg : Timing} (a : Fair) {s t : State} (h : a.action cfg s t) :
    Step cfg s t := by
  cases a with
  | settle => exact ⟨.settle, h.1, h.2⟩
  | tick =>
    obtain ⟨elapsed, _, rfl⟩ := h
    exact ⟨.advance elapsed, trivial, rfl⟩

/-- The seconds left until a clock reading `now` has passed `sent + lag`.
Zero exactly when the deadline has passed. -/
def secondsLeft (lag sent now : Nat) : Nat :=
  sent + lag + 1 - now

/-- No seconds are left exactly when the reading is past the deadline. -/
theorem secondsLeft_zero_iff (lag sent now : Nat) :
    secondsLeft lag sent now = 0 ↔ sent + lag < now := by
  simp only [secondsLeft]
  omega

/-- A later reading never has more seconds left. -/
theorem secondsLeft_monotone (lag sent : Nat) {now later : Nat} (le : now ≤ later) :
    secondsLeft lag sent later ≤ secondsLeft lag sent now := by
  simp only [secondsLeft]
  omega

/-- Before the deadline, time passing leaves fewer seconds. -/
theorem secondsLeft_tick (lag sent : Nat) {now elapsed : Nat} (early : ¬ sent + lag < now)
    (positive : 0 < elapsed) :
    secondsLeft lag sent (now + elapsed) < secondsLeft lag sent now := by
  simp only [secondsLeft]
  omega

/-- A request dispatched at this instant has the whole wait left, which is
below the measure of an intent not yet dispatched. -/
theorem secondsLeft_fresh (lag now : Nat) : secondsLeft lag now now < lag + 2 := by
  simp only [secondsLeft]
  omega

/-- How far a pending intent is from settlement on the guard's clock. An
intent that was never dispatched sits above every dispatched one, because a
dispatch starts the wait; a dispatched intent has the seconds left until its
deadline has passed, and none when it may be settled. -/
def remaining (cfg : Timing) (now : Nat) : Option Intent → Nat
  | none => 0
  | some i =>
    match i.dispatched with
    | none => cfg.dispatchLag + 2
    | some sent => secondsLeft cfg.dispatchLag sent now

/-- Whose turn it is: the clock's while a dispatched intent is short of its
deadline, the recovery loop's otherwise. -/
def turn (cfg : Timing) (now : Nat) : Option Intent → Fair
  | none => .settle
  | some i =>
    match i.dispatched with
    | none => .settle
    | some sent => if sent + cfg.dispatchLag < now then .settle else .tick

/-- The measure of a state. -/
def State.remaining (cfg : Timing) (s : State) : Nat :=
  Effect.remaining cfg s.now s.pending

/-- The helpful action of a state. -/
def State.turn (cfg : Timing) (s : State) : Fair :=
  Effect.turn cfg s.now s.pending

/-- For one dispatched intent, a later clock reading lowers the measure, or
leaves both the measure and the turn as they were. -/
private theorem later_reading (cfg : Timing) (i : Intent) (sent : Time)
    (marked : i.dispatched = some sent) {now later : Nat} (le : now ≤ later) :
    remaining cfg later (some i) < remaining cfg now (some i) ∨
      (remaining cfg later (some i) = remaining cfg now (some i) ∧
        turn cfg later (some i) = turn cfg now (some i)) := by
  simp only [remaining, turn, marked]
  have fewer := secondsLeft_monotone cfg.dispatchLag sent le
  cases Nat.lt_or_ge (secondsLeft cfg.dispatchLag sent later)
      (secondsLeft cfg.dispatchLag sent now) with
  | inl lower => exact .inl lower
  | inr atLeast =>
    have same := Nat.le_antisymm fewer atLeast
    have deadline : sent + cfg.dispatchLag < later ↔ sent + cfg.dispatchLag < now := by
      rw [← secondsLeft_zero_iff, ← secondsLeft_zero_iff, same]
    exact .inr ⟨same, by simp only [deadline]⟩

/-- The obligations of the leads-to rule for settlement. The invariant is
trivial: the argument holds from every state, reachable or not. -/
def ranking (cfg : Timing) :
    Ranking (Step cfg) (Fair.action cfg) (fun s => s.pending = none) (fun _ => True)
      (fun a b : Nat => a < b) :=
  Ranking.nat (State.remaining cfg) (State.turn cfg)
    (fun _ _ _ _ => trivial)
    (by
      intro s _ short
      cases pending : s.pending with
      | none => exact absurd pending short
      | some i =>
        cases marked : i.dispatched with
        | none =>
          have settleable : Allowed cfg s .settle :=
            ⟨i, pending, by simp only [Intent.Settleable, marked]⟩
          simp only [State.turn, turn, pending, marked]
          exact ⟨_, settleable, rfl⟩
        | some sent =>
          simp only [State.turn, turn, pending, marked]
          split
          · rename_i past
            exact ⟨_, settle_allowed_after pending marked past, rfl⟩
          · exact ⟨_, 1, Nat.one_pos, rfl⟩)
    (by
      intro s t _ short taken
      cases pending : s.pending with
      | none => exact absurd pending short
      | some i =>
        cases marked : i.dispatched with
        | none =>
          simp only [State.turn, turn, pending, marked] at taken
          exact .inl (taken.2 ▸ settle_clears taken.1)
        | some sent =>
          simp only [State.turn, turn, pending, marked] at taken
          split at taken
          · exact .inl (taken.2 ▸ settle_clears taken.1)
          · rename_i early
            obtain ⟨elapsed, positive, rfl⟩ := taken
            right
            show remaining cfg (s.now + elapsed) s.pending < remaining cfg s.now s.pending
            simp only [remaining, pending, marked]
            exact secondsLeft_tick cfg.dispatchLag sent early positive)
    (by
      intro s t _ short h
      cases pending : s.pending with
      | none => exact absurd pending short
      | some i =>
        rcases step_keeps_pending h pending with cleared | ⟨kept, later⟩ | ⟨unsent, sent, same⟩
        · exact .inl cleared
        · right
          simp only [State.remaining, State.turn, kept, pending]
          cases marked : i.dispatched with
          | none =>
            right
            simp only [remaining, turn, marked]
            exact ⟨trivial, trivial⟩
          | some at_ => exact later_reading cfg i at_ marked later
        · right; left
          simp only [State.remaining, remaining, sent, pending, unsent, same]
          exact secondsLeft_fresh cfg.dispatchLag s.now)

/-- **Every fair run settles.** On every run of the guard on which its
recovery loop and its clock are weakly fair, a key with a pending intent
reaches a state with none. Requests landing or lost, crashes, replays,
retirements, and database restores may be interleaved in any number and
order. -/
theorem pending_settles (cfg : Timing) (r : Run (Step cfg))
    (fairness : ∀ a : Fair, WeaklyFair r (a.action cfg)) (n : Nat) :
    Eventually r (fun s => s.pending = none) n :=
  (ranking cfg).eventually r fairness n trivial

/-- The reachability exit of `Hub.Effect.fence_ends`, obtained from the same
record: the recovery loop and the clock alone clear the fence. -/
theorem fence_ends_fairly (cfg : Timing) (s : State) :
    CanReach (Step cfg) (fun t => t.pending = none) s :=
  (ranking cfg).canReach (fun a _ _ h => a.action_step h) s trivial

/-! ## The deadline along a run -/

/-- While an intent stays pending along a run, a dispatched intent stays the
same intent. -/
theorem run_keeps_dispatched {cfg : Timing} (r : Run (Step cfg)) {n : Nat} {i : Intent}
    {sent : Time} (pending : (r.state n).pending = some i) (marked : i.dispatched = some sent) :
    ∀ k, (∀ j, j ≤ k → (r.state (n + j)).pending ≠ none) → (r.state (n + k)).pending = some i
  | 0, _ => pending
  | k + 1, still => by
    have earlier := run_keeps_dispatched r pending marked k
      (fun j le => still j (Nat.le_succ_of_le le))
    have position : n + (k + 1) = n + k + 1 := rfl
    cases r.next (n + k) with
    | inr same => rw [position, same]; exact earlier
    | inl moved =>
      rw [position]
      exact step_keeps_dispatched moved earlier marked (position ▸ still (k + 1) (Nat.le_refl _))

/-- **Settled by the deadline.** On any run, if an intent dispatched at guard
time `sent` is pending at position `n` and has stayed pending up to a later
position `m` at which the guard's clock reads more than `sent + dispatchLag`,
then the guard may settle it at `m`, and doing so clears it. An unknown
outcome therefore outlives its dispatch by `dispatchLag` seconds of the
guard's clock and not by more than the recovery loop's own delay. -/
theorem settle_enabled_by {cfg : Timing} (r : Run (Step cfg)) {n m : Nat} {i : Intent}
    {sent : Time} (le : n ≤ m) (pending : (r.state n).pending = some i)
    (marked : i.dispatched = some sent)
    (still : ∀ k, n ≤ k → k ≤ m → (r.state k).pending ≠ none)
    (past : sent + cfg.dispatchLag < (r.state m).now) :
    Allowed cfg (r.state m) .settle ∧ (apply (r.state m) .settle).pending = none := by
  have same := run_keeps_dispatched r pending marked (m - n)
    (fun j bound => still (n + j) (Nat.le_add_right _ _) (by omega))
  rw [Nat.add_sub_cancel' le] at same
  have allowed := settle_allowed_after same marked past
  exact ⟨allowed, settle_clears allowed⟩

end Hub.Effect
