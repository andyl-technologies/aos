import Hub.Upload.Safety

/-!
# Two refusals no reachable state produces

`Hub.Upload.Complete` reports why a step is refused. Two of its reasons
guard combinations of stores that the protocol itself never produces. This
module proves that, so an implementation that ever reports one of them has
found a corrupted store, not a client error, and should raise an alarm
instead of answering the caller.

* `Denial.stagingRemoved` is the answer to "record this staging object as
  leaked" when the object is already gone and no removal is recorded. A
  staging object is only ever removed by the removal effect, and that effect
  is `pending` from the moment its request is sent until it is recorded
  `done`: it is settled back to `idle` only when the object is still there
  and no request is in flight. So a removed object always has a removal
  effect that is `pending` or `done`, and `recordLeak` is refused for that
  earlier reason (`effectNotIdle`) before the object is looked at.
  `Tracked` is the invariant; it speaks only of one session's journal and
  staging object.

* `Denial.promotionPending` is the answer to "release the reservation of this
  aborting session" while the session's promotion is pending at the guard. A
  pending promotion belongs to a row that is `promoting`
  (`Inv.pendingPromote`), and `promoting` is not on the abort side, so the
  release is refused for the earlier reason (`notAborting`) or the promotion
  is not pending.

Both statements are about the protocol without a database restore. After a
restore the session row can be older than the guard, and the corresponding
refusal is then reachable and necessary; `Hub.Upload.Restore` specifies that
case and its vectors exercise the refusal.

## Theorems

* `Tracked.init`, `Tracked.step`, `Tracked.reach`: in every reachable state, a
  removal request in flight and a removed staging object both have a removal
  effect that is not idle.
* `stagingRemoved_unreachable`: no step is refused with `stagingRemoved` in a reachable state.
* `promotionPending_unreachable`: no step is refused with `promotionPending` in a reachable state.
-/

namespace Hub.Upload

variable {cfg : Config} {s : State}

/-! ## A removed staging object has a recorded removal -/

/-- What ties one session's staging object to its removal effect: a removal
request in flight, and a removed object, each have a removal effect that is
pending or done. -/
def Sess.Tracked (x : Sess) : Prop :=
  (x.cleanFlight = true → x.clean ≠ .idle) ∧ (x.stage = .removed → x.clean ≠ .idle)

/-- Every session's removal effect accounts for its staging object. -/
def Tracked (s : State) : Prop :=
  ∀ i, (s.sess i).Tracked

/-- No session has a removal in flight or a removed object at the start. -/
theorem Tracked.init : Tracked State.init := by
  intro i
  constructor <;> simp [State.init, Sess.init]

/-- Changing one session's record keeps the property if the new record has
it. -/
theorem Tracked.put (tr : Tracked s) (i : SessId) {x : Sess} (ok : x.Tracked) :
    Tracked (s.put i x) := by
  intro j
  by_cases h : j = i
  · subst h
    rw [State.put_same]
    exact ok
  · rw [s.put_other _ h]
    exact tr j

/-- Every step keeps the property. The removal effect returns to idle only
by `cleanGiveUp`, which needs no request in flight and the object still
there; the object is removed only by a request in flight. -/
theorem Tracked.step (tr : Tracked s) {e : Event} (allowed : Allowed cfg s e) :
    Tracked (apply cfg s e) := by
  cases e with
  | admit i declared pins expiresAt now => exact tr.put i (tr i)
  | sql i op =>
    simp only [apply]
    cases (s.sess i).row with
    | none => exact tr
    | some r => exact tr.put i (tr i)
  | upload i content =>
    refine tr.put i ⟨(tr i).1, ?_⟩
    intro removed
    cases removed
  | freezeJ i => exact tr.put i (tr i)
  | closeBegin i => exact tr.put i (tr i)
  | closeLand i =>
    refine tr.put i ⟨(tr i).1, ?_⟩
    intro removed
    apply (tr i).2
    cases stage : (s.sess i).stage <;> simp_all [Stage.close]
  | closeDrop i => exact tr.put i (tr i)
  | closeFinish i => exact tr.put i (tr i)
  | closeGiveUp i => exact tr.put i (tr i)
  | verify i => exact tr.put i (tr i)
  | reserve i => exact tr
  | guard e => exact tr
  | ack i => exact tr
  | release i => exact tr
  | retainAbortJ i => exact tr.put i (tr i)
  | cleanBegin i => exact tr.put i ⟨fun _ h => (nomatch h), fun _ h => (nomatch h)⟩
  | cleanLand i =>
    simp [Allowed, conditions] at allowed
    exact tr.put i ⟨fun h => (nomatch h), fun _ => (tr i).1 allowed⟩
  | cleanDrop i => exact tr.put i ⟨fun h => (nomatch h), (tr i).2⟩
  | cleanFinish i => exact tr.put i ⟨fun _ h => (nomatch h), fun _ h => (nomatch h)⟩
  | cleanGiveUp i =>
    simp [Allowed, conditions] at allowed
    exact tr.put i ⟨fun h => by simp [allowed.2.2.1] at h, fun h => absurd h allowed.2.2.2⟩
  | recordLeak i size => exact tr.put i (tr i)
  | markSettled i => exact tr.put i (tr i)
  | deleteJournal i => exact tr.put i (tr i)

/-- The property holds in every reachable state. -/
theorem Tracked.reach (run : Star (Step cfg) .init s) : Tracked s := by
  refine Star.invariant (inv := Tracked) ?_ run Tracked.init
  rintro a b tr ⟨e, allowed, rfl⟩
  exact tr.step allowed

/-! ## The two refusals -/

/-- The first failing condition of a list is one of its conditions, and
every condition before it holds. -/
theorem firstFailure_error {ε : Type} {conditions : List (Bool × ε)} {why : ε}
    (refused : firstFailure conditions = .error why) :
    ∃ before c after, conditions = before ++ c :: after ∧ (∀ d ∈ before, d.1 = true) ∧
      c.1 = false ∧ c.2 = why := by
  induction conditions with
  | nil => simp [firstFailure] at refused
  | cons c rest ih =>
    obtain ⟨holds, reason⟩ := c
    cases holds with
    | false =>
      simp only [firstFailure, Bool.false_eq_true, ite_false, Except.error.injEq] at refused
      exact ⟨[], (false, reason), rest, rfl, by simp, rfl, refused⟩
    | true =>
      simp only [firstFailure, ite_true] at refused
      obtain ⟨before, d, after, split, pre, failed, same⟩ := ih refused
      refine ⟨(true, reason) :: before, d, after, by simp [split], ?_, failed, same⟩
      intro x member
      rcases List.mem_cons.mp member with rfl | member
      · rfl
      · exact pre x member

/-- A refusal for a reason that labels no condition of the step does not
come from that step's conditions. -/
theorem firstFailure_reason {ε : Type} {conditions : List (Bool × ε)} {why : ε}
    (refused : firstFailure conditions = .error why) : ∃ c ∈ conditions, c.2 = why := by
  obtain ⟨before, c, after, split, _, _, same⟩ := firstFailure_error refused
  exact ⟨c, by simp [split], same⟩

/-- No step is refused with `stagingRemoved` in a reachable state: a staging
object that is gone has a removal effect that is pending or done, and
`recordLeak` is refused for that first. -/
theorem stagingRemoved_unreachable (run : Star (Step cfg) .init s) (e : Event) :
    check cfg s e ≠ .error .stagingRemoved := by
  have tr := Tracked.reach run
  intro refused
  cases e with
  | sql i op =>
    simp only [check] at refused
    split at refused
    · cases refused
    · split at refused
      · cases refused
      · split at refused <;> cases refused
  | guard e =>
    simp only [check] at refused
    split at refused
    · split at refused <;> cases refused
    · cases refused
  | recordLeak i size =>
    simp only [check, conditions, firstFailure] at refused
    have tracked := (tr i).2
    cases winding : (s.sess i).sat (·.phase.winding) with
    | false => simp [winding] at refused
    | true =>
      by_cases idle : (s.sess i).clean = .idle
      · by_cases removed : (s.sess i).stage = .removed
        · exact tracked removed idle
        · simp only [winding, idle, removed, ne_eq, not_false_eq_true, decide_true,
            ite_true] at refused
          split at refused
          · split at refused <;> cases refused
          · cases refused
      · simp [winding, idle] at refused
  | admit i declared pins expiresAt now =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl <;> cases same
  | upload i content =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | freezeJ i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl <;> cases same
  | closeBegin i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl <;> cases same
  | closeLand i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | closeDrop i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | closeFinish i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl <;> cases same
  | closeGiveUp i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl <;> cases same
  | verify i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl <;> cases same
  | reserve i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl <;> cases same
  | ack i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | release i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl <;> cases same
  | retainAbortJ i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl <;> cases same
  | cleanBegin i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl <;> cases same
  | cleanLand i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | cleanDrop i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | cleanFinish i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl <;> cases same
  | cleanGiveUp i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl <;> cases same
  | markSettled i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl | rfl <;> cases same
  | deleteJournal i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl <;> cases same

/-- No step is refused with `promotionPending` in a reachable state: a
pending promotion belongs to a `promoting` row, which is not on the abort
side, so the release is refused as `notAborting` first. -/
theorem promotionPending_unreachable (inv : Inv cfg s) (e : Event) :
    check cfg s e ≠ .error .promotionPending := by
  intro refused
  cases e with
  | sql i op =>
    simp only [check] at refused
    split at refused
    · cases refused
    · split at refused
      · cases refused
      · split at refused <;> cases refused
  | guard e =>
    simp only [check] at refused
    split at refused
    · split at refused <;> cases refused
    · cases refused
  | release i =>
    simp only [check, conditions, firstFailure] at refused
    cases side : (s.sess i).sat (·.phase.abortSide) with
    | false => simp [side] at refused
    | true =>
      obtain ⟨r, row, aborting⟩ := (Sess.sat_iff _ _).mp side
      have quiet := (abort_side_never_promoted inv row aborting).2.2
      cases pending : s.guard.pending with
      | none => simp [side, pending] at refused
      | some p =>
        have differs := quiet p pending
        simp [side, pending, differs] at refused
  | admit i declared pins expiresAt now =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl <;> cases same
  | upload i content =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | freezeJ i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl <;> cases same
  | closeBegin i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl <;> cases same
  | closeLand i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | closeDrop i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | closeFinish i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl <;> cases same
  | closeGiveUp i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl <;> cases same
  | verify i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl <;> cases same
  | reserve i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl <;> cases same
  | ack i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | retainAbortJ i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl <;> cases same
  | cleanBegin i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl <;> cases same
  | cleanLand i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | cleanDrop i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    subst member
    cases same
  | cleanFinish i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl <;> cases same
  | cleanGiveUp i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl <;> cases same
  | recordLeak i size =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl | rfl <;> cases same
  | markSettled i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl | rfl | rfl <;> cases same
  | deleteJournal i =>
    obtain ⟨c, member, same⟩ := firstFailure_reason refused
    simp [conditions] at member
    rcases member with rfl | rfl | rfl <;> cases same

end Hub.Upload
