import Hub.Upload.Denial
import Hub.Upload.TokenLiveness

/-!
# The guard never refuses a promotion the token conditions accept

`Hub.Upload.Token.check` refuses a presented token for one of five reasons
of its own (`forged`, `wrongKey`, `notReserved`, `replayed`, `expired`) and
otherwise asks the guard's own rule whether the operation may begin. That
last refusal has a constructor, `Refusal.guard`, and no reference vector.
This module proves there cannot be one: in every reachable state, a token
that passes the five conditions is one the guard's rule accepts.

The guard's rule for a PUT needs three things: no intent pending at the key,
no receipt for the operation, and the caller's record not terminal. Each
follows from the token conditions.

* While a session holds the reservation, the only intent that can be pending
  at the key is that session's own promotion (`Free.held`): a legacy
  operation begins only while the key is not reserved, the key is reserved
  only while nothing is pending, and the reservation is released only when
  the promotion is not pending.
* A session's promotion is pending, answered, or finished only if the guard
  has recorded a token for the session (`Bound.answered`, `Free.finished`).

So with the reservation held and no token recorded, nothing is pending, the
promotion has no receipt, and its record is not terminal.

## Theorems

* `Free.init`, `Free.step`, `Free.reach`: the two facts hold in every reachable state.
* `fresh_token_begins`: with the reservation held and no token recorded, the
  guard's rule accepts the promotion.
* `guard_refusal_unreachable`: no step of a reachable state is refused with `Refusal.guard`.
-/

namespace Hub.Upload.Token

open Hub.Store (Body)

variable {su : Setup} {s t : State}

/-- The owner of the reservation after a step of `Hub.Upload.Complete` is the
owner before it, unless the step is a reservation. -/
theorem owner_frame (cfg : Config) (b : Hub.Upload.State) (e : Hub.Upload.Event) {i : SessId}
    (owner : (Hub.Upload.apply cfg b e).owner = some i) :
    b.owner = some i ∨ e = .reserve i := by
  cases e with
  | reserve j =>
    simp only [Hub.Upload.apply, Option.some.injEq] at owner
    exact .inr (by rw [owner])
  | ack j =>
    simp only [Hub.Upload.apply, State.closeBook] at owner
    split at owner
    · cases owner
    · exact .inl owner
  | release j =>
    simp only [Hub.Upload.apply, State.closeBook] at owner
    split at owner
    · cases owner
    · exact .inl owner
  | sql j op =>
    left
    cases held : (b.sess j).row <;> simpa [Hub.Upload.apply, held, State.put] using owner
  | _ => exact .inl owner

/-- What the guard's rule needs of a session with no recorded token. -/
structure Free (su : Setup) (s : State) : Prop where
  /-- While a session holds the reservation, a pending intent is its own
  promotion. -/
  held : ∀ (i : SessId) p, s.base.owner = some i → s.base.guard.pending = some p →
    p.id = promoteOp i
  /-- A promotion's caller record is terminal only if a token was recorded
  for the session. -/
  finished : ∀ i : SessId, s.base.guard.done (promoteOp i) = true → s.recorded i ≠ none

/-- The empty state has no pending intent and no terminal record. -/
theorem Free.init : Free su .init where
  held := fun _ _ _ pending => nomatch pending
  finished := fun _ marked => nomatch marked

/-- Every step keeps `Free`. -/
theorem Free.step (bound : Bound su s) (free : Free su s) {e : Event} (allowed : Allowed su s e) :
    Free su (apply su s e) := by
  cases e with
  | step e =>
    obtain ⟨_, ok⟩ := allowed
    refine ⟨?_, ?_⟩
    · intro i p owner pending
      cases e with
      | guard g =>
        have owned : s.base.owner = some i := owner
        obtain ⟨side, effect⟩ := ok
        cases g with
        | «begin» id kind =>
          have named : p.id = id := by
            simp only [apply, Hub.Upload.apply, Effect.apply, Option.some.injEq] at pending
            rw [← pending]
          simp only [guardSide] at side
          split at side
          · rename_i even
            simp only [Bool.and_eq_true, decide_eq_true_eq] at side
            have same : id / 2 = i := by
              have both := side.1.1
              rw [owned] at both
              exact (Option.some.inj both).symm
            rw [named, ← same]
            exact (Nat.mul_div_cancel' (Nat.dvd_of_mod_eq_zero even)).symm
          · simp [owned] at side
        | _ =>
          obtain ⟨q, before, same, _⟩ :=
            pending_kept (by intro id kind h; cases h) effect pending
          rw [← same]
          exact free.held i q owned before
      | reserve j =>
        have quiet : s.base.guard.pending = none := by
          have all := ok (s.base.guard.pending.isNone, .keyBusy) (by simp [conditions])
          simpa using all
        have same : (apply su s (.step (.reserve j))).base.guard.pending = s.base.guard.pending :=
          rfl
        rw [same, quiet] at pending
        cases pending
      | _ =>
        rcases owner_frame su.cfg s.base _ owner with owned | reserved
        · rcases guard_frame su.cfg s.base _ with same | ⟨g, isGuard⟩
          · have kept : (apply su s (.step _)).base.guard = s.base.guard := same
            rw [kept] at pending
            exact free.held i p owned pending
          · cases isGuard
        · cases reserved
    · intro i marked
      have recorded : (apply su s (.step e)).recorded = s.recorded := rfl
      rw [recorded]
      rcases guard_frame su.cfg s.base e with same | ⟨g, rfl⟩
      · have kept : (apply su s (.step e)).base.guard = s.base.guard := same
        rw [kept] at marked
        exact free.finished i marked
      · obtain ⟨side, effect⟩ := ok
        have after : (Effect.apply s.base.guard g).done (promoteOp i) = true := marked
        cases quiet : writesDone g with
        | false =>
          rw [done_kept quiet effect] at after
          exact free.finished i after
        | true =>
          cases g with
          | finish id =>
            rcases finish_done s.base.guard id _ after with same | before
            · obtain ⟨rc, receipt⟩ := effect
              exact bound.answered i (.inr ⟨rc, same ▸ receipt⟩)
            · exact free.finished i before
          | restoreSql done => simp [guardSide] at side
          | _ => cases quiet
  | reissue j now =>
    have same : (apply su s (.reissue j now)).base = s.base ∧
        (apply su s (.reissue j now)).recorded = s.recorded := by
      simp only [apply]
      cases (s.base.sess j).row <;> exact ⟨rfl, rfl⟩
    exact ⟨by rw [same.1]; exact free.held, by rw [same.1, same.2]; exact free.finished⟩
  | foreign tok => exact ⟨free.held, free.finished⟩
  | promote tok =>
    obtain ⟨_, _, owner, _, _, begins⟩ := allowed
    refine ⟨?_, ?_⟩
    · intro i p owned pending
      have before : s.base.owner = some i := owned
      rw [owner] at before
      simp only [apply, Hub.Upload.apply, Effect.apply, Option.some.injEq] at pending
      rw [← pending, Option.some.inj before]
    · intro i marked
      simp only [apply]
      split
      · exact fun h => nomatch h
      · have after : (Effect.apply s.base.guard
            (.begin (promoteOp tok.session) (.put tok.body))).done (promoteOp i) = true := marked
        rw [done_kept rfl begins] at after
        exact free.finished i after

/-- Every reachable state satisfies `Free`. -/
theorem Free.reach (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (run : Star (Step su) .init s) : Free su s := by
  induction run with
  | refl => exact Free.init
  | tail before h ih =>
    obtain ⟨e, allowed, rfl⟩ := h
    exact ih.step (Bound.reach valid sound before) allowed

/-- With the reservation held and no token recorded for the session, the
guard's rule accepts the session's promotion, whatever bytes it names. -/
theorem fresh_token_begins (bound : Bound su s) (free : Free su s) {i : SessId} (body : Body)
    (owner : s.base.owner = some i) (fresh : s.recorded i = none) :
    Effect.Allowed su.cfg.guard s.base.guard (.begin (promoteOp i) (.put body)) := by
  refine ⟨?_, ?_, ?_, trivial⟩
  · cases pending : s.base.guard.pending with
    | none => rfl
    | some p =>
      exact absurd fresh (bound.answered i (.inl ⟨p, pending, free.held i p owner pending⟩))
  · cases receipt : s.base.guard.receipts (promoteOp i) with
    | none => rfl
    | some rc => exact absurd fresh (bound.answered i (.inr ⟨rc, receipt⟩))
  · cases marked : s.base.guard.done (promoteOp i) with
    | false => rfl
    | true => exact absurd fresh (free.finished i marked)

/-- No step of a reachable state is refused by the guard's own rule: a token
that passes the token conditions always begins. -/
theorem guard_refusal_unreachable (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (run : Star (Step su) .init s) (e : Event) (why : Effect.Refusal) :
    check su s e ≠ .error (.guard why) := by
  intro refused
  cases e with
  | step e =>
    simp only [check] at refused
    split at refused
    · cases refused
    · split at refused <;> cases refused
  | reissue i now =>
    simp only [check] at refused
    split at refused <;> cases refused
  | foreign tok =>
    simp only [check] at refused
    split at refused <;> cases refused
  | promote tok =>
    simp only [check] at refused
    cases conditions : firstFailure (promoteConditions su s tok) with
    | error other =>
      rw [conditions] at refused
      obtain ⟨c, listed, same⟩ := firstFailure_reason conditions
      simp only [promoteConditions, List.mem_cons, List.mem_nil_iff, or_false] at listed
      cases refused
      rcases listed with rfl | rfl | rfl | rfl | rfl <;> cases same
    | ok u =>
      have all := (firstFailure_ok _).mp conditions
      simp only [promoteConditions, List.mem_cons, List.mem_nil_iff, or_false,
        forall_eq_or_imp, forall_eq, decide_eq_true_eq, Option.isNone_iff_eq_none] at all
      obtain ⟨_, _, owner, fresh, _⟩ := all
      have begins := fresh_token_begins (Bound.reach valid sound run) (Free.reach valid sound run)
        tok.body owner fresh
      rw [conditions, (Effect.check_iff _ _ _).mpr begins] at refused
      cases refused

end Hub.Upload.Token
