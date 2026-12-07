import Hub.Upload.WholeLiveness

/-!
# The whole protocol and the models beside it

`Hub.Upload.Whole` is one protocol. The area also has smaller models, each
proved on its own. This module says how each relates to the whole.

**`Hub.Effect`, the guard of one key.** Every step of the whole is, at each
final key, a step of `Hub.Effect` or leaves that guard untouched
(`guard_refines`); a database restore is `Hub.Effect`'s own `restoreSql`.
So each key's guard is a reachable state of `Hub.Effect` (`reach_guard`) and
every theorem of `Hub.Effect` holds of it.

**`Hub.Upload.Lifecycle`, one staging upload.** Every step of the whole is,
at each session, a step of the lifecycle or leaves it untouched
(`life_refines`), so each session's staging state is a reachable state of
`Hub.Upload.Lifecycle` (`reach_life`) and its theorems hold of it. Two are
restated for the whole (`part_content_bound`, `late_part_harmless`).

**`Hub.Upload.Restore`, one session and its book.**
`Hub.Upload.WholeRestore` proves it is refined.

**`Hub.Upload.Complete`, `Hub.Upload.Token`, `Hub.Upload.Keys`.** These are
not projections of the whole, for two reasons that are each a theorem here.

1. *A restore.* Their invariant says a promotion answered as stored belongs
   to a row that is `promoting` or `committed`
   (`Hub.Upload.Token.row_guard_agree`). The whole reaches a state where the
   book says stored and the row is `staged_verified` (`restored_row_lags`).
   No map that keeps rows and receipts sends that state to a reachable state
   of `Complete`, so no step-by-step projection exists; and the step into it,
   the restore, moves a row backwards, which no step of `Complete` does.
2. *A staging upload that was never created.* `Complete` has no absent
   staging upload: its aborted session's staging object is removed or on
   record as a leak (`Hub.Upload.aborted_leaves_nothing`). The whole reaches
   an aborted session with no staging upload, nothing removed, and no leak,
   because nothing was ever created (`never_created_ends`).

What those models carried is therefore proved of the whole directly, by
`Hub.Upload.WholeSafety` and `Hub.Upload.WholeLiveness`:

```text
 Complete / Token / Keys                    the whole
 committed_holds_admitted                   committed_has_object, backup_committed_has_object
 row_guard_agree, outcomes_exclusive        stored_refuses_abort, gaveUp_refuses_commit, Inv.agree
 landing_needs_token, promotion by token    one_writer, holder_unique
 aborted_leaves_nothing, accounting         aborted_staging_accounted, terminal_slot_released,
                                            slots_conserved
 session_can_finish, key_can_be_freed       session_can_finish, forgotten_can_release
 forgeable_promotes_unpermitted             forgeable_promotes_unsigned
```

Without a restore the whole's rules are those of `Token` with the guard
closing the book before it marks a record terminal; that the closing rule is
needed is `Hub.Upload.WholeSafety.early_finish_forgets`.

## Theorems

* `guard_refines`, `reach_guard`: each key's guard takes only steps of `Hub.Effect`.
* `life_refines`, `reach_life`: each session's staging state takes only steps of
  `Hub.Upload.Lifecycle`.
* `part_content_bound`, `late_part_harmless`: two lifecycle theorems, at every session of the whole.
* `restored_row_lags`: after a restore, a stored promotion's row can be `staged_verified`.
* `never_created_ends`: a session can end aborted with no staging upload and no leak.
-/

namespace Hub.Upload.Whole

open Hub.Store (Body)

variable {su : Setup} {s : State}

/-! ## The guard of one key -/

/-- At each final key, a step of the whole is a step of `Hub.Effect` or
leaves the guard as it was. -/
theorem guard_refines {e : Event} (allowed : Allowed su s e) (k : Key) :
    (apply su s e).guard k = s.guard k ∨
      Effect.Step su.cfg.guard (s.guard k) ((apply su s e).guard k) := by
  obtain ⟨_, own, _⟩ := allowed
  cases e with
  | promote k' tok =>
    by_cases key : k = k'
    · subst key
      have begins : Effect.Allowed su.cfg.guard (s.guard k)
          (.begin (promoteOp tok.session) (.put tok.body)) := own
      exact .inr ⟨_, begins, by simp [apply]⟩
    · exact .inl (by simp [apply, set1_other _ _ key])
  | guard k' e =>
    by_cases key : k = k'
    · subst key
      exact .inr ⟨e, own, by simp [apply]⟩
    · exact .inl (by simp [apply, set1_other _ _ key])
  | restore index =>
    simp only [apply]
    cases s.snaps[index]? with
    | none => exact .inl rfl
    | some x => exact .inr ⟨.restoreSql (x.done k), trivial, rfl⟩
  | sql k' i op =>
    simp only [apply]
    split <;> exact .inl rfl
  | adopt k' i incarnation upload =>
    simp only [apply]
    split <;> exact .inl rfl
  | reissue k' i now =>
    simp only [apply]
    split <;> exact .inl rfl
  | ack k' i =>
    simp only [apply]
    split <;> exact .inl rfl
  | orphan k' i =>
    simp only [apply]
    split <;> exact .inl rfl
  | _ => exact .inl rfl

/-- Each key's guard is a reachable state of `Hub.Effect`. -/
theorem reach_guard (run : Star (Step su) (.init su) s) (k : Key) :
    Star (Effect.Step su.cfg.guard) .init (s.guard k) := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    rcases guard_refines allowed k with same | moved
    · rw [same]
      exact ih
    · exact .tail ih moved

/-! ## One staging upload -/

/-- At each session, a step of the whole is a step of the staging lifecycle
or leaves the staging state as it was. -/
theorem life_refines {e : Event} (allowed : Allowed su s e) (k : Key) (i : SessId) :
    (apply su s e).life k i = s.life k i ∨
      Lifecycle.Step (su.stage k i) (s.life k i) ((apply su s e).life k i) := by
  obtain ⟨_, own, _⟩ := allowed
  have staged : ∀ {k' : Key} {j : SessId} {g : Lifecycle.Event},
      Lifecycle.Allowed (su.stage k' j) (s.life k' j) g →
      (s.stageStep su k' j g).life k i = s.life k i ∨
        Lifecycle.Step (su.stage k i) (s.life k i) ((s.stageStep su k' j g).life k i) := by
    intro k' j g ok
    by_cases here : k = k' ∧ i = j
    · obtain ⟨rfl, rfl⟩ := here
      exact .inr ⟨g, ok, by simp [State.stageStep]⟩
    · exact .inl (by simp [State.stageStep, set2_other _ _ here])
  cases e with
  | stage k' j g => exact staged own
  | freezeJ k' j => exact staged own
  | promotedJ k' j => exact staged own
  | wind k' j => exact staged own
  | markSettled k' j => exact staged own
  | tick elapsed => exact .inr ⟨.tick elapsed, (fun _ h => nomatch h), rfl⟩
  | sql k' j op =>
    simp only [apply]
    split <;> exact .inl rfl
  | adopt k' j incarnation upload =>
    simp only [apply]
    split <;> exact .inl rfl
  | reissue k' j now =>
    simp only [apply]
    split <;> exact .inl rfl
  | ack k' j =>
    simp only [apply]
    split <;> exact .inl rfl
  | orphan k' j =>
    simp only [apply]
    split <;> exact .inl rfl
  | restore index =>
    simp only [apply]
    split <;> exact .inl rfl
  | _ => exact .inl rfl

/-- Each session's staging state is a reachable state of
`Hub.Upload.Lifecycle`. -/
theorem reach_life (run : Star (Step su) (.init su) s) (k : Key) (i : SessId) :
    Star (Lifecycle.Step (su.stage k i)) .init (s.life k i) := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    rcases life_refines allowed k i with same | moved
    · rw [same]
      exact ih
    · exact .tail ih moved

/-- A part is bound to the checksum it was first granted for: at every
session of the whole, a grant for different content is refused. -/
theorem part_content_bound {k : Key} {i : SessId} {part checksum other jnow : Nat}
    (bound : (s.life k i).parts.lookup part = some checksum) (differs : other ≠ checksum) :
    ¬Allowed su s (.stage k i (.grant part other jnow)) :=
  fun allowed => Lifecycle.changed_content_refused bound differs allowed.2.1

/-- A part request that completes after the staging upload was closed or
removed changes nothing, at every session of the whole. -/
theorem late_part_harmless (inv : Inv su s) {k : Key} {i : SessId}
    {content : Body} (allowed : Allowed su s (.stage k i (.partLand content)))
    (dead : Lifecycle.isClosed (s.life k i).stage = true ∨
      (s.life k i).stage = some .removed) :
    ((apply su s (.stage k i (.partLand content))).life k i).stage = (s.life k i).stage := by
  have kept := Lifecycle.late_part_harmless (su := su.stage k i) (inv.agree.staged k i)
    (content := content) dead allowed.2.1
  simpa [apply, State.stageStep] using kept

/-! ## Why `Complete` is not a projection -/

/-- After a restore, the book says the session's bytes are stored while its
row is `staged_verified`. `Hub.Upload.Token.row_guard_agree` says no
reachable state of the single-key protocol is like this. -/
theorem restored_row_lags :
    let su := Setup.standard
    let out := run su (.init su) (rowRelease.take 22)
    out.1.all (·.isNone) = true ∧ book out.2 0 1 = .stored bytes 1 0 ∧
      out.2.rowIs 0 1 (fun r => decide (r.phase = .stagedVerified)) = true := by
  decide

/-- A session that never created a staging upload aborts and ends. -/
def neverCreated : List Event :=
  [.admit 0 1 bytes 1 10, .sql 0 1 (.abort 1), .release 0 1, .wind 0 1, .markSettled 0 1,
   .sql 0 1 (.abortSettled 2)]

/-- The session ends aborted with no staging upload, no removal on record,
and no leak: nothing was ever created. `Hub.Upload.Complete` has no such
state. -/
theorem never_created_ends :
    let su := Setup.standard
    let out := run su (.init su) neverCreated
    out.1.all (·.isNone) = true ∧
      out.2.rowIs 0 1 (fun r => decide (r.phase = .aborted)) = true ∧
      (out.2.life 0 1).stage = none ∧ (out.2.life 0 1).clean = .idle ∧
      (out.2.life 0 1).leak = none := by
  decide

end Hub.Upload.Whole
