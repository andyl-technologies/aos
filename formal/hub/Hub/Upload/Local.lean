import Hub.Upload.Complete

/-!
# What holds of one session

`Local x` is the part of the protocol's invariant that speaks about a single
session and nothing else: how its row, its journal, and its staging object
agree. `Hub.Upload.Invariant` adds the part that ties sessions to the final
key's guard.

In words:

* the row's accounting agrees with its phase (`Local.wf`);
* a row that is past verification has a verification receipt for exactly the
  admitted digest and length (`Local.verifiedPhase`), and a verification
  receipt describes the closed staging object for as long as that object
  exists (`Local.verifiedStage`);
* staging is removed, and removal is attempted, only for a session that is
  winding down (`Local.removedLate`, `Local.cleanLate`), and a removal
  recorded as done really removed the object (`Local.cleanDone`);
* the journal's markers follow SQL: the frozen marker a frozen row, the
  abort marker a row on the abort side, the settled marker a terminal row
  whose staging is disposed, and it says *committed* exactly when the row is
  (`Local.frozenJOk`, `Local.abortJOk`, `Local.settledOk`);
* a deleted journal was settled and had no pending close
  (`Local.deletedOk`);
* an aborted session's staging is disposed (`Local.abortedDisposed`).

Each lemma below shows one kind of step keeps `Local` for the session it
touches. A step of another session, of the guard, or of the reservation
does not touch the session at all.

## Theorems

* `Local.init`: a session nobody admitted satisfies it.
* `Local.admit`, `Local.row`: admission and every row transition keep it.
* `Local.upload`, `Local.closeLand`, `Local.cleanLand`: every change of the staging object keeps it.
* `Local.freezeJ`, `Local.closeBegin`, `Local.closeDrop`, `Local.closeFinish`,
  `Local.closeGiveUp`, `Local.verify`, `Local.retainAbortJ`, `Local.cleanBegin`,
  `Local.cleanDrop`, `Local.cleanFinish`, `Local.cleanGiveUp`,
  `Local.recordLeak`, `Local.markSettled`, `Local.deleteJournal`: every journal
  step keeps it.
* `Local.verified_closed`: a session that is verified and not winding down has a
  closed staging object with exactly the admitted bytes.
* `Local.disposed_accounted`: a disposed staging object is gone or recorded as a
  leak, and no removal is outstanding.
* `Local.sat_none`, `Local.sat_some`: what a row test says of a session with and without a row.
* `Local.winding_of_cleanable`: a session whose staging may be removed is winding down.
-/

namespace Hub.Upload

open Hub.Store (Body)

/-- What holds of one session in every reachable state. -/
structure Local (x : Sess) : Prop where
  /-- The row's quota, slot, receipt, and deadline agree with its phase. -/
  wf : ∀ r, x.row = some r → r.wf = true
  /-- A row past verification has a verification receipt for the admitted
  bytes. -/
  verifiedPhase : ∀ r, x.row = some r → r.phase.pastVerify = true →
    x.verified = some r.declared
  /-- A verification receipt describes the closed staging object, until the
  object is removed. -/
  verifiedStage : ∀ b, x.verified = some b → x.stage = .closed b ∨ x.stage = .removed
  /-- Staging is removed only for a session that is winding down. -/
  removedLate : x.stage = .removed → x.sat (·.phase.winding) = true
  /-- Removal is attempted only for a session that is winding down. -/
  cleanLate : x.clean ≠ .idle ∨ x.cleanFlight = true → x.sat (·.phase.winding) = true
  /-- A removal recorded as done removed the object. -/
  cleanDone : x.clean = .done → x.stage = .removed
  /-- A settled journal belongs to a terminal row whose staging is disposed,
  and its marker says committed exactly when the row is. -/
  settledOk : ∀ o, x.settledJ = some o →
    x.sat (·.phase.terminal) = true ∧ x.disposed = true ∧
      o = x.sat (fun r => decide (r.phase = .committed))
  /-- A deleted journal was settled and had no pending close. -/
  deletedOk : x.deletedJ = true → x.settledJ.isSome = true ∧ x.close ≠ .pending
  /-- The abort marker follows a row on the abort side. -/
  abortJOk : x.abortJ = true → x.sat (·.phase.abortSide) = true
  /-- The frozen marker follows a frozen row. -/
  frozenJOk : x.frozenJ = true → x.sat (·.frozen) = true
  /-- An aborted session's staging is disposed. -/
  abortedDisposed : x.sat (fun r => decide (r.phase = .aborted)) = true → x.disposed = true

namespace Local

variable {x : Sess}

/-- A session nobody admitted satisfies the invariant. -/
theorem init : Local Sess.init := by
  constructor <;> simp [Sess.init, Sess.sat]

/-- A session without a row satisfies no row predicate. -/
theorem sat_none (none_ : x.row = none) (f : Row → Bool) : x.sat f = false := by
  simp [Sess.sat, none_]

/-- A row predicate of a session with a known row. -/
theorem sat_some {r : Row} (some_ : x.row = some r) (f : Row → Bool) : x.sat f = f r := by
  simp [Sess.sat, some_]

/-- A session that is verified and not winding down has a closed staging
object with exactly the admitted digest and length. -/
theorem verified_closed (loc : Local x) {r : Row} (row : x.row = some r)
    (past : r.phase.pastVerify = true) (live : r.phase.winding = false) :
    x.stage = .closed r.declared := by
  rcases loc.verifiedStage _ (loc.verifiedPhase r row past) with closed | removed
  · exact closed
  · have winding := loc.removedLate removed
    rw [sat_some row, live] at winding
    cases winding

/-- A disposed staging object is gone, or it is recorded as a leak; either
way no removal is outstanding. -/
theorem disposed_accounted (loc : Local x) (disposed : x.disposed = true) :
    x.clean ≠ .pending ∧ (x.stage = .removed ∨ x.leak.isSome = true) := by
  simp only [Sess.disposed, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at disposed
  rcases disposed with done | ⟨leaked, idle⟩
  · exact ⟨by simp [done], .inl (loc.cleanDone done)⟩
  · exact ⟨by simp [idle], .inr leaked⟩

/-! ## SQL steps -/

/-- Admission keeps the invariant. -/
theorem admit (loc : Local x) (fresh : x.row = none) (declared : Body) (pins expiresAt : Nat) :
    Local { x with row := some (Row.admit declared pins expiresAt) } := by
  have unsat := fun f => sat_none fresh f
  exact
    { wf := fun r h => by
        simp only [Option.some.injEq] at h
        subst h
        rfl
      verifiedPhase := fun r h past => by
        simp only [Option.some.injEq] at h
        subst h
        cases past
      verifiedStage := loc.verifiedStage
      removedLate := fun h => by
        have := loc.removedLate h
        rw [unsat] at this
        cases this
      cleanLate := fun h => by
        have := loc.cleanLate h
        rw [unsat] at this
        cases this
      cleanDone := loc.cleanDone
      settledOk := fun o h => by
        have := (loc.settledOk o h).1
        rw [unsat] at this
        cases this
      deletedOk := loc.deletedOk
      abortJOk := fun h => by
        have := loc.abortJOk h
        rw [unsat] at this
        cases this
      frozenJOk := fun h => by
        have := loc.frozenJOk h
        rw [unsat] at this
        cases this
      abortedDisposed := fun h => by
        simp [Sess.sat, Row.admit] at h }

/-- Every row transition keeps the invariant, given the evidence the two
evidence-bearing transitions need: the verification receipt for
`stageVerified`, and a disposed staging object for `abortSettled`. -/
theorem row {tm : Timing} (loc : Local x) {r : Row} (held : x.row = some r) {op : Op}
    (can : r.Can tm op)
    (receipt : (∃ expected current now, op = .stageVerified expected current now) →
      x.verified = some r.declared)
    (disposed : (∃ expected, op = .abortSettled expected) → x.disposed = true) :
    Local { x with row := some (r.after tm op) } := by
  have live := Row.can_live can
  have keeps : ∀ {f : Row → Bool}, (f r = true → f (r.after tm op) = true) →
      x.sat f = true → ({ x with row := some (r.after tm op) } : Sess).sat f = true := by
    intro f mono h
    rw [sat_some held] at h
    exact mono h
  exact
    { wf := fun r' h => by
        simp only [Option.some.injEq] at h
        subst h
        exact Row.wf_after (loc.wf r held) can
      verifiedPhase := fun r' h past => by
        simp only [Option.some.injEq] at h
        subst h
        rw [Row.after_declared]
        rcases Row.after_pastVerify can past with before | fresh
        · exact loc.verifiedPhase r held before
        · exact receipt fresh
      verifiedStage := loc.verifiedStage
      removedLate := fun h => keeps (Row.winding_after can) (loc.removedLate h)
      cleanLate := fun h => keeps (Row.winding_after can) (loc.cleanLate h)
      cleanDone := loc.cleanDone
      settledOk := fun o h => by
        have terminal := (loc.settledOk o h).1
        rw [sat_some held, live] at terminal
        cases terminal
      deletedOk := loc.deletedOk
      abortJOk := fun h => keeps (Row.abortSide_after can) (loc.abortJOk h)
      frozenJOk := fun h => keeps (Row.frozen_after tm r op) (loc.frozenJOk h)
      abortedDisposed := fun h => by
        simp only [Sess.sat, decide_eq_true_eq] at h
        exact disposed (Row.after_aborted can h) }

/-! ## Staging steps -/

/-- A client upload into an open staging object keeps the invariant. -/
theorem upload (loc : Local x) («open» : x.stage.isOpen = true) (content : Body) :
    Local { x with stage := .open content } := by
  have notClosed : ∀ b, x.stage ≠ .closed b := by
    intro b h
    simp [h, Stage.isOpen] at «open»
  have notRemoved : x.stage ≠ .removed := by
    intro h
    simp [h, Stage.isOpen] at «open»
  exact
    { loc with
      verifiedStage := fun b h => by
        rcases loc.verifiedStage b h with closed | removed
        · exact absurd closed (notClosed b)
        · exact absurd removed notRemoved
      removedLate := fun h => by cases h
      cleanDone := fun h => absurd (loc.cleanDone h) notRemoved }

/-- The close request taking effect keeps the invariant. -/
theorem closeLand (loc : Local x) : Local { x with stage := x.stage.close, closeFlight := false } :=
  { loc with
    verifiedStage := fun b h => by
      rcases loc.verifiedStage b h with closed | removed
      · exact .inl (by simp [closed, Stage.close])
      · exact .inr (by simp [removed, Stage.close])
    removedLate := fun h => by
      refine loc.removedLate ?_
      cases stage : x.stage <;> simp_all [Stage.close]
    cleanDone := fun h => by
      have removed := loc.cleanDone h
      simp [removed, Stage.close] }

/-- The removal taking effect keeps the invariant. -/
theorem cleanLand (loc : Local x) (flying : x.cleanFlight = true) :
    Local { x with stage := .removed, cleanFlight := false } :=
  { loc with
    verifiedStage := fun _ _ => .inr rfl
    removedLate := fun _ => loc.cleanLate (.inr flying)
    cleanLate := fun h => by
      rcases h with busy | flight
      · exact loc.cleanLate (.inl busy)
      · cases flight
    cleanDone := fun _ => rfl }

/-! ## Journal steps -/

/-- Retaining the frozen marker keeps the invariant. -/
theorem freezeJ (loc : Local x) (frozen : x.sat (·.frozen) = true) :
    Local { x with frozenJ := true } :=
  { loc with frozenJOk := fun _ => frozen }

/-- Beginning the close effect keeps the invariant. -/
theorem closeBegin (loc : Local x) (kept : x.deletedJ = false) :
    Local { x with close := .pending, closeFlight := true } :=
  { loc with deletedOk := fun h => by rw [kept] at h; cases h }

/-- Losing the close request keeps the invariant. -/
theorem closeDrop (loc : Local x) : Local { x with closeFlight := false } :=
  { loc with }

/-- Recording the close as done keeps the invariant. -/
theorem closeFinish (loc : Local x) (kept : x.deletedJ = false) :
    Local { x with close := .done } :=
  { loc with deletedOk := fun h => by rw [kept] at h; cases h }

/-- Settling the close as not performed keeps the invariant. -/
theorem closeGiveUp (loc : Local x) (kept : x.deletedJ = false) :
    Local { x with close := .idle } :=
  { loc with deletedOk := fun h => by rw [kept] at h; cases h }

/-- Reading the closed staging object keeps the invariant: the receipt is
the object's bytes. -/
theorem verify (loc : Local x) (closed : x.stage.closedBody.isSome = true) :
    Local { x with verified := x.stage.closedBody } :=
  { loc with
    verifiedPhase := fun r h past => by
      rcases loc.verifiedStage _ (loc.verifiedPhase r h past) with same | removed
      · simp [same, Stage.closedBody]
      · simp [removed, Stage.closedBody] at closed
    verifiedStage := fun b h => by
      cases stage : x.stage <;> simp_all [Stage.closedBody] }

/-- Retaining the abort marker keeps the invariant. -/
theorem retainAbortJ (loc : Local x) (side : x.sat (·.phase.abortSide) = true) :
    Local { x with abortJ := true } :=
  { loc with abortJOk := fun _ => side }

/-- A session that may begin removal is winding down. -/
theorem winding_of_cleanable (loc : Local x)
    (may : x.abortJ = true ∨ x.sat (fun r => decide (r.phase = .committed)) = true) :
    x.sat (·.phase.winding) = true := by
  rcases may with marker | committed
  · have side := loc.abortJOk marker
    rw [Sess.sat_iff] at side ⊢
    obtain ⟨r, row, side⟩ := side
    exact ⟨r, row, by cases phase : r.phase <;> simp_all [Phase.abortSide, Phase.winding]⟩
  · rw [Sess.sat_iff] at committed ⊢
    obtain ⟨r, row, committed⟩ := committed
    simp only [decide_eq_true_eq] at committed
    exact ⟨r, row, by simp [committed, Phase.winding]⟩

/-- Beginning the removal keeps the invariant. -/
theorem cleanBegin (loc : Local x) (kept : x.deletedJ = false) (idle : x.clean = .idle)
    (unleaked : x.leak = none)
    (may : x.abortJ = true ∨ x.sat (fun r => decide (r.phase = .committed)) = true) :
    Local { x with clean := .pending, cleanFlight := true } := by
  have undisposed : x.disposed = false := by simp [Sess.disposed, idle, unleaked]
  exact
    { loc with
      cleanLate := fun _ => loc.winding_of_cleanable may
      cleanDone := fun h => by cases h
      settledOk := fun o h => by
        have := (loc.settledOk o h).2.1
        rw [undisposed] at this
        cases this
      deletedOk := fun h => by rw [kept] at h; cases h
      abortedDisposed := fun h => by
        have := loc.abortedDisposed h
        rw [undisposed] at this
        cases this }

/-- Losing the removal request keeps the invariant. -/
theorem cleanDrop (loc : Local x) : Local { x with cleanFlight := false } :=
  { loc with
    cleanLate := fun h => by
      rcases h with busy | flight
      · exact loc.cleanLate (.inl busy)
      · cases flight }

/-- Recording the removal as done keeps the invariant. -/
theorem cleanFinish (loc : Local x) (kept : x.deletedJ = false) (pending : x.clean = .pending)
    (removed : x.stage = .removed) : Local { x with clean := .done } :=
  { loc with
    cleanLate := fun _ => loc.cleanLate (.inl (by simp [pending]))
    cleanDone := fun _ => removed
    settledOk := fun o h =>
      ⟨(loc.settledOk o h).1, by simp [Sess.disposed], (loc.settledOk o h).2.2⟩
    deletedOk := fun h => by rw [kept] at h; cases h
    abortedDisposed := fun _ => by simp [Sess.disposed] }

/-- Settling the removal as not performed keeps the invariant. -/
theorem cleanGiveUp (loc : Local x) (kept : x.deletedJ = false) (pending : x.clean = .pending)
    (landed : x.cleanFlight = false) : Local { x with clean := .idle } := by
  have undisposed : x.disposed = false := by simp [Sess.disposed, pending]
  exact
    { loc with
      cleanLate := fun h => by
        rcases h with busy | flight
        · exact absurd rfl busy
        · rw [landed] at flight
          cases flight
      cleanDone := fun h => by cases h
      settledOk := fun o h => by
        have := (loc.settledOk o h).2.1
        rw [undisposed] at this
        cases this
      deletedOk := fun h => by rw [kept] at h; cases h
      abortedDisposed := fun h => by
        have := loc.abortedDisposed h
        rw [undisposed] at this
        cases this }

/-- Recording a leak keeps the invariant. -/
theorem recordLeak (loc : Local x) (idle : x.clean = .idle) (size : Nat) :
    Local { x with leak := some size } :=
  { loc with
    settledOk := fun o h =>
      ⟨(loc.settledOk o h).1, by simp [Sess.disposed, idle], (loc.settledOk o h).2.2⟩
    abortedDisposed := fun _ => by simp [Sess.disposed, idle] }

/-- Retaining the settled marker keeps the invariant. -/
theorem markSettled (loc : Local x) (kept : x.deletedJ = false)
    (terminal : x.sat (·.phase.terminal) = true) (disposed : x.disposed = true) :
    Local { x with settledJ := some (x.sat (fun r => decide (r.phase = .committed))) } :=
  { loc with
    settledOk := fun o h => by
      simp only [Option.some.injEq] at h
      exact ⟨terminal, disposed, h.symm⟩
    deletedOk := fun h => by rw [kept] at h; cases h }

/-- Deleting a settled journal with no pending close keeps the invariant. -/
theorem deleteJournal (loc : Local x) (settled : x.settledJ.isSome = true)
    (quiet : x.close ≠ .pending) : Local { x with deletedJ := true } :=
  { loc with deletedOk := fun _ => ⟨settled, quiet⟩ }

end Local

end Hub.Upload
