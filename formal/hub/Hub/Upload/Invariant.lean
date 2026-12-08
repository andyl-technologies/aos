import Hub.Upload.Local

/-!
# The invariant of the direct-upload protocol

`Inv` is what holds of one final key and all its sessions in every state the
protocol of `Hub.Upload.Complete` can reach. It has three parts.

* Every session satisfies `Local` (`Hub.Upload.Local`).
* The final key's guard satisfies its own invariant (`Hub.Effect.Inv`), a
  stamped object has the pending intent's bytes (`Stamped`), and the pending
  operation has no receipt (`Unanswered`).
* The part that ties sessions to the guard:
  * a pending promotion belongs to a row that is `promoting`, and is a PUT of
    exactly the admitted bytes (`Inv.pendingPromote`);
  * a promotion's receipt names the admitted bytes, and if it says *stored*
    the row is `promoting` or `committed` and the bytes hold at the receipt's
    incarnation (`Inv.receiptPromote`);
  * a row's completion receipt names an incarnation at which the admitted
    bytes hold (`Inv.finalHolds`);
  * a `promoting` row holds the reservation (`Inv.promotingOwns`);
  * the holder's book is open, and the book of an aborted or settled session
    is closed (`Inv.ownerOpen`, `Inv.abortedBarred`, `Inv.settledBarred`);
  * a promotion's caller record is terminal only when the row is
    (`Inv.doneTerminal`);
  * the session holding the reservation was admitted (`Inv.ownerRow`), and a
    PUT's receipt never says *deleted* (`Inv.shaped`).

The proof is by one lemma per kind of step. `Inv.put` is the common part of
every step that changes one session; `Inv.guardStep` is the step of the
guard, where `Hub.Upload.Reservation` supplies what a guard step can do to a
pending intent and to a receipt.

`row_step` records that a session row changes only by admission and by the
transitions of `Hub.Upload.Session`, so every theorem about one row applies
to rows inside the protocol.

## Theorems

* `State.put_same`, `State.put_other`: what a session's record is after one session changed.
* `Inv.init`: the empty state satisfies the invariant.
* `Inv.put`: changing one session keeps the invariant, given what the change owes.
* `Inv.journal`, `Inv.admit`, `Inv.sql`: journal and staging steps, admission,
  and row transitions keep it.
* `Inv.reserve`, `Inv.closeBook`: opening and closing the reservation keep it.
* `Inv.guardStep`: every guard step keeps it.
* `Inv.step`, `Inv.star`, `Inv.reach`: the invariant holds in every reachable state.
* `row_step`, `row_reach`: a session row moves only by admission and by row transitions.
-/

namespace Hub.Upload

open Hub.Store (Body)

/-- The session that changed has its new record. -/
theorem State.put_same (s : State) (i : SessId) (x : Sess) : (s.put i x).sess i = x := by
  simp [State.put]

/-- Every other session has its old record. -/
theorem State.put_other (s : State) {i j : SessId} (x : Sess) (differs : j ≠ i) :
    (s.put i x).sess j = s.sess j := by
  simp [State.put, differs]

/-- What holds in every reachable state. -/
structure Inv (cfg : Config) (s : State) : Prop where
  /-- Every session satisfies the per-session invariant. -/
  loc : ∀ i, Local (s.sess i)
  /-- The final key's guard satisfies its own invariant. -/
  guardInv : Effect.Inv cfg.guard s.guard
  /-- A stamped object has the pending intent's bytes. -/
  stamped : Stamped s.guard
  /-- The pending operation has no receipt. -/
  unanswered : Unanswered s.guard
  /-- A receipt that says deleted answers a deletion. -/
  shaped : Shaped s.guard
  /-- The session holding the reservation was admitted. -/
  ownerRow : ∀ i, s.owner = some i → (s.sess i).row.isSome = true
  /-- A pending promotion belongs to a `promoting` row and is a PUT of the
  admitted bytes. -/
  pendingPromote : ∀ (i : Nat) p, s.guard.pending = some p → p.id = promoteOp i →
    ∃ r, (s.sess i).row = some r ∧ r.phase = .promoting ∧ p.kind = .put r.declared
  /-- A promotion's receipt names the admitted bytes; if it says stored, the
  row is `promoting` or `committed` and the bytes hold at its incarnation. -/
  receiptPromote : ∀ (i : Nat) rc, s.guard.receipts (promoteOp i) = some rc →
    ∃ r, (s.sess i).row = some r ∧ rc.kind = .put r.declared ∧
      ∀ incarnation upload, rc.result = .stored incarnation upload →
        (r.phase = .promoting ∨ r.phase = .committed) ∧
          Holds s.guard incarnation upload r.declared
  /-- A row's completion receipt names an incarnation at which the admitted
  bytes hold. -/
  finalHolds : ∀ (i : Nat) r incarnation upload, (s.sess i).row = some r →
    r.final = some (incarnation, upload) → Holds s.guard incarnation upload r.declared
  /-- A `promoting` row holds the reservation. -/
  promotingOwns : ∀ (i : Nat) r, (s.sess i).row = some r → r.phase = .promoting →
    s.owner = some i
  /-- The session holding the reservation has an open book. -/
  ownerOpen : ∀ i, s.owner = some i → s.barred i = false
  /-- An aborted session's book is closed. -/
  abortedBarred : ∀ (i : Nat) r, (s.sess i).row = some r → r.phase = .aborted →
    s.barred i = true
  /-- A settled session's book is closed. -/
  settledBarred : ∀ i, (s.sess i).settledJ.isSome = true → s.barred i = true
  /-- A promotion's caller record is terminal only when the row is. -/
  doneTerminal : ∀ (i : Nat), s.guard.done (promoteOp i) = true →
    (s.sess i).sat (·.phase.terminal) = true

namespace Inv

variable {cfg : Config} {s : State}

/-- The empty state satisfies the invariant. -/
theorem init : Inv cfg .init where
  loc := fun _ => Local.init
  guardInv := Effect.Inv.init
  stamped := Stamped.init
  unanswered := Unanswered.init
  shaped := Shaped.init
  ownerRow := fun _ h => nomatch h
  pendingPromote := fun _ _ h => nomatch h
  receiptPromote := fun _ _ h => nomatch h
  finalHolds := fun _ _ _ _ h => nomatch h
  promotingOwns := fun _ _ h => nomatch h
  ownerOpen := fun _ h => nomatch h
  abortedBarred := fun _ _ h => nomatch h
  settledBarred := fun _ h => nomatch h
  doneTerminal := fun _ h => nomatch h

/-- Changing one session's record keeps the invariant, provided the new
record satisfies the per-session invariant and still supports every fact
that ties the session to the guard. -/
theorem put (inv : Inv cfg s) (i : Nat) (x : Sess) (loc : Local x)
    (pending : ∀ p, s.guard.pending = some p → p.id = promoteOp i →
      ∃ r, x.row = some r ∧ r.phase = .promoting ∧ p.kind = .put r.declared)
    (receipt : ∀ rc, s.guard.receipts (promoteOp i) = some rc →
      ∃ r, x.row = some r ∧ rc.kind = .put r.declared ∧
        ∀ incarnation upload, rc.result = .stored incarnation upload →
          (r.phase = .promoting ∨ r.phase = .committed) ∧
            Holds s.guard incarnation upload r.declared)
    (final : ∀ r incarnation upload, x.row = some r → r.final = some (incarnation, upload) →
      Holds s.guard incarnation upload r.declared)
    (owns : ∀ r, x.row = some r → r.phase = .promoting → s.owner = some i)
    (aborted : ∀ r, x.row = some r → r.phase = .aborted → s.barred i = true)
    (settled : x.settledJ.isSome = true → s.barred i = true)
    (done : s.guard.done (promoteOp i) = true → x.sat (·.phase.terminal) = true)
    (admitted : (s.sess i).row.isSome = true → x.row.isSome = true) :
    Inv cfg (s.put i x) := by
  have same := s.put_same i x
  have other : ∀ j, j ≠ i → (s.put i x).sess j = s.sess j := fun j h => s.put_other x h
  exact
    { loc := fun j => by
        by_cases h : j = i
        · subst h
          rw [same]
          exact loc
        · rw [other j h]
          exact inv.loc j
      guardInv := inv.guardInv
      stamped := inv.stamped
      unanswered := inv.unanswered
      shaped := inv.shaped
      ownerRow := fun j held => by
        by_cases h : j = i
        · subst h
          rw [same]
          exact admitted (inv.ownerRow j held)
        · rw [other j h]
          exact inv.ownerRow j held
      pendingPromote := fun j p hp hid => by
        by_cases h : j = i
        · subst h
          rw [same]
          exact pending p hp hid
        · rw [other j h]
          exact inv.pendingPromote j p hp hid
      receiptPromote := fun j rc held => by
        by_cases h : j = i
        · subst h
          rw [same]
          exact receipt rc held
        · rw [other j h]
          exact inv.receiptPromote j rc held
      finalHolds := fun j r incarnation upload row fin => by
        by_cases h : j = i
        · subst h
          rw [same] at row
          exact final r incarnation upload row fin
        · rw [other j h] at row
          exact inv.finalHolds j r incarnation upload row fin
      promotingOwns := fun j r row latched => by
        by_cases h : j = i
        · subst h
          rw [same] at row
          exact owns r row latched
        · rw [other j h] at row
          exact inv.promotingOwns j r row latched
      ownerOpen := inv.ownerOpen
      abortedBarred := fun j r row gone => by
        by_cases h : j = i
        · subst h
          rw [same] at row
          exact aborted r row gone
        · rw [other j h] at row
          exact inv.abortedBarred j r row gone
      settledBarred := fun j marked => by
        by_cases h : j = i
        · subst h
          rw [same] at marked
          exact settled marked
        · rw [other j h] at marked
          exact inv.settledBarred j marked
      doneTerminal := fun j marked => by
        by_cases h : j = i
        · subst h
          rw [same]
          exact done marked
        · rw [other j h]
          exact inv.doneTerminal j marked }

/-- A step that leaves the session's row as it is keeps the invariant,
provided the new record satisfies the per-session invariant and a settled
marker is written only for a closed book. -/
theorem journal (inv : Inv cfg s) (i : Nat) (x : Sess) (row : x.row = (s.sess i).row)
    (loc : Local x) (settled : x.settledJ.isSome = true → s.barred i = true) :
    Inv cfg (s.put i x) := by
  refine inv.put i x loc ?_ ?_ ?_ ?_ ?_ settled ?_ (fun h => row ▸ h)
  · rw [row]
    exact inv.pendingPromote i
  · rw [row]
    exact inv.receiptPromote i
  · rw [row]
    exact inv.finalHolds i
  · rw [row]
    exact inv.promotingOwns i
  · rw [row]
    exact inv.abortedBarred i
  · intro marked
    have terminal := inv.doneTerminal i marked
    simp only [Sess.sat, row] at terminal ⊢
    exact terminal

/-- Admission keeps the invariant. -/
theorem admit (inv : Inv cfg s) (i : Nat) (fresh : (s.sess i).row = none) (declared : Body)
    (pins expiresAt : Nat) :
    Inv cfg (s.put i { s.sess i with row := some (Row.admit declared pins expiresAt) }) := by
  refine inv.put i _ ((inv.loc i).admit fresh declared pins expiresAt) ?_ ?_ ?_ ?_ ?_
    (inv.settledBarred i) ?_ (fun _ => rfl)
  · intro p hp hid
    obtain ⟨r, row, _⟩ := inv.pendingPromote i p hp hid
    rw [fresh] at row
    cases row
  · intro rc held
    obtain ⟨r, row, _⟩ := inv.receiptPromote i rc held
    rw [fresh] at row
    cases row
  · intro r incarnation upload row fin
    simp only [Option.some.injEq] at row
    subst row
    cases fin
  · intro r row latched
    simp only [Option.some.injEq] at row
    subst row
    cases latched
  · intro r row gone
    simp only [Option.some.injEq] at row
    subst row
    cases gone
  · intro marked
    have terminal := inv.doneTerminal i marked
    rw [Local.sat_none fresh] at terminal
    cases terminal

/-- Every row transition keeps the invariant, given its evidence. -/
theorem sql (inv : Inv cfg s) (i : Nat) {r : Row} (held : (s.sess i).row = some r) {op : Op}
    (can : r.Can cfg.tm op) (found : evidence s i r op = true) :
    Inv cfg (s.put i { s.sess i with row := some (r.after cfg.tm op) }) := by
  have loc : Local { s.sess i with row := some (r.after cfg.tm op) } := by
    refine (inv.loc i).row held can ?_ ?_
    · rintro ⟨expected, current, now, rfl⟩
      simpa [evidence] using found
    · rintro ⟨expected, rfl⟩
      simp only [evidence, Bool.and_eq_true] at found
      exact found.2
  refine inv.put i _ loc ?_ ?_ ?_ ?_ ?_ (inv.settledBarred i) ?_ (fun _ => rfl)
  · intro p hp hid
    exfalso
    obtain ⟨r', row, latched, _⟩ := inv.pendingPromote i p hp hid
    rw [held] at row
    cases row
    have none_ := inv.unanswered p hp
    rw [hid] at none_
    rcases promoting_exits latched can with ⟨expected, incarnation, upload, rfl⟩ | ⟨expected, rfl⟩ <;>
      simp [evidence, none_] at found
  · intro rc receipt
    obtain ⟨r', row, kind, stored⟩ := inv.receiptPromote i rc receipt
    rw [held] at row
    cases row
    refine ⟨r.after cfg.tm op, rfl, by rw [Row.after_declared]; exact kind, ?_⟩
    intro incarnation upload result
    obtain ⟨landed, holds⟩ := stored incarnation upload result
    rw [Row.after_declared]
    refine ⟨?_, holds⟩
    rcases Row.after_landed can landed with still | still | ⟨expected, rfl⟩
    · exact .inl still
    · exact .inr still
    · simp [evidence, receipt, result] at found
  · intro r' incarnation upload row fin
    simp only [Option.some.injEq] at row
    subst row
    rw [Row.after_declared]
    rcases Row.after_final fin with before | ⟨expected, rfl⟩
    · exact inv.finalHolds i r incarnation upload held before
    · simp only [evidence, decide_eq_true_eq, Option.map_eq_some_iff] at found
      obtain ⟨rc, receipt, result⟩ := found
      obtain ⟨r', row, _, stored⟩ := inv.receiptPromote i rc receipt
      rw [held] at row
      cases row
      exact (stored incarnation upload result).2
  · intro r' row latched
    simp only [Option.some.injEq] at row
    subst row
    obtain ⟨expected, current, now, rfl⟩ := Row.after_promoting can latched
    simpa [evidence] using found
  · intro r' row gone
    simp only [Option.some.injEq] at row
    subst row
    obtain ⟨expected, rfl⟩ := Row.after_aborted can gone
    simp only [evidence, Bool.and_eq_true] at found
    exact found.1
  · intro marked
    have terminal := inv.doneTerminal i marked
    rw [Local.sat_some held, Row.can_live can] at terminal
    cases terminal

/-- Reserving a free key for a session with an open book keeps the
invariant. -/
theorem reserve (inv : Inv cfg s) (i : SessId) (admitted : (s.sess i).row.isSome = true)
    («open» : s.barred i = false) (free : s.owner = none) : Inv cfg { s with owner := some i } :=
  { inv with
    ownerRow := fun j held => by
      simp only [Option.some.injEq] at held
      subst held
      exact admitted
    promotingOwns := fun j r row latched => by
      have owned := inv.promotingOwns j r row latched
      rw [free] at owned
      cases owned
    ownerOpen := fun j held => by
      simp only [Option.some.injEq] at held
      subst held
      exact «open» }

/-- Closing a session's book keeps the invariant, provided the session is
not `promoting`. -/
theorem closeBook (inv : Inv cfg s) (i : Nat)
    (idle : ∀ r, (s.sess i).row = some r → r.phase ≠ .promoting) : Inv cfg (s.closeBook i) :=
  { inv with
    ownerRow := fun j held => by
      simp only [State.closeBook] at held
      split at held
      · cases held
      · exact inv.ownerRow j held
    promotingOwns := fun j r row latched => by
      have owned := inv.promotingOwns j r row latched
      have differs : j ≠ i := fun h => idle r (h ▸ row) latched
      simp only [State.closeBook, owned, Option.some.injEq, differs, ite_false]
    ownerOpen := fun j held => by
      simp only [State.closeBook] at held ⊢
      split at held
      · cases held
      · rename_i other
        have differs : j ≠ i := fun h => other (h ▸ held)
        simp only [differs, ite_false]
        exact inv.ownerOpen j held
    abortedBarred := fun j r row gone => by
      simp only [State.closeBook]
      split
      · rfl
      · exact inv.abortedBarred j r row gone
    settledBarred := fun j marked => by
      simp only [State.closeBook]
      split
      · rfl
      · exact inv.settledBarred j marked }

/-- Every guard step keeps the invariant. -/
theorem guardStep (valid : cfg.Valid) (inv : Inv cfg s) {e : Effect.Event}
    (side : guardSide s e = true) (allowed : Effect.Allowed cfg.guard s.guard e) :
    Inv cfg { s with guard := Effect.apply s.guard e } := by
  have pend : ∀ (i : Nat) p, (Effect.apply s.guard e).pending = some p → p.id = promoteOp i →
      ∃ r, (s.sess i).row = some r ∧ r.phase = .promoting ∧ p.kind = .put r.declared := by
    intro i p hp hid
    by_cases isBegin : ∃ id kind, e = .begin id kind
    · obtain ⟨id, kind, rfl⟩ := isBegin
      simp only [Effect.apply, Option.some.injEq] at hp
      subst hp
      simp only at hid
      subst hid
      obtain ⟨even, half⟩ := promoteOp_even i
      simp only [guardSide, even, half, ite_true, Bool.and_eq_true, decide_eq_true_eq] at side
      obtain ⟨⟨_, latched⟩, bytes⟩ := side
      obtain ⟨r, row, latched⟩ := (Sess.sat_iff _ _).mp latched
      simp only [decide_eq_true_eq] at latched
      have closed := (inv.loc i).verified_closed row (by simp [latched, Phase.pastVerify])
        (by simp [latched, Phase.winding])
      simp only [closed, Stage.closedBody, Option.map_some, Option.some.injEq] at bytes
      exact ⟨r, row, latched, bytes.symm⟩
    · obtain ⟨q, hq, qid, qkind⟩ :=
        pending_kept (fun id kind h => isBegin ⟨id, kind, h⟩) allowed hp
      obtain ⟨r, row, latched, kind⟩ := inv.pendingPromote i q hq (qid.trans hid)
      exact ⟨r, row, latched, qkind ▸ kind⟩
  exact
    { loc := inv.loc
      guardInv := inv.guardInv.step valid.guard ⟨e, allowed, rfl⟩
      stamped := inv.stamped.apply inv.guardInv allowed
      unanswered := inv.unanswered.apply allowed
      shaped := inv.shaped.apply inv.guardInv inv.stamped allowed
      ownerRow := inv.ownerRow
      pendingPromote := pend
      receiptPromote := fun i rc held => by
        cases receipt_origin inv.guardInv inv.stamped allowed held with
        | kept was before kind result =>
          obtain ⟨r, row, bytes, stored⟩ := inv.receiptPromote i was before
          refine ⟨r, row, kind ▸ bytes, fun incarnation upload h => ?_⟩
          obtain ⟨landed, holds⟩ := stored incarnation upload (result.trans h)
          exact ⟨landed, holds.apply inv.guardInv allowed⟩
        | recorded p pending mine kind holds _ =>
          obtain ⟨r, row, latched, bytes⟩ := inv.pendingPromote i p pending mine
          exact ⟨r, row, kind.trans bytes,
            fun incarnation upload h => ⟨.inl latched, holds incarnation upload r.declared h bytes⟩⟩
      finalHolds := fun i r incarnation upload row fin =>
        (inv.finalHolds i r incarnation upload row fin).apply inv.guardInv allowed
      promotingOwns := inv.promotingOwns
      ownerOpen := inv.ownerOpen
      abortedBarred := inv.abortedBarred
      settledBarred := inv.settledBarred
      doneTerminal := fun i marked => by
        cases quiet : writesDone e with
        | false =>
          have kept := done_kept quiet allowed
          simp only [kept] at marked
          exact inv.doneTerminal i marked
        | true =>
          cases e <;> simp only [writesDone, reduceCtorEq] at quiet
          case restoreSql done => simp [guardSide] at side
          case finish id =>
            rcases finish_done s.guard id (promoteOp i) marked with same | before
            · subst same
              obtain ⟨even, half⟩ := promoteOp_even i
              simpa [guardSide, even, half] using side
            · exact inv.doneTerminal i before }

/-- Every step keeps the invariant. -/
theorem step (valid : cfg.Valid) {t : State} (inv : Inv cfg s) (h : Step cfg s t) :
    Inv cfg t := by
  obtain ⟨e, allowed, rfl⟩ := h
  have keep := inv.settledBarred
  cases e with
  | admit i declared pins expiresAt now =>
    simp [Allowed, conditions] at allowed
    exact inv.admit i allowed.1 declared pins expiresAt
  | sql i op =>
    simp only [Allowed] at allowed
    cases held : (s.sess i).row with
    | none => simp [held] at allowed
    | some r =>
      simp only [held] at allowed
      simp only [apply, held]
      exact inv.sql i held allowed.1 allowed.2
  | upload i content =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl ((inv.loc i).upload allowed content) (keep i)
  | freezeJ i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl ((inv.loc i).freezeJ allowed.2.2) (keep i)
  | closeBegin i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl ((inv.loc i).closeBegin allowed.1) (keep i)
  | closeLand i => exact inv.journal i _ rfl (inv.loc i).closeLand (keep i)
  | closeDrop i => exact inv.journal i _ rfl (inv.loc i).closeDrop (keep i)
  | closeFinish i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl ((inv.loc i).closeFinish allowed.1) (keep i)
  | closeGiveUp i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl ((inv.loc i).closeGiveUp allowed.1) (keep i)
  | verify i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl ((inv.loc i).verify allowed.2.2) (keep i)
  | reserve i =>
    simp [Allowed, conditions] at allowed
    exact inv.reserve i allowed.1 allowed.2.1 allowed.2.2.1
  | guard e => exact inv.guardStep valid allowed.1 allowed.2
  | ack i =>
    simp [Allowed, conditions, Sess.sat_iff] at allowed
    obtain ⟨r, row, committed⟩ := allowed
    refine inv.closeBook i (fun r' row' latched => ?_)
    rw [row] at row'
    cases row'
    rw [committed] at latched
    cases latched
  | release i =>
    simp [Allowed, conditions, Sess.sat_iff] at allowed
    obtain ⟨⟨r, row, side⟩, _⟩ := allowed
    refine inv.closeBook i (fun r' row' latched => ?_)
    rw [row] at row'
    cases row'
    simp [latched, Phase.abortSide] at side
  | retainAbortJ i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl ((inv.loc i).retainAbortJ allowed.2) (keep i)
  | cleanBegin i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl
      ((inv.loc i).cleanBegin allowed.1 allowed.2.1 allowed.2.2.1 allowed.2.2.2) (keep i)
  | cleanLand i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl ((inv.loc i).cleanLand allowed) (keep i)
  | cleanDrop i => exact inv.journal i _ rfl (inv.loc i).cleanDrop (keep i)
  | cleanFinish i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl
      ((inv.loc i).cleanFinish allowed.1 allowed.2.1 allowed.2.2) (keep i)
  | cleanGiveUp i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl
      ((inv.loc i).cleanGiveUp allowed.1 allowed.2.1 allowed.2.2.1) (keep i)
  | recordLeak i size =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl ((inv.loc i).recordLeak allowed.2.1 size) (keep i)
  | markSettled i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl
      ((inv.loc i).markSettled allowed.1 allowed.2.2.1 allowed.2.2.2.2)
      (fun _ => allowed.2.2.2.1)
  | deleteJournal i =>
    simp [Allowed, conditions] at allowed
    exact inv.journal i _ rfl ((inv.loc i).deleteJournal allowed.2.1 allowed.2.2) (keep i)

/-- The invariant holds along every run. -/
theorem star (valid : cfg.Valid) {t : State} (inv : Inv cfg s) (run : Star (Step cfg) s t) :
    Inv cfg t :=
  Star.invariant (fun _ _ inv h => inv.step valid h) run inv

/-- The invariant holds in every reachable state. -/
theorem reach (valid : cfg.Valid) (run : Star (Step cfg) .init s) : Inv cfg s :=
  Inv.init.star valid run

end Inv

/-! ## Rows move only by row transitions -/

/-- How one step changes one session's row. -/
inductive RowMove (tm : Timing) (before after : Option Row) : Prop where
  /-- The step left the row as it was. -/
  | same (unchanged : after = before)
  /-- The step admitted the session. -/
  | admitted (fresh : before = none) (declared : Body) (pins expiresAt : Nat)
      (row : after = some (Row.admit declared pins expiresAt))
  /-- The step was a row transition that the row accepted. -/
  | moved (r : Row) (op : Op) (held : before = some r) (can : r.Can tm op)
      (row : after = some (r.after tm op))

/-- A session row changes only by admission and by the transitions of
`Hub.Upload.Session`. Everything proved about one row therefore holds of
every row inside the protocol. -/
theorem row_step {cfg : Config} {s t : State} (h : Step cfg s t) (i : SessId) :
    RowMove cfg.tm (s.sess i).row (t.sess i).row := by
  obtain ⟨e, allowed, rfl⟩ := h
  have untouched : ∀ (j : SessId) (x : Sess), x.row = (s.sess j).row →
      RowMove cfg.tm (s.sess i).row ((s.put j x).sess i).row := by
    intro j x row
    refine .same ?_
    by_cases h : i = j
    · subst h
      rw [s.put_same, row]
    · rw [s.put_other x h]
  cases e with
  | admit j declared pins expiresAt now =>
    simp [Allowed, conditions] at allowed
    by_cases h : i = j
    · subst h
      exact .admitted allowed.1 declared pins expiresAt (by simp [apply, State.put])
    · exact .same (by simp [apply, State.put, h])
  | sql j op =>
    simp only [Allowed] at allowed
    cases held : (s.sess j).row with
    | none => simp [held] at allowed
    | some r =>
      simp only [held] at allowed
      by_cases h : i = j
      · subst h
        exact .moved r op held allowed.1 (by simp [apply, held, State.put])
      · exact .same (by simp [apply, held, State.put, h])
  | reserve j => exact .same rfl
  | guard e => exact .same rfl
  | ack j => exact .same rfl
  | release j => exact .same rfl
  | upload j content => exact untouched j _ rfl
  | freezeJ j => exact untouched j _ rfl
  | closeBegin j => exact untouched j _ rfl
  | closeLand j => exact untouched j _ rfl
  | closeDrop j => exact untouched j _ rfl
  | closeFinish j => exact untouched j _ rfl
  | closeGiveUp j => exact untouched j _ rfl
  | verify j => exact untouched j _ rfl
  | retainAbortJ j => exact untouched j _ rfl
  | cleanBegin j => exact untouched j _ rfl
  | cleanLand j => exact untouched j _ rfl
  | cleanDrop j => exact untouched j _ rfl
  | cleanFinish j => exact untouched j _ rfl
  | cleanGiveUp j => exact untouched j _ rfl
  | recordLeak j size => exact untouched j _ rfl
  | markSettled j => exact untouched j _ rfl
  | deleteJournal j => exact untouched j _ rfl

/-- Along any run, an admitted session's row is reached from its earlier
self by row transitions alone. -/
theorem row_reach {cfg : Config} {s t : State} (run : Star (Step cfg) s t) (i : SessId)
    {r : Row} (held : (s.sess i).row = some r) :
    ∃ r', (t.sess i).row = some r' ∧ Reach cfg.tm r r' := by
  induction run with
  | refl => exact ⟨r, held, .refl r⟩
  | tail _ h ih =>
    obtain ⟨r', row, reach⟩ := ih
    cases row_step h i with
    | same unchanged => exact ⟨r', unchanged ▸ row, reach⟩
    | admitted fresh =>
      rw [row] at fresh
      cases fresh
    | moved r'' op before can after =>
      rw [row] at before
      cases before
      exact ⟨_, after, .tail reach ⟨op, can, rfl⟩⟩

end Hub.Upload
