import Hub.Upload.WholeBook

/-!
# What every guard keeps true

The part of the invariant of `Hub.Upload.Whole` that is about the guards
alone: `Hub.Effect`'s state at each final key, the reservation, the closure
records, and the recorded tokens. Nothing here reads a session row, so a
database restore, which replaces the rows, cannot disturb it; the one thing a
restore hands the guard, the callers' terminal marks, is covered by the
closing rule.

`Core` is about `Hub.Effect` and the closure records:

* each key's guard satisfies `Hub.Effect`'s own invariant;
* a receipt that says a PUT was stored names an incarnation at which those
  bytes hold, and so does a closure record;
* **the closing rule**: a promotion's caller record is terminal only if its
  book is closed, in the live state and in every backup, and a released
  receipt of a promotion belongs to a closed book;
* the session that holds a reservation has an open book.

Who may write a key, and that books only move forwards, is
`Hub.Upload.WholeTokens`.

## Theorems

* `strict_begin`, `strict_finish`, `strict_restore`: what the reservation and
  the closing rule require of a guard step.
* `Core.init`, `Core.step`: the guard facts hold initially and after every step.
* `Core.frame`: a step that touches no guard storage keeps them.
* `Core.guardStep`, `Core.closeBook`: a guard step under the closing rule, and
  the closing of a book, keep them.
* `Core.final_holds`: whatever a book records at the final key, the bytes hold at that incarnation.
-/

namespace Hub.Upload.Whole

open Hub.Store (Body)
open Hub.Upload.Token (Token)

variable {su : Setup} {s : State}

/-! ## The conditions of a guard step -/

/-- A guard step that begins an operation begins a legacy operation, while
the key is not reserved. -/
theorem strict_begin {k : Key} {id : Effect.OpId} {kind : Effect.Kind}
    (allowed : ∀ c ∈ guardPre su s k (.begin id kind), c.1 = true) :
    id % 2 = 1 ∧ s.owner k = none := by
  simpa [guardPre] using allowed

/-- Under the protocol's rules, a guard step that marks a promotion's record
terminal finds the book closed. -/
theorem strict_finish (strict : su.rules = .strict) {k : Key} {id : Effect.OpId}
    (allowed : ∀ c ∈ guardPre su s k (.finish id), c.1 = true) (i : SessId)
    (mine : id = promoteOp i) : s.closed k i ≠ none := by
  have even := promoteOp_even i
  subst mine
  have parity : ¬promoteOp i % 2 = 1 := by omega
  simp [guardPre, strict, Rules.strict, parity, even.2] at allowed
  intro shut
  simp [shut] at allowed

/-- A database restore is never a guard step of its own. -/
theorem strict_restore {k : Key} {done : Effect.OpId → Bool} :
    ¬∀ c ∈ guardPre su s k (.restoreSql done), c.1 = true := by
  simp [guardPre]

/-! ## The guards and the closure records -/

/-- What holds of `Hub.Effect`'s state and the closure records. -/
structure Core (su : Setup) (s : State) : Prop where
  /-- Each key's guard satisfies `Hub.Effect`'s invariant. -/
  eff : ∀ k, Effect.Inv su.cfg.guard (s.guard k)
  /-- An object that carries the pending attempt's number has its bytes. -/
  stamped : ∀ k, Stamped (s.guard k)
  /-- The pending operation has no receipt. -/
  unanswered : ∀ k, Unanswered (s.guard k)
  /-- A receipt that says a PUT was stored names an incarnation at which the
  bytes hold. -/
  receiptHolds : ∀ k id rc body incarnation upload, (s.guard k).receipts id = some rc →
    rc.kind = .put body → rc.result = .stored incarnation upload →
    Holds (s.guard k) incarnation upload body
  /-- A closure record names an incarnation at which its bytes hold. -/
  closedHolds : ∀ k i c body incarnation upload, s.closed k i = some c →
    c.book = .closedCommitted body incarnation upload → Holds (s.guard k) incarnation upload body
  /-- A released receipt of a promotion belongs to a closed book. -/
  retired : ∀ k i rc, (s.guard k).receipts (promoteOp i) = some rc → rc.released ≠ none →
    s.closed k i ≠ none
  /-- A promotion's caller record is terminal only if its book is closed. -/
  tidy : ∀ k i, (s.guard k).done (promoteOp i) = true → s.closed k i ≠ none
  /-- The same of every backup's marks, against the books as they are now. -/
  tidySnap : ∀ x ∈ s.snaps, ∀ k i, x.done k (promoteOp i) = true → s.closed k i ≠ none
  /-- The session that holds a reservation has an open book. -/
  owned : ∀ k i, s.owner k = some i → s.closed k i = none

/-- The empty state satisfies the guard facts. -/
theorem Core.init (su : Setup) : Core su (.init su) where
  eff := fun _ => Effect.Inv.init
  stamped := fun _ => Stamped.init
  unanswered := fun _ => Unanswered.init
  receiptHolds := fun _ _ _ _ _ _ held => nomatch held
  closedHolds := fun _ _ _ _ _ _ shut => nomatch shut
  retired := fun _ _ _ held => nomatch held
  tidy := fun _ _ marked => nomatch marked
  tidySnap := fun _ member => nomatch member
  owned := fun _ _ held => nomatch held

/-- A step that leaves the guards, the reservations, the closure records,
and the backups alone keeps the guard facts. -/
theorem Core.frame (inv : Core su s) (sql : Tables) (life : Key → SessId → Lifecycle.State)
    (settled : Key → SessId → Option Bool) (deleted : Key → SessId → Bool)
    (recorded : Key → SessId → Option Token) (issued : List Token) :
    Core su { s with sql, life, settled, deleted, recorded, issued } :=
  ⟨inv.eff, inv.stamped, inv.unanswered, inv.receiptHolds, inv.closedHolds, inv.retired,
    inv.tidy, inv.tidySnap, inv.owned⟩

/-- Whatever a book records at the final key, the bytes hold at that
incarnation for as long as it is the current one. -/
theorem Core.final_holds (inv : Core su s) {k : Key} {i : SessId} {body : Body}
    {incarnation upload : Nat} (final : (book s k i).final = some (body, incarnation, upload)) :
    Holds (s.guard k) incarnation upload body := by
  cases shut : s.closed k i with
  | some c =>
    have read : book s k i = c.book := by simp [book, shut]
    rw [read] at final
    refine inv.closedHolds k i c body incarnation upload shut ?_
    cases c <;> simp_all [Closure.book, Book.final]
  | none =>
    rw [book_open shut] at final
    cases standing : stand (s.guard k) i with
    | stored b inc up =>
      simp only [standing, Stand.book, Book.final, Option.some.injEq, Prod.mk.injEq] at final
      obtain ⟨rfl, rfl, rfl⟩ := final
      obtain ⟨rc, held, kind, result⟩ := stand_stored standing
      exact inv.receiptHolds k _ rc _ _ _ held kind result
    | absent =>
      by_cases held : s.owner k = some i <;> simp [standing, Stand.book, Book.final, held] at final
    | pending b => simp [standing, Stand.book, Book.final] at final
    | refused => simp [standing, Stand.book, Book.final] at final

/-- One key's guard takes a step of `Hub.Effect` that is not a database
restore, and marks a promotion's record terminal only for a closed book. -/
theorem Core.guardStep (valid : su.Valid) (inv : Core su s) {k : Key} {e : Effect.Event}
    (allowed : Effect.Allowed su.cfg.guard (s.guard k) e)
    (finishes : ∀ id i, e = .finish id → id = promoteOp i → s.closed k i ≠ none)
    (kept : ∀ done, e ≠ .restoreSql done) (recorded : Key → SessId → Option Token) :
    Core su { s with guard := set1 s.guard k (Effect.apply (s.guard k) e), recorded } := by
  have at_ : ∀ {P : Key → Effect.State → Prop}, P k (Effect.apply (s.guard k) e) →
      (∀ k', P k' (s.guard k')) →
      ∀ k', P k' (set1 s.guard k (Effect.apply (s.guard k) e) k') := by
    intro P here rest k'
    by_cases same : k' = k
    · subst same
      rw [set1_same]
      exact here
    · rw [set1_other _ _ same]
      exact rest k'
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, inv.tidySnap, inv.owned⟩
  · exact at_ (P := fun _ g => Effect.Inv su.cfg.guard g)
      ((inv.eff k).step valid.cfg.guard ⟨e, allowed, rfl⟩) inv.eff
  · exact at_ (P := fun _ g => Stamped g) ((inv.stamped k).apply (inv.eff k) allowed) inv.stamped
  · exact at_ (P := fun _ g => Unanswered g) ((inv.unanswered k).apply allowed) inv.unanswered
  · refine at_ (P := fun _ g => ∀ id rc body incarnation upload, g.receipts id = some rc →
      rc.kind = .put body → rc.result = .stored incarnation upload →
      Holds g incarnation upload body) ?_ inv.receiptHolds
    intro id rc body incarnation upload held kind result
    cases receipt_origin (inv.eff k) (inv.stamped k) allowed held with
    | kept was before sameKind sameResult =>
      exact Holds.apply (inv.eff k) allowed
        (inv.receiptHolds k id was body incarnation upload before (sameKind.trans kind)
          (sameResult.trans result))
    | recorded p pending mine kind' holds shape =>
      exact holds incarnation upload body result (kind'.symm.trans kind)
  · refine at_ (P := fun k' g => ∀ i c body incarnation upload, s.closed k' i = some c →
      c.book = .closedCommitted body incarnation upload → Holds g incarnation upload body) ?_
      inv.closedHolds
    intro i c body incarnation upload shut record
    exact Holds.apply (inv.eff k) allowed (inv.closedHolds k i c body incarnation upload shut record)
  · refine at_ (P := fun k' g => ∀ i rc, g.receipts (promoteOp i) = some rc →
      rc.released ≠ none → s.closed k' i ≠ none) ?_ inv.retired
    intro i rc held released
    rcases released_origin allowed held released with ⟨was, before, old⟩ | ⟨_, marked⟩
    · exact inv.retired k i was before old
    · exact inv.tidy k i marked
  · refine at_ (P := fun k' g => ∀ i, g.done (promoteOp i) = true → s.closed k' i ≠ none) ?_
      inv.tidy
    intro i marked
    cases quiet : writesDone e with
    | false =>
      rw [done_kept quiet allowed] at marked
      exact inv.tidy k i marked
    | true =>
      cases e with
      | finish id =>
        rcases finish_done (s.guard k) id _ marked with same | before
        · exact finishes id i rfl same.symm
        · exact inv.tidy k i before
      | restoreSql done => exact absurd rfl (kept done)
      | _ => cases quiet

/-- Closing a book keeps the guard facts, given that the bytes the closure
names hold. -/
theorem Core.closeBook (inv : Core su s) (k : Key) (i : SessId) (c : Closure)
    (holds : ∀ body incarnation upload, c.book = .closedCommitted body incarnation upload →
      Holds (s.guard k) incarnation upload body) : Core su (s.closeBook k i c) := by
  have grows : ∀ k' j, s.closed k' j ≠ none → set2 s.closed k i (some c) k' j ≠ none := by
    intro k' j was
    by_cases here : k' = k ∧ j = i
    · simp [set2, here]
    · rw [set2_other _ _ here]
      exact was
  refine ⟨inv.eff, inv.stamped, inv.unanswered, inv.receiptHolds, ?_,
    fun k' j rc held released => grows k' j (inv.retired k' j rc held released),
    fun k' j marked => grows k' j (inv.tidy k' j marked),
    fun x member k' j marked => grows k' j (inv.tidySnap x member k' j marked), ?_⟩
  · intro k' j d body incarnation upload shut record
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      simp only [State.closeBook, set2_same, Option.some.injEq] at shut
      subst shut
      exact holds body incarnation upload record
    · simp only [State.closeBook, set2_other _ _ here] at shut
      exact inv.closedHolds k' j d body incarnation upload shut record
  · intro k' j held
    simp only [State.closeBook] at held ⊢
    by_cases key : k' = k
    · subst key
      rw [set1_same] at held
      by_cases mine : s.owner k' = some i
      · simp [mine] at held
      · simp only [mine, ite_false] at held
        have other : ¬(k' = k' ∧ j = i) := fun h => mine (h.2 ▸ held)
        rw [set2_other _ _ other]
        exact inv.owned k' j held
    · rw [set1_other _ _ key] at held
      have other : ¬(k' = k ∧ j = i) := fun h => key h.1
      rw [set2_other _ _ other]
      exact inv.owned k' j held

/-- Every step keeps the guard facts. -/
theorem Core.step (valid : su.Valid) (inv : Core su s) {e : Event} (allowed : Allowed su s e) :
    Core su (apply su s e) := by
  obtain ⟨before, own, _⟩ := allowed
  cases e with
  | admit k i declared pins now => exact inv.frame _ _ _ _ _ _
  | sql k i op =>
    simp only [apply]
    split
    · exact inv.frame _ _ _ _ _ _
    · exact inv
  | adopt k i incarnation upload =>
    simp only [apply]
    split
    · exact inv.frame _ _ _ _ _ _
    · exact inv
  | stage k i e => exact inv.frame _ _ _ _ _ _
  | freezeJ k i => exact inv.frame _ _ _ _ _ _
  | promotedJ k i => exact inv.frame _ _ _ _ _ _
  | wind k i => exact inv.frame _ _ _ _ _ _
  | markSettled k i => exact inv.frame _ _ _ _ _ _
  | deleteJournal k i => exact inv.frame _ _ _ _ _ _
  | tick elapsed => exact inv.frame _ _ _ _ _ _
  | reserve k i =>
    refine ⟨inv.eff, inv.stamped, inv.unanswered, inv.receiptHolds, inv.closedHolds, inv.retired,
      inv.tidy, inv.tidySnap, ?_⟩
    intro k' j held
    simp only [apply] at held ⊢
    by_cases key : k' = k
    · subst key
      rw [set1_same] at held
      cases held
      have unopened : book s k' i = .unopened := by
        have all := before
        simp [pre] at all
        exact all.2.1
      cases shut : s.closed k' i with
      | none => rfl
      | some c =>
        simp only [book, shut] at unopened
        cases c <;> cases unopened
    · rw [set1_other _ _ key] at held
      exact inv.owned k' j held
  | promote k tok =>
    have begins : Effect.Allowed su.cfg.guard (s.guard k)
        (.begin (promoteOp tok.session) (.put tok.body)) := own
    exact inv.guardStep valid begins (fun _ _ h => by cases h) (fun _ h => by cases h) _
  | reissue k i now =>
    simp only [apply]
    split
    · exact inv.frame _ _ _ _ _ _
    · exact inv
  | guard k e =>
    refine inv.guardStep valid own ?_ ?_ s.recorded
    · intro id i finish mine
      subst finish
      exact strict_finish valid.strict before i mine
    · intro done restore
      subst restore
      exact strict_restore (su := su) (s := s) (k := k) (done := done) before
  | ack k i =>
    simp only [apply]
    split
    · rename_i body incarnation upload stored
      refine inv.closeBook k i _ ?_
      intro b inc up record
      simp only [Closure.book, Book.closedCommitted.injEq] at record
      obtain ⟨rfl, rfl, rfl⟩ := record
      exact inv.final_holds (i := i) (by rw [stored]; rfl)
    · exact inv
  | release k i => exact inv.closeBook k i .aborted (fun _ _ _ h => nomatch h)
  | orphan k i =>
    simp only [apply]
    split
    · rename_i body incarnation upload final
      refine inv.closeBook k i _ ?_
      intro b inc up record
      simp only [Closure.book, Book.closedCommitted.injEq] at record
      obtain ⟨rfl, rfl, rfl⟩ := record
      exact inv.final_holds final
    · exact inv
  | snapshot =>
    refine ⟨inv.eff, inv.stamped, inv.unanswered, inv.receiptHolds, inv.closedHolds, inv.retired,
      inv.tidy, ?_, inv.owned⟩
    intro x member k i marked
    simp only [apply] at member
    rcases List.mem_append.mp member with old | new
    · exact inv.tidySnap x old k i marked
    · have same : x = ⟨s.sql, fun k => (s.guard k).done⟩ := by simpa using new
      subst same
      exact inv.tidy k i marked
  | restore index =>
    simp only [apply]
    cases found : s.snaps[index]? with
    | none => exact inv
    | some x =>
      have member : x ∈ s.snaps := List.mem_of_getElem? found
      exact
        { eff := fun k => (inv.eff k).step valid.cfg.guard ⟨.restoreSql (x.done k), trivial, rfl⟩
          stamped := fun k => (inv.stamped k).apply (inv.eff k) (e := .restoreSql (x.done k)) trivial
          unanswered := fun k =>
            (inv.unanswered k).apply (cfg := su.cfg.guard) (e := .restoreSql (x.done k)) trivial
          receiptHolds := inv.receiptHolds
          closedHolds := inv.closedHolds
          retired := inv.retired
          tidy := fun k i marked => inv.tidySnap x member k i marked
          tidySnap := inv.tidySnap
          owned := inv.owned }

end Hub.Upload.Whole
