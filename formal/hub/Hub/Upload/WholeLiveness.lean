import Hub.Upload.WholeSafety

/-!
# Every session can end, whatever was restored

From every state that satisfies the invariant of `Hub.Upload.Whole`, so from
every reachable state, restores included, each session that has a row can
reach the end: a terminal row, its slot returned, its book closed so that it
does not hold the final key's reservation, and its journal settled with the
staging upload gone or on record as a leak (`session_can_finish`). The run
is built from the row and the book alone, and uses no step of any other
session: no session waits for another.

This is the reconciler an implementation runs after a restore, and equally
the recovery after a crash, since a crash is the absence of further steps by
one actor. The program, by what the book says:

```text
 book records the row's bytes at the final key   -> adopt (commit), acknowledge
 book records other bytes, still open            -> orphan, then as closed
 book closed without the row's bytes             -> abort or roll back, settle the journal, finish the abort
 book refused, or reserved or unopened and the
   row is not promoting                          -> abort or roll back, release, then as closed
 book pending                                    -> advance the guard's clock, settle, then as answered
 book reserved and the row is promoting          -> reissue the token, promote, then as pending
```

The last line is the one a restore creates: a row brought back to
`promoting` whose token never reached the guard. It cannot roll back, because
the book does not yet say the promotion will not happen, so the promotion is
begun and settled undispatched; the book then says refused.

Winding the journal down reuses the program of
`Hub.Upload.LifecycleLiveness`: each of its steps is a step of the whole
protocol, with the closed book as the evidence for the two that need some.

A session the database has forgotten gives its key back
(`forgotten_can_release`): its reservation is released, or, if its bytes are
at the final key, its book is closed as an orphan.

## Theorems

* `next_kind`: the lifecycle's winding-down program takes only steps the whole protocol has.
* `can_settle`: with its book closed, a session's journal can be settled, touching nothing else.
* `settled_finished`, `terminal_finished`: a terminal row can reach the end.
* `to_aborting`, `abort_closed`, `abort_open`, `commit_path`: the legs of the program.
* `settle_pending`: a pending promotion can be answered.
* `finish_answered`, `can_finish`: every live row can reach the end.
* `session_can_finish`: every session of every reachable state can end.
* `finished_staging_accounted`: at the end the staging upload is gone or on record as a leak.
* `forgotten_can_release`: a book whose session the database forgot can be closed.
-/

namespace Hub.Upload.Whole

open Hub.Store (Body)
open Hub.Upload.Token (Token)

variable {su : Setup} {s : State} {k : Key} {i : SessId}

/-- The end of a session: a terminal row that holds no slot, a closed book,
no reservation, and a settled journal. -/
def Finished (k : Key) (i : SessId) (t : State) : Prop :=
  ∃ r, t.sql.rows k i = some r ∧ r.phase.terminal = true ∧ r.slot = false ∧
    t.closed k i ≠ none ∧ t.owner k ≠ some i ∧ (t.settled k i).isSome = true

/-! ## Reading books -/

/-- Books depend only on the guards' storage. -/
theorem book_same {t : State} (guard : t.guard = s.guard) (owner : t.owner = s.owner)
    (closed : t.closed = s.closed) (k : Key) (i : SessId) : book t k i = book s k i := by
  unfold book
  rw [guard, owner, closed]

/-- A book without a closure record is not closed. -/
theorem open_not_closed (shut : s.closed k i = none) : (book s k i).closed = false := by
  rw [book_open shut]
  cases stand (s.guard k) i with
  | absent => by_cases held : s.owner k = some i <;> simp [Stand.book, Book.closed, held]
  | _ => rfl

/-- A closed book has a closure record. -/
theorem closed_record (closed : (book s k i).closed = true) : s.closed k i ≠ none := by
  intro shut
  rw [open_not_closed shut] at closed
  cases closed

/-- A receipt never gives a pending standing. -/
theorem ofReceipt_not_pending (x : Option Effect.Receipt) (body : Body) :
    ofReceipt x ≠ .pending body := by
  cases x with
  | none => simp [ofReceipt]
  | some rc =>
    simp only [ofReceipt]
    split <;> simp

/-- A pending standing is read from the guard's pending intent. -/
theorem stand_pending {g : Effect.State} {body : Body} (pending : stand g i = .pending body) :
    ∃ p, g.pending = some p ∧ p.id = promoteOp i := by
  unfold stand at pending
  cases waiting : g.pending with
  | none =>
    simp only [waiting] at pending
    exact absurd pending (ofReceipt_not_pending _ _)
  | some p =>
    by_cases mine : p.id = promoteOp i
    · exact ⟨p, rfl, mine⟩
    · simp only [waiting, mine, ite_false] at pending
      exact absurd pending (ofReceipt_not_pending _ _)

/-- An open book is pending only if the standing is. -/
theorem Stand.book_pending {st : Stand} {held : Bool} {body : Body}
    (pending : st.book held = .pending body) : st = .pending body := by
  cases st <;> cases held <;> simp_all [Stand.book]

/-- A pending book is an open book whose promotion is the guard's pending
intent. -/
theorem book_pending {body : Body} (pending : book s k i = .pending body) :
    s.closed k i = none ∧ ∃ p, (s.guard k).pending = some p ∧ p.id = promoteOp i := by
  have shut : s.closed k i = none := by
    cases shut : s.closed k i with
    | none => rfl
    | some c =>
      simp only [book, shut] at pending
      cases c <;> cases pending
  rw [book_open shut] at pending
  exact ⟨shut, stand_pending (Stand.book_pending pending)⟩

/-- A reserved book is open, has no promotion standing, and its session
holds the reservation. -/
theorem book_reserved (reserved : book s k i = .reserved) :
    s.closed k i = none ∧ stand (s.guard k) i = .absent ∧ s.owner k = some i := by
  have shut : s.closed k i = none := by
    cases shut : s.closed k i with
    | none => rfl
    | some c =>
      simp only [book, shut] at reserved
      cases c <;> cases reserved
  rw [book_open shut] at reserved
  cases standing : stand (s.guard k) i with
  | absent =>
    by_cases held : s.owner k = some i
    · exact ⟨shut, rfl, held⟩
    · simp [standing, Stand.book, held] at reserved
  | pending b => simp [standing, Stand.book] at reserved
  | stored b inc up => simp [standing, Stand.book] at reserved
  | refused => simp [standing, Stand.book] at reserved

/-! ## Single steps -/

/-- A row transition the row accepts, with its evidence, is allowed. -/
theorem sql_allowed {r : Row} {op : Op} (row : s.sql.rows k i = some r)
    (can : r.Can su.cfg.tm op) (found : evidence s k i r op = true) :
    Allowed su s (.sql k i op) := by
  refine ⟨by simp [pre, row], ?_, by simp [post, State.rowIs, row, found]⟩
  intro r' same
  rw [row] at same
  cases same
  exact can

/-- The state after a row transition. -/
theorem sql_apply {r : Row} (row : s.sql.rows k i = some r) (op : Op) :
    apply su s (.sql k i op) =
      { s with sql := s.sql.put k i r (r.after su.cfg.tm op),
               issued := signedBy su k i r s.issued op } := by
  simp only [apply, row]

/-- The lifecycle's winding-down program chooses the abort marker, the
settling step, or a step the journal takes on its own that is not the start
of a removal. -/
theorem next_kind {x : Lifecycle.State} {e : Lifecycle.Event}
    (chosen : Lifecycle.next x = some e) :
    e = .abort ∨ e = .finish ∨ (journalStep e = true ∧ removable x e = true) := by
  unfold Lifecycle.next at chosen
  (repeat' split at chosen) <;> cases chosen <;> simp [journalStep, removable]

/-! ## Settling the journal -/

/-- With its book closed, a session's journal can be settled by steps of the
journal alone: the tables, the guards, the reservations, and the closure
records are untouched. -/
theorem can_settle (valid : su.Valid) :
    ∀ (n : Nat) (s : State), Inv su s → Lifecycle.rank (s.life k i) = n →
      (book s k i).closed = true →
      ∃ t, Star (Step su) s t ∧ t.sql = s.sql ∧ t.guard = s.guard ∧ t.owner = s.owner ∧
        t.closed = s.closed ∧ (t.settled k i).isSome = true := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro s inv bound closed
    cases marker : s.settled k i with
    | some c => exact ⟨s, .refl s, rfl, rfl, rfl, rfl, by simp [marker]⟩
    | none =>
      have live : (s.life k i).phase ≠ .ended := by
        intro over
        have settled := inv.agree.ended k i over
        simp [marker] at settled
      have undeleted : s.deleted k i = false := by
        cases gone : s.deleted k i with
        | false => rfl
        | true =>
          have settled := inv.agree.deleted k i gone
          simp [marker] at settled
      obtain ⟨over, progress⟩ := Lifecycle.next_progress (su := su.stage k i) (inv.agree.staged k i)
      cases chosen : Lifecycle.next (s.life k i) with
      | none => exact absurd (over chosen) live
      | some e =>
        obtain ⟨ok, lower⟩ := progress e chosen
        rcases next_kind chosen with rfl | rfl | ⟨journal, something⟩
        · have allowed : Allowed su s (.wind k i) :=
            ⟨by simp [pre, undeleted, windEvidence, closed], ok, fun _ h => nomatch h⟩
          have life' : (apply su s (.wind k i)).life k i =
              Lifecycle.apply (su.stage k i) (s.life k i) .abort := by
            simp [apply, State.stageStep]
          obtain ⟨t, run, sql, guard, owner, shut, settled⟩ :=
            ih (Lifecycle.rank ((apply su s (.wind k i)).life k i))
              (by rw [life', ← bound]; exact lower) (apply su s (.wind k i))
              (inv.step valid allowed) rfl closed
          exact ⟨t, .head ⟨_, allowed, rfl⟩ run, sql, guard, owner, shut, settled⟩
        · have allowed : Allowed su s (.markSettled k i) :=
            ⟨by simp [pre, undeleted, marker, closed], ok, fun _ h => nomatch h⟩
          exact ⟨apply su s (.markSettled k i), .single ⟨_, allowed, rfl⟩, rfl, rfl, rfl, rfl,
            by simp [apply]⟩
        · have allowed : Allowed su s (.stage k i e) :=
            ⟨by simp [pre, undeleted, journal, something], ok, fun _ h => nomatch h⟩
          have life' : (apply su s (.stage k i e)).life k i =
              Lifecycle.apply (su.stage k i) (s.life k i) e := by
            simp [apply, State.stageStep]
          obtain ⟨t, run, sql, guard, owner, shut, settled⟩ :=
            ih (Lifecycle.rank ((apply su s (.stage k i e)).life k i))
              (by rw [life', ← bound]; exact lower) (apply su s (.stage k i e))
              (inv.step valid allowed) rfl closed
          exact ⟨t, .head ⟨_, allowed, rfl⟩ run, sql, guard, owner, shut, settled⟩

/-! ## Terminal rows -/

/-- A terminal row whose book is closed can reach the end: only the journal
is left to settle. -/
theorem settled_finished (valid : su.Valid) (inv : Inv su s) {r : Row}
    (row : s.sql.rows k i = some r) (terminal : r.phase.terminal = true)
    (closed : (book s k i).closed = true) : CanReach (Step su) (Finished k i) s := by
  obtain ⟨t, run, sql, guard, owner, shut, settled⟩ := can_settle valid _ s inv rfl closed
  have inv' := inv.along valid run
  have row' : t.sql.rows k i = some r := by rw [sql]; exact row
  have record : t.closed k i ≠ none := by
    rw [shut]
    exact closed_record closed
  exact ⟨t, run, r, row', terminal, (terminal_slot_released inv' row' terminal).1, record,
    fun held => record (inv'.core.owned k i held), settled⟩

/-- A terminal row can reach the end: a committed row is acknowledged, and
the journal is settled. -/
theorem terminal_finished (valid : su.Valid) (inv : Inv su s) {r : Row}
    (row : s.sql.rows k i = some r) (terminal : r.phase.terminal = true) :
    CanReach (Step su) (Finished k i) s := by
  have ok := inv.agree.rows k i
  rw [row] at ok
  by_cases closed : (book s k i).closed = true
  · exact settled_finished valid inv row terminal closed
  cases phase : r.phase <;> simp [phase, Phase.terminal] at terminal
  · obtain ⟨incarnation, upload, _, recorded⟩ := ok.2.2.1 phase
    have known : book s k i = .stored r.declared incarnation upload := by
      cases known : book s k i <;> simp_all [Book.final, Book.closed]
    have allowed : Allowed su s (.ack k i) :=
      ⟨by simp [pre, known, Book.isStored, Book.named, State.rowIs, row, phase], trivial,
        fun _ h => nomatch h⟩
    have next : apply su s (.ack k i) = s.closeBook k i (.acked r.declared incarnation upload) := by
      simp only [apply, known]
    refine .after ⟨_, allowed, rfl⟩ ?_
    refine settled_finished valid (inv.step valid allowed) (r := r) ?_ (by simp [phase, Phase.terminal]) ?_
    · rw [next]
      exact row
    · rw [next, book_closeBook]
      rfl
  · exact absurd (Book.doneWithout_closed (ok.2.2.2 phase).1) closed

/-! ## The legs of the program -/

/-- A live row whose bytes the book records at the final key is committed by
adoption and can then reach the end. -/
theorem commit_path (valid : su.Valid) (inv : Inv su s) {r : Row} (row : s.sql.rows k i = some r)
    (live : r.phase.terminal = false) {incarnation upload : Nat}
    (final : (book s k i).final = some (r.declared, incarnation, upload)) :
    CanReach (Step su) (Finished k i) s := by
  have allowed : Allowed su s (.adopt k i incarnation upload) :=
    ⟨by simp [pre, State.rowIs, row, live, final], trivial, fun _ h => nomatch h⟩
  have next : apply su s (.adopt k i incarnation upload) =
      { s with sql := s.sql.put k i r (adopted r incarnation upload) } := by
    simp only [apply, row]
  refine .after ⟨_, allowed, rfl⟩ ?_
  refine terminal_finished valid (inv.step valid allowed) (r := adopted r incarnation upload) ?_ rfl
  rw [next]
  simp [Tables.put]

/-- A live row that is not yet aborting starts its abort: by `abort` before
a permission was issued, by `rollback` after, given the book shows the
promotion will not be performed. The guards are untouched. -/
theorem to_aborting (valid : su.Valid) (inv : Inv su s) {r : Row} (row : s.sql.rows k i = some r)
    (live : r.phase.terminal = false)
    (gave : r.phase = .promoting → (book s k i).gaveUp r.declared = true) :
    ∃ t r', Star (Step su) s t ∧ Inv su t ∧ t.sql.rows k i = some r' ∧
      r'.phase.aborting = true ∧ r'.declared = r.declared ∧ t.guard = s.guard ∧
      t.owner = s.owner ∧ t.closed = s.closed := by
  have stepped : ∀ op : Op, r.Can su.cfg.tm op → evidence s k i r op = true →
      (r.after su.cfg.tm op).phase = .abortPending →
      ∃ t r', Star (Step su) s t ∧ Inv su t ∧ t.sql.rows k i = some r' ∧
        r'.phase.aborting = true ∧ r'.declared = r.declared ∧ t.guard = s.guard ∧
        t.owner = s.owner ∧ t.closed = s.closed := by
    intro op can found phase
    have allowed := sql_allowed (su := su) row can found
    refine ⟨apply su s (.sql k i op), r.after su.cfg.tm op, .single ⟨_, allowed, rfl⟩,
      inv.step valid allowed, ?_, by simp [phase, Phase.aborting], Row.after_declared _ _ _, ?_, ?_,
      ?_⟩
    · rw [sql_apply row]
      simp [Tables.put]
    all_goals rw [sql_apply row]
  cases phase : r.phase with
  | admitted => exact stepped (.abort r.version) ⟨rfl, .inl phase⟩ rfl rfl
  | stagedVerified => exact stepped (.abort r.version) ⟨rfl, .inr phase⟩ rfl rfl
  | promoting => exact stepped (.rollback r.version) ⟨rfl, phase⟩ (gave phase) rfl
  | abortPending =>
    exact ⟨s, r, .refl s, inv, row, by simp [phase, Phase.aborting], rfl, rfl, rfl, rfl⟩
  | abortUnknown =>
    exact ⟨s, r, .refl s, inv, row, by simp [phase, Phase.aborting], rfl, rfl, rfl, rfl⟩
  | committed => simp [phase, Phase.terminal] at live
  | aborted => simp [phase, Phase.terminal] at live

/-- An aborting row whose book is closed without its bytes settles its
journal, finishes the abort, and has reached the end. -/
theorem abort_closed (valid : su.Valid) (inv : Inv su s) {r : Row} (row : s.sql.rows k i = some r)
    (aborting : r.phase.aborting = true) (done : (book s k i).doneWithout r.declared = true) :
    CanReach (Step su) (Finished k i) s := by
  have closed := Book.doneWithout_closed done
  obtain ⟨t, run, sql, guard, owner, shut, settled⟩ := can_settle valid _ s inv rfl closed
  have inv' := inv.along valid run
  have row' : t.sql.rows k i = some r := by rw [sql]; exact row
  have same : book t k i = book s k i := book_same guard owner shut k i
  have can : r.Can su.cfg.tm (.abortSettled r.version) := by
    refine ⟨rfl, ?_⟩
    cases phase : r.phase <;> simp [phase, Phase.aborting] at aborting ⊢
  have allowed : Allowed su t (.sql k i (.abortSettled r.version)) :=
    sql_allowed row' can (by simp [evidence, same, done, settled])
  refine .extend run (.after ⟨_, allowed, rfl⟩ ?_)
  refine settled_finished valid (inv'.step valid allowed)
    (r := r.after su.cfg.tm (.abortSettled r.version)) ?_ rfl ?_
  · rw [sql_apply row']
    simp [Tables.put]
  · have kept : book (apply su t (.sql k i (.abortSettled r.version))) k i = book t k i := by
      rw [sql_apply row']
      rfl
    rw [kept, same]
    exact closed

/-- An aborting row whose book is open with no token recorded, or with its
promotion refused, has its reservation released and then finishes as
above. -/
theorem abort_open (valid : su.Valid) (inv : Inv su s) {r : Row} (row : s.sql.rows k i = some r)
    (aborting : r.phase.aborting = true) («open» : (book s k i).closed = false)
    (unnamed : (book s k i).named = none) : CanReach (Step su) (Finished k i) s := by
  have allowed : Allowed su s (.release k i) :=
    ⟨by simp [pre, releasePre, valid.strict, Rules.strict, «open», unnamed, State.rowIs, row,
        aborting], trivial, fun _ h => nomatch h⟩
  refine .after ⟨_, allowed, rfl⟩ ?_
  refine abort_closed valid (inv.step valid allowed) (r := r) row aborting ?_
  have closedNow : book (apply su s (.release k i)) k i = .closedAborted := book_closeBook s k i _
  rw [closedNow]
  rfl

/-- A pending promotion can be answered by the guard alone: advance its
clock past the settlement wait and settle. The book then says stored or
refused for the same bytes, and the tables are untouched. -/
theorem settle_pending (valid : su.Valid) (inv : Inv su s) {body : Body}
    (pending : book s k i = .pending body) :
    ∃ t, Star (Step su) s t ∧ Inv su t ∧ t.sql = s.sql ∧
      ((∃ incarnation upload, book t k i = .stored body incarnation upload) ∨
        book t k i = .refused) := by
  obtain ⟨shut, p, waiting, mine⟩ := book_pending pending
  let wait := p.dispatched.getD 0 + su.cfg.guard.dispatchLag + 1
  have first : Allowed su s (.guard k (.advance wait)) :=
    ⟨(fun _ h => nomatch h), trivial, (fun _ h => nomatch h)⟩
  let s1 := apply su s (.guard k (.advance wait))
  have inv1 : Inv su s1 := inv.step valid first
  have guard1 : s1.guard k = Effect.apply (s.guard k) (.advance wait) := by
    simp [s1, apply]
  have waiting1 : (s1.guard k).pending = some p := by
    rw [guard1]
    exact waiting
  have settleable : p.Settleable su.cfg.guard (s1.guard k).now := by
    rw [guard1]
    unfold Effect.Intent.Settleable
    cases sent : p.dispatched with
    | none => trivial
    | some at_ =>
      simp only [Effect.apply, wait, sent, Option.getD_some]
      have bound : at_ + su.cfg.guard.dispatchLag < at_ + su.cfg.guard.dispatchLag + 1 :=
        Nat.lt_succ_self _
      exact Nat.lt_of_lt_of_le bound (Nat.le_add_left _ _)
  have second : Allowed su s1 (.guard k .settle) :=
    ⟨(fun _ h => nomatch h), ⟨p, waiting1, settleable⟩, (fun _ h => nomatch h)⟩
  let s2 := apply su s1 (.guard k .settle)
  have inv2 : Inv su s2 := inv1.step valid second
  have book1 : book s1 k i = .pending body := by
    have same : book s1 k i = book s k i :=
      book_congr rfl (by rw [guard1]; rfl) Iff.rfl
    rw [same]
    exact pending
  have moved := book_moves valid inv1.core inv1.tokens second k i
  rw [book1] at moved
  have quiet : (s2.guard k).pending = none := by
    have guard2 : s2.guard k = Effect.apply (s1.guard k) .settle := by simp [s2, apply]
    rw [guard2]
    simp only [Effect.apply, waiting1]
    exact Effect.State.record_pending _ p _
  have shut2 : s2.closed k i = none := shut
  have notPending : ∀ b, book s2 k i ≠ .pending b := by
    intro b still
    obtain ⟨_, q, found, _⟩ := book_pending still
    rw [quiet] at found
    cases found
  have «open» := open_not_closed shut2
  refine ⟨s2, .head ⟨_, first, rfl⟩ (.single ⟨_, second, rfl⟩), inv2, rfl, ?_⟩
  generalize book s2 k i = after at moved notPending «open»
  cases moved with
  | same => exact absurd rfl (notPending body)
  | begun a b early => rcases early with h | h <;> cases h
  | stored b incarnation upload => exact .inl ⟨incarnation, upload, rfl⟩
  | refused b => exact .inr rfl
  | closedAborted a o e => cases «open»

/-! ## Every live row -/

/-- A live row can reach the end from any book that is not pending and not
reserved under a `promoting` row. -/
theorem finish_answered (valid : su.Valid) (inv : Inv su s) {r : Row}
    (row : s.sql.rows k i = some r) (live : r.phase.terminal = false)
    (answered : ∀ body, book s k i ≠ .pending body)
    (unpromoted : book s k i = .reserved → r.phase ≠ .promoting) :
    CanReach (Step su) (Finished k i) s := by
  have ok := inv.agree.rows k i
  rw [row] at ok
  -- Start the abort, then finish it against a book that is closed, or open with no token.
  have give_up : ∀ {s : State}, Inv su s → s.sql.rows k i = some r →
      (r.phase = .promoting → (book s k i).gaveUp r.declared = true) →
      ((book s k i).doneWithout r.declared = true ∨
        ((book s k i).closed = false ∧ (book s k i).named = none)) →
      CanReach (Step su) (Finished k i) s := by
    intro s inv row gave rest
    obtain ⟨t, r', run, inv', row', aborting, declared, guard, owner, shut⟩ :=
      to_aborting valid inv row live gave
    have same : book t k i = book s k i := book_same guard owner shut k i
    refine .extend run ?_
    rcases rest with done | ⟨«open», unnamed⟩
    · exact abort_closed valid inv' row' aborting (by rw [same, declared]; exact done)
    · exact abort_open valid inv' row' aborting (by rw [same]; exact «open»)
        (by rw [same]; exact unnamed)
  cases known : book s k i with
  | unopened =>
    refine give_up inv row (fun phase => ?_) (.inr (by simp [known, Book.closed, Book.named]))
    exact absurd known (ok.2.1 phase)
  | reserved =>
    refine give_up inv row (fun phase => ?_) (.inr (by simp [known, Book.closed, Book.named]))
    exact absurd phase (unpromoted known)
  | pending body => exact absurd known (answered body)
  | refused =>
    exact give_up inv row (fun _ => by simp [known, Book.gaveUp])
      (.inr (by simp [known, Book.closed, Book.named]))
  | closedAborted =>
    exact give_up inv row (fun _ => by simp [known, Book.gaveUp])
      (.inl (by simp [known, Book.doneWithout]))
  | closedCommitted body incarnation upload =>
    by_cases same : body = r.declared
    · subst same
      exact commit_path valid inv row live (incarnation := incarnation) (upload := upload)
        (by rw [known]; rfl)
    · exact give_up inv row (fun _ => by simp [known, Book.gaveUp, same])
        (.inl (by simp [known, Book.doneWithout, same]))
  | stored body incarnation upload =>
    by_cases same : body = r.declared
    · subst same
      exact commit_path valid inv row live (incarnation := incarnation) (upload := upload)
        (by rw [known]; rfl)
    · have shut : s.closed k i = none := by
        cases shut : s.closed k i with
        | none => rfl
        | some c =>
          simp only [book, shut] at known
          cases c <;> cases known
      have differs : ¬r.declared = body := fun h => same h.symm
      have allowed : Allowed su s (.orphan k i) :=
        ⟨by simp [pre, known, Book.final, Book.named, shut, State.rowIs, row, same], trivial,
          fun _ h => nomatch h⟩
      have next : apply su s (.orphan k i) = s.closeBook k i (.orphan body incarnation upload) := by
        simp only [apply, known, Book.final]
      have row' : (apply su s (.orphan k i)).sql.rows k i = some r := by
        rw [next]
        exact row
      have closedNow : book (apply su s (.orphan k i)) k i =
          .closedCommitted body incarnation upload := by
        rw [next, book_closeBook]
        rfl
      refine .after ⟨_, allowed, rfl⟩ ?_
      exact give_up (inv.step valid allowed) row'
        (fun _ => by simp [closedNow, Book.gaveUp, same])
        (.inl (by simp [closedNow, Book.doneWithout, same]))

/-- Every session that has a row can reach the end, from any state that
satisfies the invariant. -/
theorem can_finish (valid : su.Valid) (inv : Inv su s) {r : Row} (row : s.sql.rows k i = some r) :
    CanReach (Step su) (Finished k i) s := by
  cases live : r.phase.terminal with
  | true => exact terminal_finished valid inv row live
  | false =>
    -- Once the promotion is answered, the row is unchanged and the book is stored or refused.
    have answer : ∀ {s : State} {body : Body}, Inv su s → s.sql.rows k i = some r →
        book s k i = .pending body → CanReach (Step su) (Finished k i) s := by
      intro s body inv row pending
      obtain ⟨t, run, inv', sql, outcome⟩ := settle_pending valid inv pending
      have row' : t.sql.rows k i = some r := by rw [sql]; exact row
      refine .extend run (finish_answered valid inv' row' live ?_ ?_)
      · intro b still
        rcases outcome with ⟨incarnation, upload, stored⟩ | refused
        · rw [stored] at still
          cases still
        · rw [refused] at still
          cases still
      · intro reserved
        rcases outcome with ⟨incarnation, upload, stored⟩ | refused
        · rw [stored] at reserved
          cases reserved
        · rw [refused] at reserved
          cases reserved
    cases known : book s k i with
    | pending body => exact answer inv row known
    | reserved =>
      by_cases promoting : r.phase = .promoting
      · -- A restored `promoting` row whose token never reached the guard.
        obtain ⟨shut, absent, held⟩ := book_reserved known
        let tok : Token :=
          ⟨i, r.version, k, r.declared, (s.guard k).now + 1 + su.cfg.tm.permitLifetime⟩
        have first : Allowed su s (.reissue k i ((s.guard k).now + 1)) :=
          ⟨by simp [pre, State.rowIs, row, promoting], trivial, fun _ h => nomatch h⟩
        have next : apply su s (.reissue k i ((s.guard k).now + 1)) =
            { s with issued := tok :: s.issued } := by
          simp only [apply, row, tok]
        let s1 : State := { s with issued := tok :: s.issued }
        have inv1 : Inv su s1 := by
          have stepped := inv.step valid first
          rw [next] at stepped
          exact stepped
        have unrecorded : s.recorded k i = none := by
          cases recorded : s.recorded k i with
          | none => rfl
          | some other =>
            rcases inv.tokens.recordedOpen k i (by simp [recorded]) with closed | standing
            · exact absurd shut closed
            · exact absurd absent standing
        have idle : (s.guard k).pending = none := by
          cases waiting : (s.guard k).pending with
          | none => rfl
          | some p =>
            by_cases parity : p.id % 2 = 1
            · have free := inv.tokens.pendingLegacy k p waiting parity
              rw [held] at free
              cases free
            · have promotion : p.id = promoteOp (p.id / 2) := by
                have even : p.id % 2 = 0 := by
                  rcases Nat.mod_two_eq_zero_or_one p.id with zero | one
                  · exact zero
                  · exact absurd one parity
                exact (Nat.mul_div_cancel' (Nat.dvd_of_mod_eq_zero even)).symm
              have owned := (inv.tokens.pendingOwn k _ p waiting promotion).1
              rw [held] at owned
              have mine : p.id = promoteOp i := by
                rw [promotion, ← Option.some.inj owned]
              obtain ⟨reviewed, deletion⟩ := (stand_absent absent).1 p waiting mine
              obtain ⟨_, _, _, kind⟩ := inv.tokens.pendingOwn k i p waiting mine
              rw [deletion] at kind
              cases kind
        have unanswered : (s.guard k).receipts (promoteOp i) = none :=
          (stand_absent absent).2 (fun p waiting => by rw [idle] at waiting; cases waiting)
        have unmarked : (s.guard k).done (promoteOp i) = false := by
          cases marked : (s.guard k).done (promoteOp i) with
          | false => rfl
          | true => exact absurd shut (inv.core.tidy k i marked)
        have fresh : (s.guard k).now < tok.expires :=
          Nat.lt_of_lt_of_le (Nat.lt_succ_self _) (Nat.le_add_right _ _)
        have session : tok.session = i := rfl
        have key : tok.key = k := rfl
        have second : Allowed su s1 (.promote k tok) :=
          ⟨by simp [pre, s1, session, key, held, unrecorded, fresh],
            ⟨idle, unanswered, unmarked, trivial⟩, fun _ h => nomatch h⟩
        let s2 := apply su s1 (.promote k tok)
        have inv2 : Inv su s2 := inv1.step valid second
        have pending2 : book s2 k i = .pending r.declared := by
          have shut2 : s2.closed k i = none := shut
          rw [book_open shut2]
          simp [s2, apply, stand, Effect.apply, ofIntent, Stand.book, tok]
        have row2 : s2.sql.rows k i = some r := row
        refine .after ⟨_, first, rfl⟩ ?_
        rw [next]
        exact .after ⟨_, second, rfl⟩ (answer inv2 row2 pending2)
      · exact finish_answered valid inv row live (fun b h => by rw [known] at h; cases h)
          (fun _ => promoting)
    | _ =>
      exact finish_answered valid inv row live (fun b h => by rw [known] at h; cases h)
        (fun h => by rw [known] at h; cases h)

/-- Every session of every reachable state can end, however many restores
the run contains: a terminal row, its slot returned, its book closed, no
reservation held, and its journal settled. -/
theorem session_can_finish (valid : su.Valid) (run : Star (Step su) (.init su) s) {r : Row}
    (row : s.sql.rows k i = some r) : CanReach (Step su) (Finished k i) s :=
  can_finish valid (Inv.reach valid run) row

/-- At the end of a session the staging upload is accounted for: its create
is settled and the upload is gone or on record as a leak. -/
theorem finished_staging_accounted (inv : Inv su s) (finished : Finished k i s) :
    (s.life k i).create ≠ .pending ∧
      ((s.life k i).leak.isSome = true ∨ Lifecycle.gone (s.life k i).stage = true) := by
  obtain ⟨_, _, _, _, _, _, settled⟩ := finished
  exact (settled_staging_accounted inv settled).2

/-! ## A forgotten session -/

/-- A book that holds a reservation for a session the database has no row
for can be closed, whatever a restore removed: an unanswered promotion is
settled, a stored one is recorded as an orphan, and anything else is
released. No key stays reserved by a session the database forgot. -/
theorem forgotten_can_release (valid : su.Valid) (inv : Inv su s)
    (forgotten : s.sql.rows k i = none) (holds : (book s k i).holds = true) :
    CanReach (Step su) (fun t => t.closed k i ≠ none ∧ t.owner k ≠ some i) s := by
  have closes : ∀ {s : State} {e : Event}, Inv su s → Allowed su s e →
      (apply su s e).closed k i ≠ none →
      CanReach (Step su) (fun t => t.closed k i ≠ none ∧ t.owner k ≠ some i) s := by
    intro s e inv allowed record
    exact .after ⟨e, allowed, rfl⟩
      (.now ⟨record, fun held => record ((inv.step valid allowed).core.owned k i held)⟩)
  have answered : ∀ {s : State}, Inv su s → s.sql.rows k i = none →
      (book s k i).holds = true → (∀ body, book s k i ≠ .pending body) →
      CanReach (Step su) (fun t => t.closed k i ≠ none ∧ t.owner k ≠ some i) s := by
    intro s inv forgotten holds quiet
    cases known : book s k i with
    | stored body incarnation upload =>
      have shut : s.closed k i = none := by
        cases shut : s.closed k i with
        | none => rfl
        | some c =>
          simp only [book, shut] at known
          cases c <;> cases known
      have allowed : Allowed su s (.orphan k i) :=
        ⟨by simp [pre, known, Book.final, shut, forgotten], trivial, fun _ h => nomatch h⟩
      refine closes inv allowed ?_
      simp [apply, known, Book.final, State.closeBook]
    | pending body => exact absurd known (quiet body)
    | reserved =>
      have allowed : Allowed su s (.release k i) :=
        ⟨by simp [pre, releasePre, valid.strict, Rules.strict, known, Book.closed, Book.named,
            Book.holds, forgotten], trivial, fun _ h => nomatch h⟩
      exact closes inv allowed (by simp [apply, State.closeBook])
    | refused =>
      have allowed : Allowed su s (.release k i) :=
        ⟨by simp [pre, releasePre, valid.strict, Rules.strict, known, Book.closed, Book.named,
            Book.holds, forgotten], trivial, fun _ h => nomatch h⟩
      exact closes inv allowed (by simp [apply, State.closeBook])
    | unopened => simp [known, Book.holds] at holds
    | closedCommitted body incarnation upload => simp [known, Book.holds] at holds
    | closedAborted => simp [known, Book.holds] at holds
  cases known : book s k i with
  | pending body =>
    obtain ⟨t, run, inv', sql, outcome⟩ := settle_pending valid inv known
    refine .extend run (answered inv' (by rw [sql]; exact forgotten) ?_ ?_)
    · rcases outcome with ⟨incarnation, upload, stored⟩ | refused
      · simp [stored, Book.holds]
      · simp [refused, Book.holds]
    · intro b still
      rcases outcome with ⟨incarnation, upload, stored⟩ | refused
      · rw [stored] at still
        cases still
      · rw [refused] at still
        cases still
  | _ => exact answered inv forgotten holds (fun b h => by rw [known] at h; cases h)

end Hub.Upload.Whole
