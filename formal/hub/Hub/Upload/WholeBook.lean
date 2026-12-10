import Hub.Upload.Whole

/-!
# The guard's book only moves forwards

`Hub.Upload.Whole` reads a session's book from the guard's own storage. This
module proves the one fact every other theorem about a restore rests on: no
step of `Hub.Effect`, its database restore included, moves a book except
forwards.

**The standing of a promotion.** `stand_step` classifies every guard step by
what it does to one session's promotion: nothing; begins it, by the
promotion's own `begin`; answers a pending promotion as stored or refused
for the same bytes; or retires its receipt. A database restore does nothing
(`stand_restore`).

**Retirement is the only way back, and the rule closes it.** `Hub.Effect`
retires a receipt only after the caller released it, and releases it only
for a terminal caller record (`released_origin`). In `Hub.Upload.Whole` the
caller record of a promotion is marked terminal only after the book is
closed, and a closed book is read from its closure record, not from the
receipt. So when the receipt goes, the book does not change (`book_step`).

**The moves.** `Moves` lists every way a book changes: opened by a
reservation, a promotion begun, a pending promotion answered, a stored book
closed with the same bytes at the same incarnation, an open book with
nothing at the final key closed as aborted. `Later` is what the row's
agreement with the book needs of a later book, and every move gives it
(`Moves.later`).

## Theorems

* `stand_restore`: a database restore does not change a promotion's standing.
* `stand_step`: every guard step leaves the standing, begins it, answers it for
  the same bytes, or retires the receipt.
* `stand_stored`, `stand_absent`: what a stored standing and an absent standing say of the receipts.
* `released_origin`: a released receipt was released before, or is released now
  for a terminal caller record.
* `book_congr`: a book depends only on the closure record, the promotion's
  standing, and whether the session holds the reservation.
* `book_open`: an open book is read from the promotion's standing.
* `book_step`: under the closing rule a guard step moves a book only by a `Moves` move.
* `Moves.facts`, `Moves.later`, `Later.refl`, `Later.trans`: a move keeps what
  was recorded at the final key, keeps a closed book as it is, and keeps an
  opened book opened.
* `Book.doneWithout_closed`, `Book.final_closed`: a book that is done without
  some bytes is closed; what a closed book says of the final key.
-/

namespace Hub.Upload.Whole

open Hub.Store (Body)

variable {cfg : Effect.Timing} {g : Effect.State} {e : Effect.Event} {i : SessId}

/-! ## The standing of a promotion -/

/-- A database restore does not change a promotion's standing. -/
theorem stand_restore (g : Effect.State) (done : Effect.OpId → Bool) (i : SessId) :
    stand (Effect.apply g (.restoreSql done)) i = stand g i :=
  rfl

/-- Every guard step does one of four things to a promotion's standing:
nothing; begins it, by the promotion's own `begin`; answers a pending
promotion as stored or refused for the same bytes; or retires its receipt. -/
theorem stand_step (allowed : Effect.Allowed cfg g e)
    (puts : ∀ p, g.pending = some p → p.id = promoteOp i → ∃ body, p.kind = .put body)
    (begins : ∀ kind, e = .begin (promoteOp i) kind → ∃ body, kind = .put body) :
    stand (Effect.apply g e) i = stand g i ∨
      (∃ body, e = .begin (promoteOp i) (.put body) ∧ stand g i = .absent ∧
        stand (Effect.apply g e) i = .pending body) ∨
      (∃ body, stand g i = .pending body ∧
        ((∃ incarnation upload, stand (Effect.apply g e) i = .stored body incarnation upload) ∨
          stand (Effect.apply g e) i = .refused)) ∨
      e = .retire (promoteOp i) := by
  have answer : ∀ p out, g.pending = some p →
      stand (g.record p out) i = stand g i ∨
        ∃ body, stand g i = .pending body ∧
          ((∃ incarnation upload, stand (g.record p out) i = .stored body incarnation upload) ∨
            stand (g.record p out) i = .refused) := by
    intro p out pending
    have cleared : (g.record p out).pending = none := by cases out <;> rfl
    have receipts := record_receipts g p out (promoteOp i)
    by_cases own : p.id = promoteOp i
    · obtain ⟨body, kind⟩ := puts p pending own
      right
      refine ⟨body, by simp [stand, pending, own, ofIntent, kind], ?_⟩
      simp only [stand, cleared, receipts, own, ite_true, ofReceipt, kind]
      split
      · rename_i same _
        cases same
        exact .inl ⟨_, _, rfl⟩
      · exact .inr rfl
    · left
      have other : ¬promoteOp i = p.id := fun h => own h.symm
      simp [stand, cleared, receipts, other, pending, own]
  cases e with
  | «begin» id kind =>
    have quiet : g.pending = none := allowed.1
    by_cases own : id = promoteOp i
    · subst own
      obtain ⟨body, rfl⟩ := begins kind rfl
      right; left
      refine ⟨body, rfl, ?_, ?_⟩
      · simp [stand, quiet, allowed.2.1, ofReceipt]
      · simp [stand, Effect.apply, ofIntent]
    · left
      simp [stand, Effect.apply, quiet, own]
  | dispatch =>
    left
    obtain ⟨p, pending, _, _⟩ := allowed
    simp only [stand, Effect.apply, pending]
    split <;> simp_all [ofIntent]
  | land attempt =>
    left
    obtain ⟨f, flight, _⟩ := allowed
    simp only [stand, Effect.apply, flight, Effect.State.land]
    cases f.kind <;> rfl
  | drop attempt => exact .inl rfl
  | acknowledge =>
    obtain ⟨⟨p, pending⟩, _, out, landed⟩ := allowed
    have same : Effect.apply g .acknowledge = g.record p (some out) := by
      simp [Effect.apply, pending, landed]
    rw [same]
    rcases answer p (some out) pending with kept | moved
    · exact .inl kept
    · exact .inr (.inr (.inl moved))
  | replay id kind => exact .inl rfl
  | crash => exact .inl rfl
  | settle =>
    obtain ⟨p, pending, _⟩ := allowed
    have same : Effect.apply g .settle = g.record p (Effect.observe p g.object) := by
      simp [Effect.apply, pending]
    rw [same]
    rcases answer p _ pending with kept | moved
    · exact .inl kept
    · exact .inr (.inr (.inl moved))
  | advance elapsed => exact .inl rfl
  | finish id => exact .inl rfl
  | release id =>
    left
    obtain ⟨rc, receipt, _, _⟩ := allowed
    by_cases own : id = promoteOp i
    · subst own
      simp [stand, Effect.apply, receipt, Map.set, ofReceipt]
    · have other : ¬promoteOp i = id := fun h => own h.symm
      simp [stand, Effect.apply, receipt, Map.set, other]
  | retire id =>
    by_cases own : id = promoteOp i
    · exact .inr (.inr (.inr (by rw [own])))
    · left
      have other : ¬promoteOp i = id := fun h => own h.symm
      simp [stand, Effect.apply, Map.erase, other]
  | restoreSql done => exact .inl rfl

/-- A stored standing is read from a receipt that says so. -/
theorem stand_stored {body : Body} {incarnation upload : Nat}
    (stored : stand g i = .stored body incarnation upload) :
    ∃ rc, g.receipts (promoteOp i) = some rc ∧ rc.kind = .put body ∧
      rc.result = .stored incarnation upload := by
  have read : ofReceipt (g.receipts (promoteOp i)) = .stored body incarnation upload := by
    unfold stand at stored
    cases pending : g.pending with
    | none => simpa [pending] using stored
    | some p =>
      simp only [pending] at stored
      split at stored
      · unfold ofIntent at stored
        cases kind : p.kind <;> simp [kind] at stored
      · exact stored
  cases receipt : g.receipts (promoteOp i) with
  | none => simp [receipt, ofReceipt] at read
  | some rc =>
    refine ⟨rc, rfl, ?_⟩
    simp only [receipt, ofReceipt] at read
    split at read
    · rename_i kind result
      simp only [Stand.stored.injEq] at read
      obtain ⟨rfl, rfl, rfl⟩ := read
      exact ⟨kind, result⟩
    · cases read

/-- An absent standing has no receipt, and the pending intent, if any, is
not this promotion's PUT. -/
theorem stand_absent (absent : stand g i = .absent) :
    (∀ p, g.pending = some p → p.id = promoteOp i → ∃ reviewed, p.kind = .delete reviewed) ∧
      ((∀ p, g.pending = some p → p.id ≠ promoteOp i) → g.receipts (promoteOp i) = none) := by
  unfold stand at absent
  constructor
  · intro p pending own
    simp only [pending, own, ite_true] at absent
    unfold ofIntent at absent
    cases kind : p.kind with
    | put body => simp [kind] at absent
    | delete reviewed => exact ⟨reviewed, rfl⟩
  · intro others
    have read : ofReceipt (g.receipts (promoteOp i)) = .absent := by
      cases pending : g.pending with
      | none => simpa [pending] using absent
      | some p => simpa [pending, others p pending] using absent
    cases receipt : g.receipts (promoteOp i) with
    | none => rfl
    | some rc =>
      simp only [receipt, ofReceipt] at read
      split at read <;> cases read

/-! ## Released receipts -/

/-- A receipt that is released after a guard step was released before it, or
the step is its release, which needs the caller's record terminal. -/
theorem released_origin (allowed : Effect.Allowed cfg g e) {id : Effect.OpId}
    {rc : Effect.Receipt} (held : (Effect.apply g e).receipts id = some rc)
    (released : rc.released ≠ none) :
    (∃ was, g.receipts id = some was ∧ was.released ≠ none) ∨
      (e = .release id ∧ g.done id = true) := by
  cases e with
  | «begin» other kind => exact .inl ⟨rc, held, released⟩
  | dispatch =>
    obtain ⟨p, pending, _, _⟩ := allowed
    simp only [Effect.apply, pending] at held
    exact .inl ⟨rc, held, released⟩
  | land attempt =>
    obtain ⟨f, flying, _⟩ := allowed
    simp only [Effect.apply, flying] at held
    rw [(Effect.State.land_kept g attempt f).2.1] at held
    exact .inl ⟨rc, held, released⟩
  | drop attempt => exact .inl ⟨rc, held, released⟩
  | acknowledge =>
    obtain ⟨⟨p, pending⟩, _, out, landed⟩ := allowed
    simp only [Effect.apply, pending, landed] at held
    rw [record_receipts] at held
    split at held
    · cases held
      exact absurd rfl released
    · exact .inl ⟨rc, held, released⟩
  | replay other kind => exact .inl ⟨rc, held, released⟩
  | crash => exact .inl ⟨rc, held, released⟩
  | settle =>
    obtain ⟨p, pending, _⟩ := allowed
    simp only [Effect.apply, pending] at held
    rw [record_receipts] at held
    split at held
    · cases held
      exact absurd rfl released
    · exact .inl ⟨rc, held, released⟩
  | advance elapsed => exact .inl ⟨rc, held, released⟩
  | finish other => exact .inl ⟨rc, held, released⟩
  | release other =>
    obtain ⟨r, receipt, marked, _⟩ := allowed
    by_cases same : id = other
    · subst same
      exact .inr ⟨rfl, marked⟩
    · simp only [Effect.apply, receipt] at held
      rw [Map.set_other _ _ same] at held
      exact .inl ⟨rc, held, released⟩
  | retire other =>
    by_cases same : id = other
    · subst same
      simp [Effect.apply] at held
    · simp only [Effect.apply] at held
      rw [Map.erase_other _ same] at held
      exact .inl ⟨rc, held, released⟩
  | restoreSql done => exact .inl ⟨rc, held, released⟩

/-! ## The book's moves -/

/-- Every way a book changes. -/
inductive Moves : Book → Book → Prop where
  /-- It does not change. -/
  | same (a : Book) : Moves a a
  /-- A reservation opens it. -/
  | reserved : Moves .unopened .reserved
  /-- The promotion begins. -/
  | begun (a : Book) (body : Body) (early : a = .reserved ∨ a = .unopened) : Moves a (.pending body)
  /-- A pending promotion is answered as stored, for the same bytes. -/
  | stored (body : Body) (incarnation upload : Nat) :
    Moves (.pending body) (.stored body incarnation upload)
  /-- A pending promotion is answered as not performed. -/
  | refused (body : Body) : Moves (.pending body) .refused
  /-- A stored book is closed with the same bytes at the same incarnation. -/
  | closedStored (body : Body) (incarnation upload : Nat) :
    Moves (.stored body incarnation upload) (.closedCommitted body incarnation upload)
  /-- An open book with nothing recorded at the final key is closed as
  aborted. -/
  | closedAborted (a : Book) («open» : a.closed = false) (empty : a.final = none) :
    Moves a .closedAborted

/-- What the agreement between a row and a book needs of a later state: what
was recorded at the final key is still recorded, a closed book is unchanged,
an opened book is still opened, and a settled journal is still settled the
same way. -/
structure Later (s t : State) (k : Key) (i : SessId) : Prop where
  /-- What was recorded at the final key is still recorded. -/
  final : ∀ f, (book s k i).final = some f → (book t k i).final = some f
  /-- A closed book does not change. -/
  fixed : (book s k i).closed = true → book t k i = book s k i
  /-- An opened book stays opened. -/
  opened : book s k i ≠ .unopened → book t k i ≠ .unopened
  /-- A settled marker does not change. -/
  settled : ∀ c, s.settled k i = some c → t.settled k i = some c

/-- A move keeps what was recorded at the final key, leaves a closed book as
it is, and leaves an opened book opened. -/
theorem Moves.facts {a b : Book} (moves : Moves a b) :
    (∀ f, a.final = some f → b.final = some f) ∧ (a.closed = true → b = a) ∧
      (a ≠ .unopened → b ≠ .unopened) := by
  cases moves with
  | begun a body early => rcases early with rfl | rfl <;> simp [Book.final, Book.closed]
  | _ => simp_all [Book.final, Book.closed]

/-- A move keeps what the agreement needs. -/
theorem Moves.later {s t : State} {k : Key} {i : SessId}
    (moves : Moves (book s k i) (book t k i))
    (settled : ∀ c, s.settled k i = some c → t.settled k i = some c) : Later s t k i :=
  ⟨moves.facts.1, moves.facts.2.1, moves.facts.2.2, settled⟩

/-- Nothing changed is later. -/
theorem Later.refl (s : State) (k : Key) (i : SessId) : Later s s k i :=
  ⟨fun _ h => h, fun _ => rfl, fun h => h, fun _ h => h⟩

/-- Later is transitive. -/
theorem Later.trans {s t u : State} {k : Key} {i : SessId} (first : Later s t k i)
    (second : Later t u k i) : Later s u k i :=
  ⟨fun f h => second.final f (first.final f h),
    fun h => by
      have kept := first.fixed h
      rw [second.fixed (kept ▸ h), kept],
    fun h => second.opened (first.opened h), fun c h => second.settled c (first.settled c h)⟩

/-- A book that is done without some bytes is closed. -/
theorem Book.doneWithout_closed {a : Book} {body : Body} (done : a.doneWithout body = true) :
    a.closed = true := by
  cases a <;> simp_all [Book.doneWithout, Book.closed]

/-- A closed book that recorded bytes at the final key is `closedCommitted`
for them. -/
theorem Book.final_closed {a : Book} {body : Body} {incarnation upload : Nat}
    (closed : a.closed = true) (final : a.final = some (body, incarnation, upload)) :
    a = .closedCommitted body incarnation upload := by
  cases a <;> simp_all [Book.final, Book.closed]

/-- A book depends only on the closure record, the promotion's standing, and
whether the session holds the reservation. -/
theorem book_congr {s t : State} {k : Key} {i : SessId} (closed : t.closed k i = s.closed k i)
    (standing : stand (t.guard k) i = stand (s.guard k) i)
    (owner : t.owner k = some i ↔ s.owner k = some i) : book t k i = book s k i := by
  unfold book
  rw [closed, standing]
  cases s.closed k i with
  | some c => rfl
  | none =>
    cases stand (s.guard k) i with
    | absent => by_cases held : s.owner k = some i <;> simp [held, owner]
    | _ => rfl

/-- The open book a standing gives, given whether the session holds the
reservation. -/
def Stand.book (st : Stand) (held : Bool) : Book :=
  match st with
  | .pending body => .pending body
  | .stored body incarnation upload => .stored body incarnation upload
  | .refused => .refused
  | .absent => if held then .reserved else .unopened

/-- A book that is not closed is read from the promotion's standing. -/
theorem book_open {s : State} {k : Key} (shut : s.closed k i = none) :
    book s k i = (stand (s.guard k) i).book (decide (s.owner k = some i)) := by
  unfold book
  rw [shut]
  cases stand (s.guard k) i <;> simp [Stand.book]

/-- Under the closing rule, a guard step moves a session's book only by one
of the listed moves. `retired` is the rule: a released receipt of the
promotion belongs to a closed book. A database restore is such a step and
moves nothing. -/
theorem book_step {s t : State} {k : Key} (closed : t.closed k i = s.closed k i)
    (owner : t.owner k = s.owner k) (guard : t.guard k = Effect.apply (s.guard k) e)
    (allowed : Effect.Allowed cfg (s.guard k) e)
    (puts : ∀ p, (s.guard k).pending = some p → p.id = promoteOp i → ∃ body, p.kind = .put body)
    (begins : ∀ kind, e = .begin (promoteOp i) kind → ∃ body, kind = .put body)
    (retired : ∀ rc, (s.guard k).receipts (promoteOp i) = some rc → rc.released ≠ none →
      s.closed k i ≠ none) :
    Moves (book s k i) (book t k i) := by
  cases shut : s.closed k i with
  | some c =>
    have same : book t k i = book s k i := by simp [book, closed, shut]
    rw [same]
    exact .same _
  | none =>
    rw [book_open shut, book_open (closed.trans shut), guard, owner]
    rcases stand_step allowed puts begins with same | ⟨body, _, was, now⟩ |
        ⟨body, was, now⟩ | rfl
    · rw [same]
      exact .same _
    · rw [now, was]
      by_cases held : s.owner k = some i
      · simpa [Stand.book, held] using Moves.begun .reserved body (.inl rfl)
      · simpa [Stand.book, held] using Moves.begun .unopened body (.inr rfl)
    · rw [was]
      rcases now with ⟨incarnation, upload, now⟩ | now
      · rw [now]
        exact .stored body incarnation upload
      · rw [now]
        exact .refused body
    · obtain ⟨rc, receipt, at_, gone, _⟩ := allowed
      exact absurd shut (retired rc receipt (by simp [gone]))

end Hub.Upload.Whole
