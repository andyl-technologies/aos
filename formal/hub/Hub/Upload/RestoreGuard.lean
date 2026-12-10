import Hub.Upload.RestoreReconcile
import Hub.Upload.TokenLiveness

/-!
# The restore model's book, read from the real guard

`Hub.Upload.Restore` gives each session a book at the guard: unopened,
reserved, pending, stored, refused, or closed. This module defines that book
as a function of the state `Hub.Effect` really has (its pending intent and
its receipts), plus the two things the upload protocol adds at the guard
(who holds the reservation, and how each session's book was closed), and
proves that every step of `Hub.Effect`, its database restore included, moves
the book only as a step of `Hub.Upload.Restore` moves it.

**The standing of a promotion** is read from the guard alone: pending for
some bytes, answered as stored, answered otherwise, or nothing
(`standing`). `standing_step` classifies every guard step: the standing is
unchanged; or it goes from nothing to pending by the promotion's own
`begin`; or it goes from pending to stored or refused for the same bytes, by
`acknowledge` or `settle`; or the receipt is retired. A database restore
(`restoreSql`) never changes it (`standing_restore`).

**The book** is the closure record if the book is closed, otherwise the
standing, otherwise whether the session holds the reservation (`bookOf`).

**A rule the restore forces.** `Hub.Upload.Complete` lets the guard mark a
promotion's caller record terminal once the session row is terminal. A
receipt is retired some time after that. With restores this loses the
truth: the row commits, the record is marked, the receipt is released, the
database is restored to before the commit, and the receipt is retired; the
guard now has no trace of bytes it stored, while the book is still open
(`early_finish_forgets`). The rule here is that the guard marks a
promotion's record terminal only after it has closed the session's book, a
fact of its own store, and that a restore brings back only marks that were
once made (`Tidy`). Under it the book never moves backwards
(`book_step`): a retired receipt belongs to a closed book, and a closed book
is read from its closure record.

This is the correspondence between the single-session model and the guard
of `Hub.Effect`. It is proved for the guard's steps. The session row's own
steps and the steps that open and close the book are those of
`Hub.Upload.Restore`; a protocol with many sessions whose every step is
proved to project onto it is not built here.

## Theorems

* `standing_restore`: a database restore does not change a promotion's standing.
* `standing_step`: every guard step leaves the standing, begins it, answers it
  for the same bytes, or retires the receipt.
* `Tidy.step`: marking a record terminal only for a closed book keeps every
  terminal mark inside a closed book.
* `book_step`: under that rule no guard step moves the book except from open to
  pending by the promotion's `begin`, and from pending to stored or refused for
  the same bytes.
* `book_promote`, `book_land`, `book_fail`: those three moves are the book's
  moves under `promote`, `land`, and `fail` of `Hub.Upload.Restore`.
* `early_finish_forgets`: marking the record terminal on the row's word lets a
  stored promotion vanish from the guard.
-/

namespace Hub.Upload.RestoreGuard

open Hub.Store (Body)
open Hub.Upload.Restore (Book)

variable {cfg : Effect.Timing} {g : Effect.State} {e : Effect.Event} {i : SessId}

/-! ## The standing of a promotion at the guard -/

/-- What the guard knows of one session's promotion. -/
inductive Standing where
  /-- No intent and no receipt. -/
  | absent
  /-- The intent is pending, for these bytes. -/
  | pending (body : Body)
  /-- The receipt says these bytes were stored. -/
  | stored (body : Body)
  /-- The receipt says the promotion did not take effect. -/
  | refused
  deriving DecidableEq, Repr

/-- The standing a receipt gives. -/
def ofReceipt : Option Effect.Receipt → Standing
  | none => .absent
  | some rc =>
    match rc.kind, rc.result with
    | .put body, .stored _ _ => .stored body
    | _, _ => .refused

/-- The standing a pending intent gives, if it is a PUT. -/
def ofIntent (p : Effect.Intent) : Standing :=
  match p.kind with
  | .put body => .pending body
  | .delete _ => .absent

/-- The standing of session `i`'s promotion, read from the guard. -/
def standing (g : Effect.State) (i : SessId) : Standing :=
  match g.pending with
  | some p => if p.id = promoteOp i then ofIntent p else ofReceipt (g.receipts (promoteOp i))
  | none => ofReceipt (g.receipts (promoteOp i))

/-- A database restore does not change a promotion's standing. -/
theorem standing_restore (g : Effect.State) (done : Effect.OpId → Bool) (i : SessId) :
    standing (Effect.apply g (.restoreSql done)) i = standing g i :=
  rfl

/-- Every guard step does one of four things to a promotion's standing:
nothing; begins it, by the promotion's own `begin`; answers a pending
promotion as stored or refused for the same bytes; or retires its receipt.
A promotion is a PUT, which the hypotheses say of the pending intent and of
the step. -/
theorem standing_step (allowed : Effect.Allowed cfg g e)
    (puts : ∀ p, g.pending = some p → p.id = promoteOp i → ∃ body, p.kind = .put body)
    (begins : ∀ kind, e = .begin (promoteOp i) kind → ∃ body, kind = .put body) :
    standing (Effect.apply g e) i = standing g i ∨
      (∃ body, e = .begin (promoteOp i) (.put body) ∧ standing g i = .absent ∧
        standing (Effect.apply g e) i = .pending body) ∨
      (∃ body, standing g i = .pending body ∧
        (standing (Effect.apply g e) i = .stored body ∨
          standing (Effect.apply g e) i = .refused)) ∨
      e = .retire (promoteOp i) := by
  have answer : ∀ p out, g.pending = some p →
      standing (g.record p out) i = standing g i ∨
        ∃ body, standing g i = .pending body ∧
          (standing (g.record p out) i = .stored body ∨
            standing (g.record p out) i = .refused) := by
    intro p out pending
    have cleared : (g.record p out).pending = none := by cases out <;> rfl
    have receipts := record_receipts g p out (promoteOp i)
    by_cases own : p.id = promoteOp i
    · obtain ⟨body, kind⟩ := puts p pending own
      right
      refine ⟨body, by simp [standing, pending, own, ofIntent, kind], ?_⟩
      simp only [standing, cleared, receipts, own, ite_true, ofReceipt, kind]
      split
      · rename_i same _
        cases same
        exact .inl rfl
      · exact .inr rfl
    · left
      have other : ¬promoteOp i = p.id := fun h => own h.symm
      simp [standing, cleared, receipts, other, pending, own]
  cases e with
  | «begin» id kind =>
    have quiet : g.pending = none := allowed.1
    by_cases own : id = promoteOp i
    · subst own
      obtain ⟨body, rfl⟩ := begins kind rfl
      right; left
      refine ⟨body, rfl, ?_, ?_⟩
      · simp [standing, quiet, allowed.2.1, ofReceipt]
      · simp [standing, Effect.apply, ofIntent]
    · left
      simp [standing, Effect.apply, quiet, own]
  | dispatch =>
    left
    obtain ⟨p, pending, _, _⟩ := allowed
    simp only [standing, Effect.apply, pending]
    split <;> simp_all [ofIntent]
  | land attempt =>
    left
    obtain ⟨f, flight, _⟩ := allowed
    simp only [standing, Effect.apply, flight, Effect.State.land]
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
      simp [standing, Effect.apply, receipt, Map.set, ofReceipt]
    · have other : ¬promoteOp i = id := fun h => own h.symm
      simp [standing, Effect.apply, receipt, Map.set, other]
  | retire id =>
    by_cases own : id = promoteOp i
    · exact .inr (.inr (.inr (by rw [own])))
    · left
      have other : ¬promoteOp i = id := fun h => own h.symm
      simp [standing, Effect.apply, Map.erase, other]
  | restoreSql done => exact .inl rfl

/-! ## The book -/

/-- What the upload protocol keeps at the guard beside `Hub.Effect`'s own
state. -/
structure Desk where
  /-- The guard of the final key. -/
  guard : Effect.State
  /-- The session holding the reservation. -/
  owner : Option SessId
  /-- How each session's book was closed: not yet; committed with these
  bytes; or aborted. -/
  closed : SessId → Option (Option Body)

/-- The book of session `i`: its closure record, else its promotion's
standing, else whether it holds the reservation. `code` names bytes by a
number, as `Hub.Upload.Restore` does. -/
def bookOf (code : Body → Nat) (d : Desk) (i : SessId) : Book :=
  match d.closed i with
  | some (some body) => .closedCommitted (code body)
  | some none => .closedAborted
  | none =>
    match standing d.guard i with
    | .pending body => .pending (code body)
    | .stored body => .stored (code body)
    | .refused => .refused
    | .absent => if d.owner = some i then .reserved else .unopened

/-- The rule a restore forces: a promotion's caller record is terminal only
if the session's book is closed. -/
def Tidy (d : Desk) : Prop :=
  ∀ i : SessId, d.guard.done (promoteOp i) = true → d.closed i ≠ none

/-- The guard's side of a step under that rule: `finish` of a promotion needs
the book closed, and a restore brings back only marks inside closed books. -/
def Side (d : Desk) : Effect.Event → Prop
  | .finish id => ∀ i : SessId, id = promoteOp i → d.closed i ≠ none
  | .restoreSql done => ∀ i : SessId, done (promoteOp i) = true → d.closed i ≠ none
  | _ => True

/-- A guard step under the rule keeps every terminal mark inside a closed
book. -/
theorem Tidy.step {d : Desk} (tidy : Tidy d) (side : Side d e)
    (allowed : Effect.Allowed cfg d.guard e) : Tidy { d with guard := Effect.apply d.guard e } := by
  intro j marked
  have after : (Effect.apply d.guard e).done (promoteOp j) = true := marked
  cases quiet : writesDone e with
  | false =>
    rw [done_kept quiet allowed] at after
    exact tidy j after
  | true =>
    cases e with
    | finish id =>
      rcases finish_done d.guard id _ after with same | before
      · exact side j same.symm
      · exact tidy j before
    | restoreSql done => exact side j after
    | _ => cases quiet

/-- Under the rule, a guard step moves a session's book only forwards: not at
all; from open with no promotion to pending, by the promotion's `begin`; or
from pending to stored or refused for the same bytes. A database restore and
the retirement of a receipt leave it where it is. -/
theorem book_step (code : Body → Nat) {d : Desk} (tidy : Tidy d)
    (released : Token.Released d.guard)
    (allowed : Effect.Allowed cfg d.guard e)
    (puts : ∀ p, d.guard.pending = some p → p.id = promoteOp i → ∃ body, p.kind = .put body)
    (begins : ∀ kind, e = .begin (promoteOp i) kind → ∃ body, kind = .put body) :
    let after : Desk := { d with guard := Effect.apply d.guard e }
    bookOf code after i = bookOf code d i ∨
      (∃ body, e = .begin (promoteOp i) (.put body) ∧
        (bookOf code d i = .reserved ∨ bookOf code d i = .unopened) ∧
        bookOf code after i = .pending (code body)) ∨
      (∃ body, bookOf code d i = .pending (code body) ∧
        (bookOf code after i = .stored (code body) ∨ bookOf code after i = .refused)) := by
  intro after
  cases closed : d.closed i with
  | some how => exact .inl (by cases how <;> simp [bookOf, after, closed])
  | none =>
    rcases standing_step allowed puts begins with same | ⟨body, rfl, was, now⟩ |
        ⟨body, was, now⟩ | rfl
    · exact .inl (by simp [bookOf, after, closed, same])
    · right; left
      refine ⟨body, rfl, ?_, by simp [bookOf, after, closed, now]⟩
      by_cases owner : d.owner = some i <;> simp [bookOf, closed, was, owner]
    · right; right
      refine ⟨body, by simp [bookOf, closed, was], ?_⟩
      rcases now with now | now
      · exact .inl (by simp [bookOf, after, closed, now])
      · exact .inr (by simp [bookOf, after, closed, now])
    · obtain ⟨rc, receipt, at_, gone, _⟩ := allowed
      have marked := released (promoteOp i) rc receipt (by simp [gone])
      exact absurd closed (tidy i marked)

/-! ## The moves are those of the restore model -/

/-- Beginning a promotion is the book's move under `promote`. -/
theorem book_promote (r : Restore.State) (body : Nat) :
    (Restore.apply r (.promote body)).book = .pending body :=
  rfl

/-- A promotion answered as stored is the book's move under `land`. -/
theorem book_land (r : Restore.State) {body : Nat} (pending : r.book = .pending body) :
    (Restore.apply r .land).book = .stored body := by
  simp [Restore.apply, pending]

/-- A promotion answered otherwise is the book's move under `fail`. -/
theorem book_fail (r : Restore.State) : (Restore.apply r .fail).book = .refused :=
  rfl

/-! ## The rule it replaces -/

/-- The bytes of the counterexample. -/
def bytes : Body := ⟨7, 100⟩

/-- Session 1's promotion stores its bytes and is answered; its record is
marked terminal, as `Hub.Upload.Complete` allows once the row is committed;
the receipt is released and, after the delay, retired. A database restore to
before the commit changes none of this. -/
def earlyFinish : List Effect.Event :=
  [.begin (promoteOp 1) (.put bytes), .dispatch, .land 0, .acknowledge, .finish (promoteOp 1),
   .release (promoteOp 1), .restoreSql (fun _ => false), .advance 1000000,
   .retire (promoteOp 1)]

/-- Marking the record terminal on the row's word lets a stored promotion
vanish from the guard: after the run the final key holds the bytes, and the
guard has no intent, no receipt, and no terminal mark for the promotion that
put them there. -/
theorem early_finish_forgets :
    let g := earlyFinish.foldl Effect.apply .init
    g.object.map (fun o => (o.digest, o.size)) = some (7, 100) ∧ standing g 1 = .absent ∧
      g.done (promoteOp 1) = false := by
  decide

end Hub.Upload.RestoreGuard
