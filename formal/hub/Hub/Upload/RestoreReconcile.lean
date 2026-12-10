import Hub.Upload.Restore

/-!
# Reconciling after a restore

`Hub.Upload.Restore` makes the guard's book the truth after a database
restore and proves the row can never contradict it. This module shows the
row can always be brought back into agreement, so no session and no
reservation is left stranded by a restore.

**The reconciler.** `next` is its program: the one step to take, chosen from
the row and the book alone.

* A pending intent is settled first.
* A book that says stored is followed: the row commits and is acknowledged.
  If the database has no row for those bytes, the book is closed as an
  orphan.
* A book that holds the key with no stored bytes is released once the row is
  absent or aborting; a live row is aborted or rolled back first.
* A closed book is followed by the row: commit if it closed with the row's
  bytes, otherwise abort.

`next_progress` shows the step is always allowed and lowers `rank`, and that
the program stops only at rest. So from every reachable state, whatever
restores it took to get there, the reconciler reaches rest within `rank`
steps (`reconcile_converges`): the reservation is released, and the row is
absent, or committed with its bytes at the final key, or aborted with its
bytes not there (`rest_agrees`).

**A forgotten session.** If the restore predates the admission, the row is
gone. `forgotten_released` shows the reservation can always be released with
the row still absent: no key stays reserved by a session the database no
longer knows.

**What backs each guard.** `guards` lists every condition that reads the
other store, with what keeps it true.

**The rule this replaces.** `Hub.Upload.Complete` releases the reservation
on the row's word alone (the row is on the abort side and no promotion is
pending). After a restore that is unsound: `rowOnly_release_strands_bytes`
is the run in which a committed session is restored to `verified`, aborted,
and released, and ends `aborted` with its bytes at the final key and the key
free for another writer. `restored_commit_adopted` is the same run under the
rules of `Hub.Upload.Restore`.

## Theorems

* `next_progress`: at rest the reconciler has nothing to do; otherwise its step
  is allowed and lowers the rank.
* `reconcile_from`, `reconcile_converges`: from every reachable state the reconciler reaches rest.
* `rest_agrees`: at rest a committed row and the book agree on the bytes, and an
  aborted row's bytes were never recorded.
* `forgotten_released`: a reservation held for a session the database has
  forgotten can be released, and the row stays absent.
* `guards_backed`: every guard is backed.
* `rowOnly_release_strands_bytes`: releasing on the row's word alone aborts a
  session whose bytes are at the final key.
* `restored_commit_adopted`: the same run under this module's rules ends committed again.
-/

namespace Hub.Upload.Restore

variable {s : State}

/-! ## Reconciliation -/

/-- At rest: the session does not hold the reservation, and the row is
absent or terminal. -/
def Rest (s : State) : Prop :=
  s.book.holds = false ∧ (s.row = none ∨ ∃ r, s.row = some r ∧ r.phase.terminal = true)

/-- The reconciler's step when the row is to be wound down on the abort
side. -/
def unwind (r : Row) (finish : Event) : Event :=
  match r.phase with
  | .admitted | .verified => .abort
  | .promoting => .rollback
  | _ => finish

/-- The reconciler's program: the one step to take, chosen from the row and
the book, or `none` at rest. A pending intent is settled first. A book that
says stored is followed: the row commits and is acknowledged, or, if the
database has no row for those bytes, the book is closed as an orphan. A book
that holds the key with no stored bytes is released once the row is absent
or aborting. A closed book is followed by the row. -/
def next (s : State) : Option Event :=
  match s.book, s.row with
  | .pending _, _ => some .fail
  | .stored _, none => some .orphan
  | .stored body, some r =>
    if r.body = body then (if r.phase = .committed then some .ack else some .commit)
    else some .orphan
  | .unopened, none => none
  | .unopened, some r => some (unwind r .release)
  | .reserved, none => some .release
  | .reserved, some r => if r.phase = .promoting then some (.promote r.body) else some (unwind r .release)
  | .refused, none => some .release
  | .refused, some r => some (unwind r .release)
  | .closedCommitted _, none => none
  | .closedCommitted body, some r =>
    if r.phase.terminal then none
    else if r.body = body then some .commit
    else some (unwind r .abortSettled)
  | .closedAborted, none => none
  | .closedAborted, some r => if r.phase.terminal then none else some (unwind r .abortSettled)

/-- How far a row is from terminal. -/
def Phase.rank : Phase → Nat
  | .admitted | .verified => 3
  | .promoting => 2
  | .aborting => 1
  | .committed | .aborted => 0

/-- How far a book is from closed. -/
def Book.rank : Book → Nat
  | .unopened => 5
  | .reserved => 4
  | .pending _ => 3
  | .stored _ | .refused => 2
  | .closedCommitted _ | .closedAborted => 0

/-- A bound on the reconciler's remaining steps. -/
def rank (s : State) : Nat :=
  4 * s.book.rank +
    match s.row with
    | some r => r.phase.rank
    | none => 0

/-- At rest the reconciler has nothing to do. Otherwise its step is allowed
and lowers the rank. -/
theorem next_progress (inv : Inv s) :
    (next s = none → Rest s) ∧
      ∀ e, next s = some e → Allowed s e ∧ rank (apply s e) < rank s := by
  have ok := inv.row
  obtain ⟨row, book, object, tokens, settled, snapshots⟩ := s
  cases row with
  | none =>
    cases book <;>
      simp [next, Rest, Allowed, conditions, apply, rank, Book.rank, Book.holds, Book.closed,
        Book.named, Book.isPending, Book.isStored, State.rowIs]
  | some r =>
    obtain ⟨phase, body⟩ := r
    simp only [Ok] at ok
    cases book with
    | stored other =>
      by_cases same : body = other
      · subst same
        cases phase <;>
          simp_all [next, Rest, Allowed, conditions, apply, rank, Book.rank, Book.final,
            Book.doneWithout, Book.isStored, State.rowIs, State.move, Phase.rank, Phase.terminal]
      · have flip : ¬other = body := fun h => same h.symm
        cases phase <;>
          simp_all [next, Rest, Allowed, conditions, apply, rank, Book.rank, Book.final,
            Book.doneWithout, Book.isStored, State.rowIs, State.move, Phase.rank, Phase.terminal]
    | closedCommitted other =>
      by_cases same : body = other
      · subst same
        cases phase <;>
          simp_all [next, Rest, Allowed, conditions, apply, rank, Book.rank, Book.holds,
            Book.final, Book.gaveUp, Book.doneWithout, State.rowIs, State.move, Phase.rank,
            Phase.terminal]
      · have flip : ¬other = body := fun h => same h.symm
        cases phase <;>
          simp_all [next, unwind, Rest, Allowed, conditions, apply, rank, Book.rank, Book.holds,
            Book.final, Book.gaveUp, Book.doneWithout, State.rowIs, State.move, Phase.rank,
            Phase.terminal]
    | _ =>
      cases phase <;>
        simp_all [next, unwind, Rest, Allowed, conditions, apply, rank, Book.rank, Book.holds,
          Book.closed, Book.named, Book.final, Book.gaveUp, Book.doneWithout, Book.isPending,
          State.rowIs, State.move, Phase.rank, Phase.terminal]

/-- From every state that satisfies the invariant, repeating the
reconciler's step reaches rest. -/
theorem reconcile_from (inv : Inv s) : CanReach Step Rest s := by
  generalize bound : rank s = n
  induction n using Nat.strongRecOn generalizing s with
  | _ n ih =>
    obtain ⟨rest, progress⟩ := next_progress inv
    cases chosen : next s with
    | none => exact .now (rest chosen)
    | some e =>
      obtain ⟨allowed, lower⟩ := progress e chosen
      exact .after ⟨e, allowed, rfl⟩ (ih _ (bound ▸ lower) (inv.step allowed) rfl)

/-- From every reachable state, whatever restores it took to get there, the
reconciler reaches rest. -/
theorem reconcile_converges (run : Star Step .init s) : CanReach Step Rest s :=
  reconcile_from (Inv.reach run)

/-- At rest the row and the book agree: a committed row's bytes are the ones
the book closed with, and an aborted row's bytes are not at the final key on
this session's account. -/
theorem rest_agrees (inv : Inv s) (rest : Rest s) {r : Row} (row : s.row = some r) :
    (r.phase = .committed → s.book = .closedCommitted r.body ∧ s.object = some r.body) ∧
      (r.phase = .aborted → s.object ≠ some r.body) := by
  refine ⟨?_, fun aborted => (aborted_agrees inv row aborted).2.2⟩
  intro committed
  obtain ⟨final, object⟩ := committed_agrees inv row committed
  refine ⟨?_, object⟩
  have free := rest.1
  cases book : s.book <;> simp_all [Book.final, Book.holds]

/-- A reservation held for a session the database has forgotten can always
be released, and the row stays absent: no key stays reserved by a session
that a restore removed. -/
theorem forgotten_released (forgotten : s.row = none) :
    CanReach Step (fun t => t.book.holds = false ∧ t.row = none) s := by
  obtain ⟨row, book, object, tokens, settled, snapshots⟩ := s
  cases forgotten
  have one : ∀ (a : State) (e : Event), Allowed a e → Star Step a (apply a e) :=
    fun a e allowed => .single ⟨e, allowed, rfl⟩
  cases book with
  | unopened => exact .now ⟨rfl, rfl⟩
  | closedCommitted body => exact .now ⟨rfl, rfl⟩
  | closedAborted => exact .now ⟨rfl, rfl⟩
  | reserved => exact ⟨_, one _ .release (by simp [Allowed, conditions, Book.closed, Book.named, Book.holds]), rfl, rfl⟩
  | refused => exact ⟨_, one _ .release (by simp [Allowed, conditions, Book.closed, Book.named, Book.holds]), rfl, rfl⟩
  | stored body =>
    exact ⟨_, one _ .orphan (by simp [Allowed, conditions, Book.isStored]), rfl, rfl⟩
  | pending body =>
    refine ⟨_, (one _ .fail (by simp [Allowed, conditions, Book.isPending])).trans
      (one _ .release (by simp [Allowed, conditions, apply, Book.closed, Book.named, Book.holds])),
      rfl, rfl⟩

/-! ## What backs each guard -/

open Hub.Sql in
/-- One declaration per condition that reads the other store. -/
def guards : List GuardDecl :=
  [ ⟨"commit", "the book recorded the row's bytes at the final key", .stableFact,
      "guard book: stored and closedCommitted are never left for another body"⟩,
    ⟨"rollback", "the book shows the promotion will never be performed", .stableFact,
      "guard book: refused, closedAborted, and a recorded other body are never undone"⟩,
    ⟨"abortSettled", "the book is closed without the row's bytes", .stableFact,
      "guard book: a closed book is never reopened"⟩,
    ⟨"release", "the book holds no recorded token", .compareAndSwap,
      "guard storage: the book, written in the same turn"⟩,
    ⟨"release", "the row is aborting, or there is no row", .stableFact,
      "a release for a row that has since moved closes the book; the row then follows the book"⟩,
    ⟨"ack", "the row is committed for the stored body", .stableFact,
      "the book closes as committed either way; a restored row is adopted by commit"⟩,
    ⟨"orphan", "no row admits the stored body", .stableFact,
      "the book closes as committed either way; a later row for the body is adopted by commit"⟩,
    ⟨"markSettled", "the book is closed", .stableFact, "guard book: a closed book is never reopened"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by decide

/-! ## Releasing on the row's word alone -/

/-- The release of `Hub.Upload.Complete`: accepted when the row is aborting
and no promotion is pending, whatever the book recorded. -/
def rowOnlyRelease (s : State) : Option State :=
  if s.rowIs (fun r => decide (r.phase = .aborting)) && !s.book.isPending then
    some { s with book := .closedAborted }
  else none

/-- A session commits. A backup taken while it was `verified` is restored,
and the client aborts. -/
def restoredAbort : List Event :=
  [.admit 7, .verify, .snapshot, .reserve, .permit, .promote 7, .land, .commit, .restore 0,
   .abort]

/-- Releasing on the row's word alone is unsound after a restore. The
committed session is restored to `verified` and aborted; the row-only
release is accepted although the book says stored; and the session ends
`aborted` with its bytes at the final key and the key free for another
writer. -/
theorem rowOnly_release_strands_bytes :
    ∃ released, rowOnlyRelease (run .init restoredAbort).2 = some released ∧
      Allowed released .abortSettled ∧
      (apply released .abortSettled).row = some ⟨.aborted, 7⟩ ∧
      (apply released .abortSettled).object = some 7 ∧
      (apply released .abortSettled).book.holds = false := by
  refine ⟨_, rfl, ?_, rfl, rfl, rfl⟩
  decide

/-- Under this module's rules the same run cannot release or finish the
abort, and the reconciler's next steps commit the row again and acknowledge
it. -/
theorem restored_commit_adopted :
    (run .init (restoredAbort ++ [.release, .abortSettled, .commit, .ack])).1 =
        List.replicate 10 none ++ [some .promotionRecorded, some .guardDisagrees, none, none] ∧
      (run .init (restoredAbort ++ [.release, .abortSettled, .commit, .ack])).2.row =
        some ⟨.committed, 7⟩ ∧
      (run .init (restoredAbort ++ [.release, .abortSettled, .commit, .ack])).2.book =
        .closedCommitted 7 := by
  decide

end Hub.Upload.Restore
