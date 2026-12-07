import Hub.Upload.WholeInvariant

/-!
# What the whole protocol guarantees, restores included

The headline theorems of direct uploads, stated over `Hub.Upload.Whole`:
any number of sessions on any number of final keys, with the staging
lifecycle, the promotion token, the slot pool, and any number of database
restores. Each is a consequence of `Hub.Upload.WholeInvariant.Inv`.

**No finalized session without its object.** A committed row names an
incarnation and upload version of the final key at which its admitted bytes
hold, and the guard's book records the same (`committed_has_object`). The
same is true of a committed row in any backup, so of any row a restore can
bring back (`backup_committed_has_object`).

**No object without a committing session or a record.** Whatever a
promotion stored at a final key is in the guard's book, with the bytes
holding at the incarnation recorded. For each such book the database has a
row for exactly those bytes that is not aborted, or the closure record says
the object belongs to no session, or the step that records so is allowed
(`stored_accounted`).

**One writer per key.** A request that can still take effect at a final key
belongs to the guard's pending intent; that intent is a legacy operation
begun while the key was not reserved, or the promotion of the session that
holds the reservation, for the bytes of a signed token the guard recorded
(`one_writer`). At most one session per key has an open book that holds the
reservation (`holder_unique`).

**Slots.** Free slots plus rows holding a slot is the pool's size
(`slots_conserved`); a terminal row holds none (`terminal_slot_released`);
a row transition never takes a slot, and returns one exactly when the row
gives it up (`slot_returned_once`).

**Staging.** An aborted row's journal is settled; a settled journal's
staging upload has its create settled and is gone or on record as a leak
(`aborted_staging_accounted`, `settled_staging_accounted`).

**The row cannot contradict the guard.** A row whose bytes the book records
at the final key cannot roll back, release, or finish an abort
(`stored_refuses_abort`); a row whose book gave up cannot commit or be
adopted (`gaveUp_refuses_commit`). The journal's settled marker says
committed exactly when the book does (`journal_follows_guard`). A restore
changes the tables and the callers' marks and nothing else
(`restore_keeps_guards`).

## The rules a restore forces

Three runs, each accepted when one rule is replaced by what it superseded,
and each refused under the protocol's rules:

* `early_finish_forgets`: marking a promotion's record terminal on the row's
  word. After a restore the receipt is retired while the book is open, and
  the guard has no trace of bytes it stored: the row can never commit and
  the token cannot be presented again.
* `row_release_strands_bytes`: releasing the reservation on the row's word.
  A restored row aborts a session whose bytes are at the final key.
* `forgeable_promotes_unsigned`: a signature scheme that verifies anything.
  A token nobody signed puts bytes at the final key of a session that was
  never verified.

## Theorems

* `committed_has_object`, `backup_committed_has_object`: a committed row, live
  or in a backup, has its bytes at the final key.
* `stored_accounted`: a stored promotion has a row that can commit it, an orphan
  record, or the step that makes one.
* `book_holds_owner`, `holder_unique`: the session whose open book holds the
  reservation is the owner, and there is one.
* `one_writer`: a request that can land belongs to a legacy operation on an
  unreserved key or to the owner's token.
* `slots_conserved`, `free_bounded`, `terminal_slot_released`,
  `slot_returned_once`: the pool's accounting.
* `settled_staging_accounted`, `aborted_staging_accounted`: staging is gone or
  recorded as a leak once the journal is settled, which an aborted row's is.
* `stored_refuses_abort`, `gaveUp_refuses_commit`: the row cannot contradict the book.
* `journal_follows_guard`: the settled marker follows the closed book.
* `restore_keeps_guards`: a restore changes no book, journal, staging upload, or token.
* `early_finish_forgets`, `strict_keeps_stored`: the old finishing rule loses a
  stored promotion; the closing rule refuses the step.
* `row_release_strands_bytes`, `strict_refuses_row_release`: the old release
  rule strands bytes; the book's rule refuses the step and the row adopts the
  commit.
* `forgeable_promotes_unsigned`, `unforgeable_refuses_unsigned`: a forgeable
  scheme promotes an unsigned token; an unforgeable one refuses it.
-/

namespace Hub.Upload.Whole

open Hub.Store (Body)
open Hub.Upload.Token (Token)

variable {su : Setup} {s : State} {k : Key} {i : SessId}

/-! ## No finalized session without its object -/

/-- A committed row names an incarnation and upload version of the final key
at which its admitted bytes hold, and the book records the same. -/
theorem committed_has_object (inv : Inv su s) {r : Row} (row : s.sql.rows k i = some r)
    (committed : r.phase = .committed) :
    ∃ incarnation upload, r.final = some (incarnation, upload) ∧
      (book s k i).final = some (r.declared, incarnation, upload) ∧
      Holds (s.guard k) incarnation upload r.declared := by
  have ok := inv.agree.rows k i
  rw [row] at ok
  obtain ⟨incarnation, upload, final, recorded⟩ := ok.2.2.1 committed
  exact ⟨incarnation, upload, final, recorded, inv.core.final_holds recorded⟩

/-- The same of a committed row in any backup: whatever a restore brings
back, its bytes are at the final key now. -/
theorem backup_committed_has_object (inv : Inv su s) {x : Snap} (member : x ∈ s.snaps) {r : Row}
    (row : x.tables.rows k i = some r) (committed : r.phase = .committed) :
    ∃ incarnation upload, r.final = some (incarnation, upload) ∧
      Holds (s.guard k) incarnation upload r.declared := by
  have ok := inv.agree.snaps x member k i
  rw [row] at ok
  obtain ⟨incarnation, upload, final, recorded⟩ := ok.2.2.1 committed
  exact ⟨incarnation, upload, final, inv.core.final_holds recorded⟩

/-! ## No object without a committing session or a record -/

/-- Whatever a promotion stored is in the book with its bytes holding, and
the database has a row for exactly those bytes that is not aborted, or the
closure record says the object belongs to no session, or the step that
records so is allowed. -/
theorem stored_accounted (inv : Inv su s) {body : Body} {incarnation upload : Nat}
    (final : (book s k i).final = some (body, incarnation, upload)) :
    Holds (s.guard k) incarnation upload body ∧
      ((∃ r, s.sql.rows k i = some r ∧ r.declared = body ∧ r.phase ≠ .aborted) ∨
        (∃ b inc up, s.closed k i = some (.orphan b inc up)) ∨ Allowed su s (.orphan k i)) := by
  refine ⟨inv.core.final_holds final, ?_⟩
  have named : (book s k i).named = some body := by
    cases known : book s k i <;> simp_all [Book.final, Book.named]
  by_cases recorded : ∃ b inc up, s.closed k i = some (.orphan b inc up)
  · exact .inr (.inl recorded)
  have plain : ((s.closed k i).map Closure.isOrphan).getD false = false := by
    cases shut : s.closed k i with
    | none => rfl
    | some c =>
      cases c with
      | orphan b inc up => exact absurd ⟨b, inc, up, shut⟩ recorded
      | _ => rfl
  cases row : s.sql.rows k i with
  | none =>
    refine .inr (.inr ⟨?_, trivial, fun _ h => nomatch h⟩)
    simp [pre, final, plain, row]
  | some r =>
    by_cases same : r.declared = body
    · refine .inl ⟨r, rfl, same, ?_⟩
      intro aborted
      have ok := inv.agree.rows k i
      rw [row] at ok
      have done := (ok.2.2.2 aborted).1
      cases known : book s k i <;> simp_all [Book.doneWithout, Book.final]
    · refine .inr (.inr ⟨?_, trivial, fun _ h => nomatch h⟩)
      have differs : ¬body = r.declared := fun h => same h.symm
      simp [pre, final, plain, row, State.rowIs, named, differs]

/-! ## One writer per key -/

/-- The session whose open book holds the reservation is the key's owner. -/
theorem book_holds_owner (inv : Inv su s) (holds : (book s k i).holds = true) :
    s.owner k = some i := by
  cases shut : s.closed k i with
  | some c =>
    simp only [book, shut] at holds
    cases c <;> simp [Closure.book, Book.holds] at holds
  | none =>
    rw [book_open shut] at holds
    cases standing : stand (s.guard k) i with
    | absent =>
      by_cases held : s.owner k = some i
      · exact held
      · simp [standing, Stand.book, held, Book.holds] at holds
    | pending b => exact inv.tokens.holder k i (by simp [standing]) shut
    | stored b inc up => exact inv.tokens.holder k i (by simp [standing]) shut
    | refused => exact inv.tokens.holder k i (by simp [standing]) shut

/-- At most one session per key has an open book that holds the
reservation. -/
theorem holder_unique (inv : Inv su s) {j : SessId} (first : (book s k i).holds = true)
    (second : (book s k j).holds = true) : i = j := by
  have a := book_holds_owner inv first
  have b := book_holds_owner inv second
  rw [a] at b
  exact Option.some.inj b

/-- A request that can still take effect at a final key belongs to the
guard's pending intent. That intent is a legacy operation begun while the
key was not reserved, or the promotion of the session that holds the
reservation, a PUT of the bytes of a signed token the guard recorded for
that session and key. No client capability is among them. -/
theorem one_writer (inv : Inv su s) {attempt : Nat}
    (lands : Effect.Allowed su.cfg.guard (s.guard k) (.land attempt)) :
    ∃ p, (s.guard k).pending = some p ∧ p.attempt = attempt ∧
      ((p.id % 2 = 1 ∧ s.owner k = none) ∨
        ∃ j tok, p.id = promoteOp j ∧ s.owner k = some j ∧ s.recorded k j = some tok ∧
          tok ∈ s.issued ∧ tok.session = j ∧ tok.key = k ∧ p.kind = .put tok.body) := by
  obtain ⟨f, flying, alive⟩ := lands
  obtain ⟨p, pending, mine, _⟩ := (inv.core.eff k).liveFlight attempt f flying alive
  refine ⟨p, pending, mine, ?_⟩
  by_cases parity : p.id % 2 = 1
  · exact .inl ⟨parity, inv.tokens.pendingLegacy k p pending parity⟩
  · right
    have promotion : p.id = promoteOp (p.id / 2) := by
      have even : p.id % 2 = 0 := by
        rcases Nat.mod_two_eq_zero_or_one p.id with zero | one
        · exact zero
        · exact absurd one parity
      exact (Nat.mul_div_cancel' (Nat.dvd_of_mod_eq_zero even)).symm
    obtain ⟨held, tok, recorded, kind⟩ := inv.tokens.pendingOwn k _ p pending promotion
    obtain ⟨signed, session, key⟩ := inv.tokens.signed k _ tok recorded
    exact ⟨p.id / 2, tok, promotion, held, recorded, signed, session, key, kind⟩

/-! ## Slots -/

/-- Free slots plus rows holding a slot is the size of the pool. -/
theorem slots_conserved (inv : Inv su s) : s.sql.free + s.sql.held = su.slots :=
  inv.pool.live.conserve

/-- The pool never holds more free slots than it has. With `admit` refused
at zero, the count is never driven below zero either. -/
theorem free_bounded (inv : Inv su s) : s.sql.free ≤ su.slots := by
  have total := slots_conserved inv
  omega

/-- A terminal row holds no slot, and its quota is settled. -/
theorem terminal_slot_released (inv : Inv su s) {r : Row} (row : s.sql.rows k i = some r)
    (terminal : r.phase.terminal = true) : r.slot = false ∧ r.quota ≠ .reserved := by
  have ok := inv.agree.rows k i
  rw [row] at ok
  cases phase : r.phase <;> simp [phase, Phase.terminal] at terminal
  · obtain ⟨quota, slot, _⟩ := Row.wf_committed ok.1 phase
    exact ⟨slot, by simp [quota]⟩
  · obtain ⟨quota, slot, _⟩ := Row.wf_aborted ok.1 phase
    exact ⟨slot, by simp [quota]⟩

/-- A row transition returns a slot to the pool exactly when the row gives
its slot up, and a row that gave it up never holds one again. -/
theorem slot_returned_once {r : Row} (row : s.sql.rows k i = some r) (op : Op) :
    (apply su s (.sql k i op)).sql.free =
        s.sql.free + (if r.slot = true ∧ (r.after su.cfg.tm op).slot = false then 1 else 0) ∧
      (r.slot = false → (r.after su.cfg.tm op).slot = false) := by
  refine ⟨?_, ?_⟩
  · simp only [apply, row, Tables.put, returned]
    cases r.slot <;> cases (r.after su.cfg.tm op).slot <;> rfl
  · intro released
    cases held : (r.after su.cfg.tm op).slot with
    | false => rfl
    | true =>
      rw [after_slot su.cfg.tm r op held] at released
      cases released

/-! ## Staging -/

/-- Once a journal is settled, its staging upload's create is settled and
the upload is gone or on record as a leak. -/
theorem settled_staging_accounted (inv : Inv su s) (settled : (s.settled k i).isSome = true) :
    (s.life k i).phase = .ended ∧ (s.life k i).create ≠ .pending ∧
      ((s.life k i).leak.isSome = true ∨ Lifecycle.gone (s.life k i).stage = true) := by
  cases marker : s.settled k i with
  | none => simp [marker] at settled
  | some c =>
    have over := (inv.agree.journal k i c marker).2.2
    have accounted := (inv.agree.staged k i).ended over
    exact ⟨over, accounted.1, accounted.2⟩

/-- An aborted row's book is closed, it does not hold the reservation, its
journal is settled, and its staging upload is gone or on record as a
leak. -/
theorem aborted_staging_accounted (inv : Inv su s) {r : Row} (row : s.sql.rows k i = some r)
    (aborted : r.phase = .aborted) :
    (book s k i).closed = true ∧ s.owner k ≠ some i ∧ (s.life k i).phase = .ended ∧
      ((s.life k i).leak.isSome = true ∨ Lifecycle.gone (s.life k i).stage = true) := by
  have ok := inv.agree.rows k i
  rw [row] at ok
  obtain ⟨done, settled⟩ := ok.2.2.2 aborted
  have closed := Book.doneWithout_closed done
  have staged := settled_staging_accounted inv settled
  refine ⟨closed, ?_, staged.1, staged.2.2⟩
  intro held
  have shut := inv.core.owned k i held
  rw [book_open shut] at closed
  cases standing : stand (s.guard k) i <;>
    simp [standing, Stand.book, Book.closed, held] at closed

/-! ## The row cannot contradict the guard -/

/-- A row whose bytes the book records at the final key cannot roll back,
cannot have its reservation released, and cannot finish an abort, whatever
phase a restore left it in. -/
theorem stored_refuses_abort (valid : su.Valid) {r : Row} (row : s.sql.rows k i = some r)
    {incarnation upload : Nat}
    (final : (book s k i).final = some (r.declared, incarnation, upload)) :
    (∀ expected, ¬Allowed su s (.sql k i (.rollback expected))) ∧
      (∀ expected, ¬Allowed su s (.sql k i (.abortSettled expected))) ∧
      ¬Allowed su s (.release k i) := by
  refine ⟨?_, ?_, ?_⟩
  · intro expected allowed
    have found := allowed.2.2
    simp [post, State.rowIs, row, evidence] at found
    cases known : book s k i <;> simp_all [Book.final, Book.gaveUp]
  · intro expected allowed
    have found := allowed.2.2
    simp [post, State.rowIs, row, evidence] at found
    cases known : book s k i <;> simp_all [Book.final, Book.doneWithout]
  · intro allowed
    obtain ⟨_, unnamed, _⟩ := strict_release valid.strict (k := k) (i := i) allowed.1
    cases known : book s k i <;> simp_all [Book.final, Book.named]

/-- A row whose book shows the promotion will never be performed for its
bytes cannot commit and cannot be adopted. -/
theorem gaveUp_refuses_commit {r : Row} (row : s.sql.rows k i = some r)
    (gaveUp : (book s k i).gaveUp r.declared = true) (incarnation upload : Nat) :
    (∀ expected, ¬Allowed su s (.sql k i (.commit expected incarnation upload))) ∧
      ¬Allowed su s (.adopt k i incarnation upload) := by
  refine ⟨?_, ?_⟩
  · intro expected allowed
    have found := allowed.2.2
    simp [post, State.rowIs, row, evidence] at found
    cases known : book s k i <;> simp_all [Book.final, Book.gaveUp]
  · intro allowed
    have found := allowed.1
    simp [pre, State.rowIs, row] at found
    cases known : book s k i <;> simp_all [Book.final, Book.gaveUp]

/-- The journal's settled marker belongs to a closed book and says committed
exactly when the book does. It is written from the book, so no restore makes
it disagree. -/
theorem journal_follows_guard (inv : Inv su s) {c : Bool} (settled : s.settled k i = some c) :
    (book s k i).closed = true ∧
      (c = true ↔ ∃ body incarnation upload, book s k i = .closedCommitted body incarnation upload) := by
  obtain ⟨closed, same, _⟩ := inv.agree.journal k i c settled
  refine ⟨closed, ?_⟩
  subst same
  cases known : book s k i <;> simp_all [Book.final, Book.closed]

/-- A restore replaces the tables and the callers' terminal marks. Every
book, journal, staging upload, closure record, recorded token, signed token,
and backup is exactly as it was. -/
theorem restore_keeps_guards (s : State) (index : Nat) :
    let t := apply su s (.restore index)
    (∀ k i, book t k i = book s k i) ∧ t.life = s.life ∧ t.settled = s.settled ∧
      t.closed = s.closed ∧ t.owner = s.owner ∧ t.recorded = s.recorded ∧ t.issued = s.issued ∧
      t.snaps = s.snaps ∧ ∀ k, (t.guard k).object = (s.guard k).object := by
  simp only [apply]
  cases s.snaps[index]? with
  | none => exact ⟨fun _ _ => rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩
  | some x => exact ⟨fun _ _ => rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩

/-! ## The rules a restore forces -/

/-- The bytes of the examples. -/
def bytes : Body := ⟨7, 100⟩

/-- Session 1 at key 0 is admitted, uploads and reports one part, freezes,
closes and verifies its staging upload, and reserves the key. -/
def staged : List Event :=
  [.admit 0 1 bytes 1 10, .stage 0 1 .createBegin, .stage 0 1 .createLand,
   .stage 0 1 .createFinish, .stage 0 1 (.grant 1 55 20), .stage 0 1 (.partLand bytes),
   .stage 0 1 (.report 1), .sql 0 1 (.freeze 1 1 30), .freezeJ 0 1, .stage 0 1 (.closeBegin 0),
   .stage 0 1 .closeLand, .stage 0 1 .closeFinish, .stage 0 1 .verify,
   .sql 0 1 (.stageVerified 2 1 50), .reserve 0 1]

/-- The token the `permit` of the examples signs. -/
def permitted : Token := ⟨1, 4, 0, bytes, 90⟩

/-- The promotion is permitted and a backup taken; the bytes are stored and
the row committed; the caller's record is marked terminal and the receipt
released; the database is restored to the backup; the receipt is retired. -/
def earlyFinish : List Event :=
  staged ++
    [.sql 0 1 (.permit 3 1 60), .snapshot, .promote 0 permitted, .guard 0 .dispatch,
     .guard 0 (.land 0), .guard 0 .acknowledge, .sql 0 1 (.commit 4 1 0),
     .guard 0 (.finish (promoteOp 1)), .guard 0 (.release (promoteOp 1)), .restore 0,
     .guard 0 (.advance 1000000), .guard 0 (.retire (promoteOp 1))]

/-- The setup with one rule replaced. -/
def Setup.withRules (rules : Rules) : Setup :=
  { Setup.standard with rules }

/-- Marking the record terminal on the row's word: every step of the run is
accepted, and afterwards the final key holds the bytes while the book says
only that the key is reserved. The restored row is `promoting` and can never
commit, and the token cannot be presented again. -/
theorem early_finish_forgets :
    let su := Setup.withRules ⟨true, false⟩
    let out := run su (.init su) earlyFinish
    out.1.all (·.isNone) = true ∧ book out.2 0 1 = .reserved ∧
      (out.2.guard 0).object.map (·.digest) = some 7 ∧
      out.2.rowIs 0 1 (fun r => decide (r.phase = .promoting)) = true ∧
      (run su out.2 [.sql 0 1 (.commit 4 1 0), .promote 0 permitted]).1 =
        [some .evidenceMissing, some .replayed] := by
  decide

/-- Under the closing rule the same run is refused at the mark, so the
receipt is neither released nor retired, and after the restore the book
still says the bytes are stored: the restored row commits. -/
theorem strict_keeps_stored :
    let su := Setup.standard
    let out := run su (.init su) earlyFinish
    out.1.drop 22 = [some .bookOpen, some (.guard .notFinished), none, none,
        some (.guard .notReleased)] ∧
      book out.2 0 1 = .stored bytes 1 0 ∧
      (run su out.2 [.sql 0 1 (.commit 4 1 0)]).1 = [none] := by
  decide

/-- A backup is taken before the permission; the bytes are stored; the
database is restored; the restored row aborts and its reservation is
released. -/
def rowRelease : List Event :=
  staged ++
    [.snapshot, .sql 0 1 (.permit 3 1 60), .promote 0 permitted, .guard 0 .dispatch,
     .guard 0 (.land 0), .guard 0 .acknowledge, .restore 0, .sql 0 1 (.abort 3), .release 0 1]

/-- Releasing on the row's word: every step is accepted, and the book is
closed as aborted while the final key holds the session's bytes. -/
theorem row_release_strands_bytes :
    let su := Setup.withRules ⟨false, true⟩
    let out := run su (.init su) rowRelease
    out.1.all (·.isNone) = true ∧ book out.2 0 1 = .closedAborted ∧
      (out.2.guard 0).object.map (·.digest) = some 7 := by
  decide

/-- Under the book's rule the release is refused because a promotion is
recorded, and the row, although aborting, is committed by adoption. -/
theorem strict_refuses_row_release :
    let su := Setup.standard
    let out := run su (.init su) rowRelease
    out.1.getLast? = some (some .promotionRecorded) ∧ book out.2 0 1 = .stored bytes 1 0 ∧
      (run su out.2 [.adopt 0 1 1 0]).1 = [none] := by
  decide

/-- A token nobody signed, for bytes nobody admitted. -/
def unsigned : Token := ⟨1, 9, 0, ⟨666, 1⟩, 90⟩

/-- A session is admitted and reserves the key; the unsigned token is
presented and its request lands. -/
def forgery : List Event :=
  [.admit 0 1 bytes 1 10, .reserve 0 1, .promote 0 unsigned, .guard 0 .dispatch,
   .guard 0 (.land 0)]

/-- With a signature scheme that verifies anything, the unsigned token is
accepted and its bytes reach the final key of a session that was never
verified. -/
theorem forgeable_promotes_unsigned :
    let su := { Setup.standard with unforgeable := false }
    let out := run su (.init su) forgery
    out.1.all (·.isNone) = true ∧ (out.2.guard 0).object.map (·.digest) = some 666 ∧
      out.2.rowIs 0 1 (fun r => decide (r.phase = .admitted)) = true := by
  decide

/-- With an unforgeable scheme the same token is refused and nothing reaches
the final key. -/
theorem unforgeable_refuses_unsigned :
    let su := Setup.standard
    let out := run su (.init su) forgery
    out.1 = [none, none, some .forged, some (.guard .noIntent), some (.guard .noFlight)] ∧
      (out.2.guard 0).object = none := by
  decide

end Hub.Upload.Whole
