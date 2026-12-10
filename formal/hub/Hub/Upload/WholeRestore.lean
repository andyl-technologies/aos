import Hub.Upload.WholeRefine

/-!
# The whole protocol refines the restore model

`Hub.Upload.Restore` is one session, its book, and database restores, with
the book given as a datum. `Hub.Upload.Whole` reads each book from the real
guard. This module proves that, at every session of every final key, each
step of the whole is a step of `Hub.Upload.Restore` or changes nothing that
model sees (`restore_refines`). Every reachable state of the whole therefore
projects, session by session, onto a reachable state of the restore model
(`reach_restore`), and that model's theorems hold of it; `restore_inv` and
`reconciler_converges` are the transport of its invariant and of the
convergence of its reconciler.

**The projection** (`view`). The row is reduced to its phase and its bytes;
`abort_pending` and `abort_unknown` are both `aborting`. The book is the
whole's book with the incarnation and upload version dropped. The object is
what the book records. The settled marker is the journal's. The backups are
each backup's row for the session. Bytes are named by a number through an
injective coding (`bodyCode`, `bodyCode_injective`); injectivity is what
carries "the book recorded other bytes" across.

**The tokens.** The restore model keeps the bodies of the tokens signed for
the session. The whole may sign the same permission again (`reissue`), which
the restore model has no step for and does not need: a reissued token names
bytes that are already signed for, because a `promoting` row, live or in a
backup, has a signed token for its bytes (`Signed`). So the projection's
token list is any list with the same members as the bodies signed for the
session (`Named`), and a reissue leaves it as it is.

**What maps to what.**

```text
 whole                                   restore model
 admit                                   admit
 sql stageVerified / permit / rollback   verify / permit / rollback
 sql commit, adopt                       commit
 sql abort, reapClaim                    abort
 sql abortSettled                        abortSettled
 sql freeze, markUnknown                 (nothing)
 reserve / ack / release                 reserve / ack / release
 orphan of a stored book                 orphan
 orphan of an acknowledged book          (nothing: the book reads the same)
 promote                                 promote
 guard acknowledge or settle             land or fail, for the session whose promotion was pending
 every other guard step                  (nothing)
 markSettled / snapshot / restore        markSettled / snapshot / restore
 staging and journal steps, tick         (nothing)
```

## Theorems

* `tri_gap`, `bodyCode_injective`: the coding of bytes is injective.
* `issued_grows`: no step withdraws a signature.
* `Signed.init`, `Signed.step`, `Signed.reach`: a `promoting` row, live or in a
  backup, has a signed token for its bytes.
* `code_bne`, `bookView_gaveUp`, `bookView_doneWithout`: an injective coding
  carries the book's evidence across.
* `named_keep`, `named_permit`: how the signed bodies of a session change.
* `guard_view`: a guard step is `promote`, `land`, `fail`, or nothing, at each session of its key.
* `restore_refines`: every step of the whole is a step of the restore model or
  nothing, at each session.
* `reach_restore`: every reachable state projects onto a reachable state of the restore model.
* `restore_inv`: the restore model's invariant holds of every projection.
* `reconciler_converges`: at every session, the restore model's reconciler
  brings the projection to rest.
-/

namespace Hub.Upload.Whole

open Hub.Store (Body)
open Hub.Upload.Token (Token)

variable {su : Setup} {s : State}

/-! ## Naming bytes by a number -/

/-- The triangular numbers. -/
def tri : Nat → Nat
  | 0 => 0
  | n + 1 => tri n + n + 1

/-- Below the next triangular number there is room for the index. -/
theorem tri_gap {a b : Nat} (less : a < b) : tri a + a < tri b := by
  induction b with
  | zero => omega
  | succ b ih =>
    simp only [tri]
    by_cases same : a = b
    · subst same
      omega
    · have smaller := ih (by omega)
      omega

/-- A digest and a length as one number. -/
def bodyCode (b : Body) : Nat :=
  tri (b.digest + b.size) + b.size

/-- Distinct bytes have distinct numbers. -/
theorem bodyCode_injective (a b : Body) (same : bodyCode a = bodyCode b) : a = b := by
  unfold bodyCode at same
  have sum : a.digest + a.size = b.digest + b.size := by
    rcases Nat.lt_trichotomy (a.digest + a.size) (b.digest + b.size) with less | equal | more
    · have gap := tri_gap less
      omega
    · exact equal
    · have gap := tri_gap more
      omega
  rw [sum] at same
  have size : a.size = b.size := by omega
  have digest : a.digest = b.digest := by omega
  cases a
  cases b
  simp_all

/-! ## The projection -/

/-- The row's phase, as the restore model has it. -/
def phaseView : Phase → Restore.Phase
  | .admitted => .admitted
  | .stagedVerified => .verified
  | .promoting => .promoting
  | .committed => .committed
  | .abortPending | .abortUnknown => .aborting
  | .aborted => .aborted

/-- The row, as the restore model has it. -/
def rowView (code : Body → Nat) (r : Row) : Restore.Row :=
  ⟨phaseView r.phase, code r.declared⟩

/-- The book, as the restore model has it. -/
def bookView (code : Body → Nat) : Book → Restore.Book
  | .unopened => .unopened
  | .reserved => .reserved
  | .pending body => .pending (code body)
  | .stored body _ _ => .stored (code body)
  | .refused => .refused
  | .closedCommitted body _ _ => .closedCommitted (code body)
  | .closedAborted => .closedAborted

/-- One session of the whole, as the restore model sees it, with the bodies
of the tokens signed for it listed as `tokens`. -/
def view (code : Body → Nat) (s : State) (k : Key) (i : SessId) (tokens : List Nat) :
    Restore.State :=
  { row := (s.sql.rows k i).map (rowView code)
    book := bookView code (book s k i)
    object := (bookView code (book s k i)).final
    tokens
    settled := s.settled k i
    snapshots := s.snaps.map fun x => (x.tables.rows k i).map (rowView code) }

/-- Whether a number names the bytes of a token signed for the session. -/
def SignedFor (code : Body → Nat) (s : State) (k : Key) (i : SessId) (n : Nat) : Prop :=
  ∃ tok ∈ s.issued, tok.key = k ∧ tok.session = i ∧ code tok.body = n

/-- The list has exactly the bodies signed for the session as members. -/
def Named (code : Body → Nat) (s : State) (k : Key) (i : SessId) (tokens : List Nat) : Prop :=
  ∀ n, n ∈ tokens ↔ SignedFor code s k i n

variable {code : Body → Nat} {k : Key} {i : SessId} {tokens : List Nat}

/-- Two restore-model states with the same fields are equal. -/
theorem state_ext {a b : Restore.State} (row : a.row = b.row) (book : a.book = b.book)
    (object : a.object = b.object) (tokens : a.tokens = b.tokens)
    (settled : a.settled = b.settled) (snapshots : a.snapshots = b.snapshots) : a = b := by
  cases a
  cases b
  simp_all

/-- The projection depends only on the session's row, book, settled marker,
and the backups. -/
theorem view_eq {t : State}
    (row : (t.sql.rows k i).map (rowView code) = (s.sql.rows k i).map (rowView code))
    (bk : book t k i = book s k i) (settled : t.settled k i = s.settled k i)
    (snaps : t.snaps = s.snaps) : view code t k i tokens = view code s k i tokens := by
  unfold view
  rw [row, bk, settled, snaps]

/-- A closed book projects to a closed book. -/
theorem bookView_closed (b : Book) : (bookView code b).closed = b.closed := by
  cases b <;> rfl

/-- Holding the reservation is kept by the projection. -/
theorem bookView_holds (b : Book) : (bookView code b).holds = b.holds := by
  cases b <;> rfl

/-- A stored book projects to a stored book. -/
theorem bookView_isStored (b : Book) : (bookView code b).isStored = b.isStored := by
  cases b <;> rfl

/-- The bytes a book names project to their number. -/
theorem bookView_named (b : Book) : (bookView code b).named = b.named.map code := by
  cases b <;> rfl

/-- What a book records at the final key projects to the number of its
bytes. -/
theorem bookView_final (b : Book) : (bookView code b).final = b.final.map (code ·.1) := by
  cases b <;> rfl

/-- An injective coding keeps bytes apart exactly when they differ. -/
theorem code_bne (inj : ∀ a b, code a = code b → a = b) (other body : Body) :
    (code other != code body) = (other != body) :=
  Bool.eq_iff_iff.mpr (by
    simp only [bne_iff_ne, ne_eq]
    exact ⟨fun h e => h (e ▸ rfl), fun h e => h (inj _ _ e)⟩)

/-- An injective coding carries "the book gave up on these bytes" across. -/
theorem bookView_gaveUp (inj : ∀ a b, code a = code b → a = b) (b : Book) (body : Body) :
    (bookView code b).gaveUp (code body) = b.gaveUp body := by
  cases b <;> first | rfl | exact code_bne inj _ _

/-- An injective coding carries "the book is closed without these bytes"
across. -/
theorem bookView_doneWithout (inj : ∀ a b, code a = code b → a = b) (b : Book) (body : Body) :
    (bookView code b).doneWithout (code body) = b.doneWithout body := by
  cases b <;> first | rfl | exact code_bne inj _ _

/-! ## A promoting row has a signed token -/

/-- No step withdraws a signature. -/
theorem issued_grows (e : Event) : ∀ tok ∈ s.issued, tok ∈ (apply su s e).issued := by
  intro tok member
  cases e with
  | sql k i op =>
    simp only [apply]
    split
    · cases op <;> first | exact member | exact List.mem_cons_of_mem _ member
    · exact member
  | adopt k i incarnation upload =>
    simp only [apply]
    split <;> exact member
  | reissue k i now =>
    simp only [apply]
    split
    · exact List.mem_cons_of_mem _ member
    · exact member
  | ack k i =>
    simp only [apply]
    split <;> exact member
  | orphan k i =>
    simp only [apply]
    split <;> exact member
  | restore index =>
    simp only [apply]
    split <;> exact member
  | _ => exact member

/-- A `promoting` row has a signed token for its session, key, and bytes. -/
def Tokened (s : State) (k : Key) (i : SessId) : Option Row → Prop
  | none => True
  | some r => r.phase = .promoting →
    ∃ tok ∈ s.issued, tok.key = k ∧ tok.session = i ∧ tok.body = r.declared

/-- A token stays signed. -/
theorem Tokened.mono {t : State} {row : Option Row} (was : Tokened s k i row)
    (grows : ∀ tok ∈ s.issued, tok ∈ t.issued) : Tokened t k i row := by
  cases row with
  | none => trivial
  | some r =>
    intro phase
    obtain ⟨tok, member, rest⟩ := was phase
    exact ⟨tok, grows tok member, rest⟩

/-- Every `promoting` row, live or in a backup, has a signed token. -/
structure Signed (s : State) : Prop where
  /-- The live rows. -/
  rows : ∀ k i, Tokened s k i (s.sql.rows k i)
  /-- The rows of every backup. -/
  snaps : ∀ x ∈ s.snaps, ∀ k i, Tokened s k i (x.tables.rows k i)

/-- The empty state has no rows. -/
theorem Signed.init (su : Setup) : Signed (.init su) :=
  ⟨fun _ _ => trivial, fun _ member => nomatch member⟩

/-- Every step keeps a signed token behind each `promoting` row: `permit`
signs one, no other transition enters `promoting`, and a restore brings back
a row whose token is still signed. -/
theorem Signed.step (inv : Signed s) {e : Event} (allowed : Allowed su s e) :
    Signed (apply su s e) := by
  have grows := issued_grows (su := su) (s := s) e
  have keep : (apply su s e).sql.rows = s.sql.rows → (apply su s e).snaps = s.snaps →
      Signed (apply su s e) := by
    intro rows snaps
    refine ⟨fun k i => ?_, fun x member k i => ?_⟩
    · rw [rows]
      exact (inv.rows k i).mono grows
    · rw [snaps] at member
      exact (inv.snaps x member k i).mono grows
  have replaced : ∀ {k : Key} {i : SessId} {r : Row} {issued : List Token},
      (∀ tok ∈ s.issued, tok ∈ issued) →
      Tokened { s with issued } k i (some r) →
      ∀ sql : Tables, sql.rows = set2 s.sql.rows k i (some r) →
      Signed { s with sql, issued } := by
    intro k i r issued more fresh sql rows
    refine ⟨fun k' j => ?_, fun x member k' j => (inv.snaps x member k' j).mono more⟩
    show Tokened _ k' j (sql.rows k' j)
    rw [rows]
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      rw [set2_same]
      exact fresh
    · rw [set2_other _ _ here]
      exact (inv.rows k' j).mono more
  obtain ⟨_, own, _⟩ := allowed
  cases e with
  | admit k i declared pins now =>
    exact replaced (fun _ h => h) (fun phase => by simp [Row.admit] at phase) _ rfl
  | sql k i op =>
    cases row : s.sql.rows k i with
    | none => simpa only [apply, row] using inv
    | some r =>
      rw [sql_apply row]
      have more : ∀ tok ∈ s.issued, tok ∈ signedBy su k i r s.issued op := by
        intro tok member
        cases op <;> first | exact member | exact List.mem_cons_of_mem _ member
      refine replaced more ?_ _ rfl
      intro phase
      obtain ⟨expected, current, now, rfl⟩ := Row.after_promoting (own r row) phase
      exact ⟨_, List.mem_cons_self .., rfl, rfl, rfl⟩
  | adopt k i incarnation upload =>
    cases row : s.sql.rows k i with
    | none => simpa only [apply, row] using inv
    | some r =>
      simp only [apply, row]
      exact replaced (issued := s.issued) (fun _ h => h)
        (fun phase => by simp [adopted] at phase) _ rfl
  | snapshot =>
    refine ⟨inv.rows, ?_⟩
    intro x member k i
    simp only [apply] at member
    rcases List.mem_append.mp member with old | new
    · exact inv.snaps x old k i
    · have same : x = ⟨s.sql, fun k => (s.guard k).done⟩ := by simpa using new
      subst same
      exact inv.rows k i
  | restore index =>
    cases found : s.snaps[index]? with
    | none => simpa only [apply, found] using inv
    | some x =>
      simp only [apply, found]
      exact ⟨inv.snaps x (List.mem_of_getElem? found), inv.snaps⟩
  | reissue k i now =>
    refine keep ?_ ?_ <;> simp only [apply] <;> split <;> rfl
  | ack k i =>
    refine keep ?_ ?_ <;> simp only [apply] <;> split <;> rfl
  | orphan k i =>
    refine keep ?_ ?_ <;> simp only [apply] <;> split <;> rfl
  | _ => exact keep rfl rfl

/-- Every reachable state has a signed token behind each `promoting` row. -/
theorem Signed.reach (run : Star (Step su) (.init su) s) : Signed s := by
  refine Star.invariant (inv := Signed) ?_ run (.init su)
  rintro a b inv ⟨e, allowed, rfl⟩
  exact inv.step allowed

/-! ## The signed bodies of a session -/

/-- A step that is not this session's `permit` leaves the bodies signed for
it as they were: a token for another session does not count, and a reissued
token names bytes already signed for. -/
theorem named_keep (signed : Signed s) (named : Named code s k i tokens) {e : Event}
    (allowed : Allowed su s e)
    (other : ∀ expected current now, e ≠ .sql k i (.permit expected current now)) :
    Named code (apply su s e) k i tokens := by
  have same : (apply su s e).issued = s.issued → Named code (apply su s e) k i tokens := by
    intro issued n
    unfold SignedFor
    rw [issued]
    exact named n
  have added : ∀ (tok : Token) (rest : State), rest.issued = tok :: s.issued →
      (tok.key = k ∧ tok.session = i → SignedFor code s k i (code tok.body)) →
      Named code rest k i tokens := by
    intro tok rest issued known n
    rw [named n]
    unfold SignedFor
    rw [issued]
    constructor
    · rintro ⟨other, member, rest⟩
      exact ⟨other, List.mem_cons_of_mem _ member, rest⟩
    · rintro ⟨other, member, key, session, body⟩
      rcases List.mem_cons.mp member with head | tail
      · subst head
        exact body ▸ known ⟨key, session⟩
      · exact ⟨other, tail, key, session, body⟩
  cases e with
  | sql k' j op =>
    cases row : s.sql.rows k' j with
    | none => exact same (by simp only [apply, row])
    | some r =>
      cases op with
      | permit expected current now =>
        rw [sql_apply row]
        refine added _ _ rfl ?_
        rintro ⟨key, session⟩
        simp only at key session
        subst key
        subst session
        exact absurd rfl (other expected current now)
      | _ => exact same (by rw [sql_apply row]; rfl)
  | reissue k' j now =>
    cases row : s.sql.rows k' j with
    | none => exact same (by simp only [apply, row])
    | some r =>
      have promoting : r.phase = .promoting := by
        have all := allowed.1
        simpa [pre, State.rowIs, row] using all
      simp only [apply, row]
      refine added _ _ rfl ?_
      rintro ⟨key, session⟩
      simp only at key session
      subst key
      subst session
      have known := signed.rows k' j
      rw [row] at known
      obtain ⟨tok, member, key, session, body⟩ := known promoting
      exact ⟨tok, member, key, session, by rw [body]⟩
  | adopt k' j incarnation upload =>
    refine same ?_
    simp only [apply]
    split <;> rfl
  | ack k' j =>
    refine same ?_
    simp only [apply]
    split <;> rfl
  | orphan k' j =>
    refine same ?_
    simp only [apply]
    split <;> rfl
  | restore index =>
    refine same ?_
    simp only [apply]
    split <;> rfl
  | _ => exact same rfl

/-- This session's `permit` adds the row's bytes to the bodies signed for
it. -/
theorem named_permit (named : Named code s k i tokens) {r : Row} (row : s.sql.rows k i = some r)
    (expected current now : Nat) :
    Named code (apply su s (.sql k i (.permit expected current now))) k i
      (code r.declared :: tokens) := by
  intro n
  rw [sql_apply row]
  unfold SignedFor
  simp only [signedBy, List.mem_cons]
  constructor
  · rintro (head | tail)
    · exact ⟨_, .inl rfl, rfl, rfl, head.symm⟩
    · obtain ⟨tok, member, rest⟩ := (named n).mp tail
      exact ⟨tok, .inr member, rest⟩
  · rintro ⟨tok, member | member, key, session, body⟩
    · subst member
      exact .inl body.symm
    · exact .inr ((named n).mpr ⟨tok, member, key, session, body⟩)

/-! ## Guard steps -/

/-- At each session of its key, a guard step is the restore model's
`promote`, `land`, or `fail`, or changes nothing the model sees. `begins`
says that if the step begins this session's promotion, the session holds the
reservation and the bytes are signed for. -/
theorem guard_view (inv : Inv su s) {e : Effect.Event}
    (allowed : Effect.Allowed su.cfg.guard (s.guard k) e)
    (recorded : Key → SessId → Option Token)
    (begins : ∀ kind, e = .begin (promoteOp i) kind →
      ∃ body, kind = .put body ∧ s.owner k = some i ∧ code body ∈ tokens) :
    let t : State := { s with guard := set1 s.guard k (Effect.apply (s.guard k) e), recorded }
    view code t k i tokens = view code s k i tokens ∨
      Restore.Step (view code s k i tokens) (view code t k i tokens) := by
  intro t
  cases shut : s.closed k i with
  | some c =>
    refine .inl (view_eq rfl ?_ rfl rfl)
    have closedT : t.closed k i = some c := shut
    simp [book, shut, closedT]
  | none =>
    have shutT : t.closed k i = none := shut
    have before := book_open shut
    have after : book t k i =
        (stand (Effect.apply (s.guard k) e) i).book (decide (s.owner k = some i)) := by
      rw [book_open shutT]
      simp [t]
    have puts := inv.tokens.puts k i
    have asPut : ∀ kind, e = .begin (promoteOp i) kind → ∃ body, kind = .put body := by
      intro kind isBegin
      obtain ⟨body, kind, _⟩ := begins kind isBegin
      exact ⟨body, kind⟩
    rcases stand_step allowed puts asPut with same | ⟨body, isBegin, was, now⟩ |
        ⟨body, was, now⟩ | isRetire
    · refine .inl (view_eq rfl ?_ rfl rfl)
      rw [after, same, before]
    · obtain ⟨body', kind, held, signedFor⟩ := begins _ isBegin
      cases kind
      have bookS : book s k i = .reserved := by
        rw [before, was]
        simp [Stand.book, held]
      have bookT : book t k i = .pending body := by
        rw [after, now]
        rfl
      refine .inr ⟨.promote (code body), ?_, ?_⟩
      · simp [Restore.Allowed, Restore.conditions, view, bookS, bookView, signedFor]
      · refine state_ext rfl ?_ ?_ rfl rfl rfl
        · simp [view, bookT, bookView, Restore.apply]
        · simp [view, bookT, bookS, bookView, Restore.apply, Restore.Book.final]
    · have bookS : book s k i = .pending body := by
        rw [before, was]
        rfl
      rcases now with ⟨incarnation, upload, now⟩ | now
      · have bookT : book t k i = .stored body incarnation upload := by
          rw [after, now]
          rfl
        refine .inr ⟨.land, ?_, ?_⟩
        · simp [Restore.Allowed, Restore.conditions, view, bookS, bookView, Restore.Book.isPending]
        · have result : Restore.apply (view code s k i tokens) .land =
              { view code s k i tokens with
                book := .stored (code body), object := some (code body) } := by
            simp [Restore.apply, view, bookS, bookView]
          rw [result]
          refine state_ext rfl ?_ ?_ rfl rfl rfl
          · simp [view, bookT, bookView]
          · simp [view, bookT, bookView, Restore.Book.final]
      · have bookT : book t k i = .refused := by
          rw [after, now]
          rfl
        refine .inr ⟨.fail, ?_, ?_⟩
        · simp [Restore.Allowed, Restore.conditions, view, bookS, bookView, Restore.Book.isPending]
        · refine state_ext rfl ?_ ?_ rfl rfl rfl
          · simp [view, bookT, bookView, Restore.apply]
          · simp [view, bookT, bookS, bookView, Restore.apply, Restore.Book.final]
    · subst isRetire
      obtain ⟨rc, receipt, at_, gone, _⟩ := allowed
      exact absurd shut (inv.core.retired k i rc receipt (by simp [gone]))

/-! ## The refinement -/

/-- At every session, each step of the whole is a step of the restore model
or changes nothing that model sees. `tokens` lists the bodies signed for the
session before the step, and `tokens'` after it. -/
theorem restore_refines (valid : su.Valid) (inj : ∀ a b, code a = code b → a = b)
    (inv : Inv su s) (signed : Signed s) {e : Event} (allowed : Allowed su s e) (k : Key)
    (i : SessId) {tokens : List Nat} (named : Named code s k i tokens) :
    ∃ tokens', Named code (apply su s e) k i tokens' ∧
      (view code (apply su s e) k i tokens' = view code s k i tokens ∨
        Restore.Step (view code s k i tokens) (view code (apply su s e) k i tokens')) := by
  have keeps := named_keep (su := su) signed named allowed
  obtain ⟨before, own, evidenced⟩ := allowed
  cases e with
  | admit k' j declared pins now =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), ?_⟩
    by_cases here : k = k' ∧ i = j
    · obtain ⟨rfl, rfl⟩ := here
      have all := before
      simp [pre] at all
      refine .inr ⟨.admit (code declared), ?_, ?_⟩
      · simp [Restore.Allowed, Restore.conditions, view, all.1]
      · exact state_ext (by simp [view, apply, rowView, phaseView, Row.admit, Restore.apply])
          rfl rfl rfl rfl rfl
    · exact .inl (view_eq (by simp [apply, set2_other _ _ here]) rfl rfl rfl)
  | sql k' j op =>
    cases row : s.sql.rows k' j with
    | none =>
      refine ⟨tokens, keeps ?_, .inl ?_⟩
      · rintro expected current now same
        cases same
        have all := before
        simp [pre, row] at all
      · simp only [apply, row]
    | some r =>
      have can : r.Can su.cfg.tm op := own r row
      have found : evidence s k' j r op = true := by
        have all := evidenced
        simpa [post, State.rowIs, row] using all
      by_cases here : k = k' ∧ i = j
      · obtain ⟨rfl, rfl⟩ := here
        have rowT : (apply su s (.sql k i op)).sql.rows k i = some (r.after su.cfg.tm op) := by
          rw [sql_apply row]
          simp [Tables.put]
        have bookT : book (apply su s (.sql k i op)) k i = book s k i := by
          rw [sql_apply row]
          rfl
        have settledT : (apply su s (.sql k i op)).settled = s.settled := by rw [sql_apply row]
        have snapsT : (apply su s (.sql k i op)).snaps = s.snaps := by rw [sql_apply row]
        -- A transition that changes neither the phase the model sees nor the bytes.
        have quiet : phaseView (r.after su.cfg.tm op).phase = phaseView r.phase →
            view code (apply su s (.sql k i op)) k i tokens = view code s k i tokens := by
          intro phase
          refine view_eq ?_ bookT (by rw [settledT]) snapsT
          rw [rowT, row]
          simp [rowView, phase, Row.after_declared]
        -- A transition the model has as a step that moves the row to a phase.
        have moved : ∀ (ev : Restore.Event) (toks : List Nat) (phase : Restore.Phase),
            Restore.Allowed (view code s k i tokens) ev →
            Restore.apply (view code s k i tokens) ev =
              { (view code s k i tokens).move phase with tokens := toks } →
            phaseView (r.after su.cfg.tm op).phase = phase →
            Restore.Step (view code s k i tokens) (view code (apply su s (.sql k i op)) k i toks) := by
          intro ev toks phase ok result reached
          refine ⟨ev, ok, ?_⟩
          rw [result]
          refine state_ext ?_ ?_ ?_ rfl ?_ ?_
          · simp [view, rowT, row, rowView, reached, Row.after_declared, Restore.State.move]
          · simp [view, bookT, Restore.State.move]
          · simp [view, bookT, Restore.State.move]
          · simp [view, settledT, Restore.State.move]
          · simp [view, snapsT, Restore.State.move]
        cases op with
        | freeze expected current now =>
          exact ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inl (quiet rfl)⟩
        | markUnknown expected =>
          refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inl (quiet ?_)⟩
          simp [Row.after, phaseView, can.2]
        | stageVerified expected current now =>
          refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inr (moved .verify tokens .verified ?_ rfl rfl)⟩
          simp [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, row, rowView,
            phaseView, can.2.1]
        | permit expected current now =>
          have reserved : book s k i = .reserved := by simpa [evidence] using found
          refine ⟨code r.declared :: tokens, named_permit named row expected current now,
            .inr (moved .permit _ .promoting ?_ ?_ rfl)⟩
          · simp [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, row, rowView,
              phaseView, can.2.1, reserved, bookView]
          · simp [Restore.apply, view, row, rowView]
        | commit expected incarnation upload =>
          have final : (book s k i).final = some (r.declared, incarnation, upload) := by
            simpa [evidence] using found
          refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inr (moved .commit tokens .committed ?_ rfl rfl)⟩
          simp [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, row, rowView,
            phaseView, can.2, Restore.Phase.terminal, bookView_final, final]
        | rollback expected =>
          have gave : (book s k i).gaveUp r.declared = true := by simpa [evidence] using found
          refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inr (moved .rollback tokens .aborting ?_ rfl rfl)⟩
          simp [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, row, rowView,
            phaseView, can.2, bookView_gaveUp inj, gave]
        | abort expected =>
          refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inr (moved .abort tokens .aborting ?_ rfl rfl)⟩
          rcases can.2 with phase | phase <;>
            simp [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, row, rowView,
              phaseView, phase]
        | reapClaim expected now =>
          refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inr (moved .abort tokens .aborting ?_ rfl rfl)⟩
          rcases can.2.1 with phase | phase <;>
            simp [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, row, rowView,
              phaseView, phase]
        | abortSettled expected =>
          have done : (book s k i).doneWithout r.declared = true := by
            have both := found
            simp [evidence] at both
            exact both.1
          refine ⟨tokens, keeps (fun _ _ _ h => nomatch h),
            .inr (moved .abortSettled tokens .aborted ?_ rfl rfl)⟩
          rcases can.2 with phase | phase <;>
            simp [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, row, rowView,
              phaseView, phase, bookView_doneWithout inj, done]
      · refine ⟨tokens, keeps ?_, .inl ?_⟩
        · rintro expected current now same
          cases same
          exact here ⟨rfl, rfl⟩
        · rw [sql_apply row]
          exact view_eq (by simp [Tables.put, set2_other _ _ here]) rfl rfl rfl
  | adopt k' j incarnation upload =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), ?_⟩
    cases row : s.sql.rows k' j with
    | none => exact .inl (by simp only [apply, row])
    | some r =>
      have all := before
      simp [pre, State.rowIs, row] at all
      simp only [apply, row]
      by_cases here : k = k' ∧ i = j
      · obtain ⟨rfl, rfl⟩ := here
        refine .inr ⟨.commit, ?_, ?_⟩
        · cases phase : r.phase <;>
            simp_all [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, rowView,
              phaseView, Restore.Phase.terminal, bookView_final, Phase.terminal]
        · exact state_ext
            (by simp [view, Tables.put, row, rowView, adopted, phaseView, Restore.apply,
              Restore.State.move]) rfl rfl rfl rfl rfl
      · exact .inl (view_eq (by simp [Tables.put, set2_other _ _ here]) rfl rfl rfl)
  | stage k' j g => exact ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inl rfl⟩
  | freezeJ k' j => exact ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inl rfl⟩
  | promotedJ k' j => exact ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inl rfl⟩
  | wind k' j => exact ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inl rfl⟩
  | deleteJournal k' j => exact ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inl rfl⟩
  | tick elapsed => exact ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inl rfl⟩
  | markSettled k' j =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), ?_⟩
    by_cases here : k = k' ∧ i = j
    · obtain ⟨rfl, rfl⟩ := here
      have all := before
      simp [pre] at all
      refine .inr ⟨.markSettled, ?_, ?_⟩
      · simp [Restore.Allowed, Restore.conditions, view, all.2.1, bookView_closed, all.2.2]
      · refine state_ext rfl rfl rfl rfl ?_ rfl
        simp [view, apply, State.stageStep, Restore.apply, bookView_final]
    · exact .inl (view_eq rfl rfl (by simp [apply, State.stageStep, set2_other _ _ here]) rfl)
  | reserve k' j =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), ?_⟩
    have all := before
    simp [pre] at all
    obtain ⟨admitted, unopened, free, _⟩ := all
    by_cases here : k = k' ∧ i = j
    · obtain ⟨rfl, rfl⟩ := here
      obtain ⟨shut, standing, _⟩ := book_unopened unopened
      have bookT : book (apply su s (.reserve k i)) k i = .reserved := by
        rw [book_open (s := apply su s (.reserve k i)) shut]
        simp [apply, standing, Stand.book]
      refine .inr ⟨.reserve, ?_, ?_⟩
      · cases row : s.sql.rows k i <;>
          simp_all [Restore.Allowed, Restore.conditions, view, bookView]
      · refine state_ext rfl ?_ ?_ rfl rfl rfl
        · simp [view, bookT, bookView, Restore.apply]
        · simp [view, bookT, unopened, bookView, Restore.apply, Restore.Book.final]
    · refine .inl (view_eq rfl ?_ rfl rfl)
      refine book_congr rfl rfl ?_
      simp only [apply]
      by_cases key : k = k'
      · subst key
        rw [set1_same, free]
        have distinct : i ≠ j := fun h => here ⟨rfl, h⟩
        constructor
        · intro h
          exact absurd (Option.some.inj h).symm distinct
        · intro h
          cases h
      · rw [set1_other _ _ key]
  | promote k' tok =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), ?_⟩
    have all := before
    simp [pre, valid.unforgeable] at all
    obtain ⟨member, key, held, _, _⟩ := all
    by_cases here : k = k'
    · subst here
      refine guard_view inv (e := .begin (promoteOp tok.session) (.put tok.body)) own _ ?_
      intro kind isBegin
      obtain ⟨sameId, sameKind⟩ := Effect.Event.begin.inj isBegin
      have session : tok.session = i := promoteOp_injective sameId
      exact ⟨tok.body, sameKind.symm, session ▸ held,
        (named _).mpr ⟨tok, member, key, session, rfl⟩⟩
    · refine .inl (view_eq rfl ?_ rfl rfl)
      exact book_congr rfl (by simp [apply, set1_other _ _ here]) Iff.rfl
  | reissue k' j now =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inl ?_⟩
    simp only [apply]
    split <;> rfl
  | guard k' g =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), ?_⟩
    by_cases here : k = k'
    · subst here
      refine guard_view inv (e := g) own s.recorded ?_
      intro kind isBegin
      subst isBegin
      have parity : promoteOp i % 2 = 1 := (strict_begin (su := su) (kind := kind) before).1
      have even : promoteOp i % 2 = 0 := (promoteOp_even i).1
      omega
    · refine .inl (view_eq rfl ?_ rfl rfl)
      exact book_congr rfl (by simp [apply, set1_other _ _ here]) Iff.rfl
  | ack k' j =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), ?_⟩
    cases known : book s k' j with
    | stored body incarnation upload =>
      simp only [apply, known]
      by_cases here : k = k' ∧ i = j
      · obtain ⟨rfl, rfl⟩ := here
        have all := before
        simp [pre, known, Book.isStored, Book.named] at all
        have bookT : book (s.closeBook k i (.acked body incarnation upload)) k i =
            .closedCommitted body incarnation upload := book_closeBook s k i _
        refine .inr ⟨.ack, ?_, ?_⟩
        · cases row : s.sql.rows k i <;>
            simp_all [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, bookView,
              Restore.Book.isStored, Restore.Book.final, State.rowIs, rowView, phaseView]
        · have result : Restore.apply (view code s k i tokens) .ack =
              { view code s k i tokens with book := .closedCommitted (code body) } := by
            simp [Restore.apply, view, known, bookView]
          rw [result]
          refine state_ext rfl ?_ ?_ rfl rfl rfl
          · simp [view, bookT, bookView]
          · simp [view, bookT, known, bookView, Restore.Book.final]
      · have other : ¬(k = k' ∧ i = j) := here
        exact .inl (view_eq rfl (book_closeBook_other s _ other) rfl rfl)
    | _ => exact .inl (by simp only [apply, known])
  | release k' j =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), ?_⟩
    obtain ⟨«open», unnamed, consent⟩ := strict_release valid.strict (k := k') (i := j) before
    by_cases here : k = k' ∧ i = j
    · obtain ⟨rfl, rfl⟩ := here
      have bookT : book (apply su s (.release k i)) k i = .closedAborted := book_closeBook s k i _
      have empty : (book s k i).final = none := by
        cases known : book s k i <;> simp_all [Book.named, Book.final]
      refine .inr ⟨.release, ?_, ?_⟩
      · cases row : s.sql.rows k i <;>
          simp_all [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, bookView_closed,
            bookView_named, bookView_holds, State.rowIs, rowView]
        rename_i r
        cases phase : r.phase <;> simp_all [phaseView, Phase.aborting]
      · refine state_ext rfl ?_ ?_ rfl rfl rfl
        · simp [view, bookT, bookView, Restore.apply]
        · show (bookView code (book (apply su s (.release k i)) k i)).final =
            (bookView code (book s k i)).final
          rw [bookT, bookView_final (book s k i), empty]
          rfl
    · exact .inl (view_eq rfl (book_closeBook_other s _ here) rfl rfl)
  | orphan k' j =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), ?_⟩
    cases final : (book s k' j).final with
    | none => exact .inl (by simp only [apply, final])
    | some f =>
      obtain ⟨body, incarnation, upload⟩ := f
      simp only [apply, final]
      by_cases here : k = k' ∧ i = j
      · obtain ⟨rfl, rfl⟩ := here
        have bookT : book (s.closeBook k i (.orphan body incarnation upload)) k i =
            .closedCommitted body incarnation upload := book_closeBook s k i _
        have all := before
        simp [pre, final] at all
        cases known : book s k i <;> simp only [known, Book.final, reduceCtorEq] at final
        · simp only [Option.some.injEq, Prod.mk.injEq] at final
          obtain ⟨rfl, rfl, rfl⟩ := final
          rename_i body incarnation upload
          refine .inr ⟨.orphan, ?_, ?_⟩
          · cases row : s.sql.rows k i with
            | none =>
              simp [Restore.Allowed, Restore.conditions, view, known, bookView,
                Restore.Book.isStored, row]
            | some r =>
              have differs : r.declared ≠ body := by
                have rest := all.2
                simp [row, State.rowIs, known, Book.named] at rest
                exact fun h => rest h.symm
              have apart : code body ≠ code r.declared := fun h => differs (inj _ _ h).symm
              simp [Restore.Allowed, Restore.conditions, Restore.State.rowIs, view, known,
                bookView, Restore.Book.isStored, Restore.Book.final, row, rowView, apart]
          · have result : Restore.apply (view code s k i tokens) .orphan =
                { view code s k i tokens with book := .closedCommitted (code body) } := by
              simp [Restore.apply, view, known, bookView]
            rw [result]
            refine state_ext rfl ?_ ?_ rfl rfl rfl
            · simp [view, bookT, bookView]
            · simp [view, bookT, known, bookView, Restore.Book.final]
        · simp only [Option.some.injEq, Prod.mk.injEq] at final
          obtain ⟨rfl, rfl, rfl⟩ := final
          refine .inl (view_eq rfl ?_ rfl rfl)
          rw [bookT, known]
      · exact .inl (view_eq rfl (book_closeBook_other s _ here) rfl rfl)
  | snapshot =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), .inr ⟨.snapshot, (fun _ h => nomatch h), ?_⟩⟩
    exact state_ext rfl rfl rfl rfl rfl (by simp [view, apply, Restore.apply])
  | restore index =>
    refine ⟨tokens, keeps (fun _ _ _ h => nomatch h), ?_⟩
    cases found : s.snaps[index]? with
    | none => exact .inl (by simp only [apply, found])
    | some x =>
      simp only [apply, found]
      have at_ : (view code s k i tokens).snapshots[index]? =
          some ((x.tables.rows k i).map (rowView code)) := by
        simp [view, found]
      refine .inr ⟨.restore index, ?_, ?_⟩
      · simp [Restore.Allowed, Restore.conditions, at_]
      · simp only [Restore.apply, at_]
        exact state_ext rfl rfl rfl rfl rfl rfl

/-- Every reachable state of the whole projects, at each session, onto a
reachable state of the restore model, with a token list naming exactly the
bodies signed for the session. -/
theorem reach_restore (valid : su.Valid) (inj : ∀ a b, code a = code b → a = b)
    (run : Star (Step su) (.init su) s) (k : Key) (i : SessId) :
    ∃ tokens, Named code s k i tokens ∧ Star Restore.Step .init (view code s k i tokens) := by
  induction run with
  | refl =>
    refine ⟨[], ?_, .refl _⟩
    intro n
    constructor
    · intro member
      cases member
    · rintro ⟨tok, member, _⟩
      cases member
  | tail earlier step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    obtain ⟨tokens, named, reached⟩ := ih
    obtain ⟨tokens', named', moved⟩ :=
      restore_refines valid inj (Inv.reach valid earlier) (Signed.reach earlier) allowed k i named
    refine ⟨tokens', named', ?_⟩
    rcases moved with same | step
    · rw [same]
      exact reached
    · exact .tail reached step

/-- The restore model's invariant holds of every session's projection: the
row agrees with the book, every backup's row agrees with the book as it is
now, and the journal follows the guard. -/
theorem restore_inv (valid : su.Valid) (run : Star (Step su) (.init su) s) (k : Key)
    (i : SessId) : ∃ tokens, Restore.Inv (view bodyCode s k i tokens) := by
  obtain ⟨tokens, _, reached⟩ := reach_restore valid bodyCode_injective run k i
  exact ⟨tokens, Restore.Inv.reach reached⟩

/-- At every session of every reachable state, the restore model's
reconciler brings the projection to rest. -/
theorem reconciler_converges (valid : su.Valid) (run : Star (Step su) (.init su) s) (k : Key)
    (i : SessId) :
    ∃ tokens, CanReach Restore.Step Restore.Rest (view bodyCode s k i tokens) := by
  obtain ⟨tokens, _, reached⟩ := reach_restore valid bodyCode_injective run k i
  exact ⟨tokens, Restore.reconcile_converges reached⟩

end Hub.Upload.Whole
