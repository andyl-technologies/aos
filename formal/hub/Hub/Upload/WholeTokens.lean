import Hub.Upload.WholeDesk

/-!
# One writer per key, and books that only move forwards

The second half of the guard-side invariant of `Hub.Upload.Whole`, and the
theorem that every step of the whole protocol moves every book only by a
move of `Hub.Upload.WholeBook.Moves`.

`Tokens` says who may write a final key:

* a pending promotion belongs to the session that holds the reservation, and
  is a PUT of the bytes of the token recorded for it;
* any other pending operation began while the key was not reserved;
* a session whose promotion stands at the guard with its book open holds the
  reservation, so at most one session per key is in that position;
* a recorded token was signed, for this session and this key;
* a token is recorded only once the promotion stands or the book is closed,
  so a session with a reserved book has no token recorded and can still
  promote.

None of this reads a session row. A database restore changes none of it.

`book_moves` is the statement that the guard's record is the truth: whatever
step is taken, by SQL, the journal, the guard, the provider, or the operator
restoring a backup, each session's book stays where it is or moves forwards.
`later_step` is the form the row's agreement uses.

## Theorems

* `Tokens.init`, `Tokens.step`: the writer facts hold initially and after every step.
* `Tokens.frame`, `Tokens.guardLegacy`, `Tokens.promote`, `Tokens.closeBook`:
  the cases of that step.
* `Tokens.puts`: a promotion's receipt is the receipt of a PUT.
* `stand_sides`: a promotion's standing does not depend on another session's operation.
* `strict_release`: what the protocol's rules require of a release.
* `Tokens.pending_book`: a session whose promotion is pending has a pending book.
* `book_unopened`, `book_closeBook`, `book_closeBook_other`: how single steps read and write a book.
* `book_moves`: every step moves every book only forwards.
* `later_step`: every step keeps what a row's agreement with its book needs.
-/

namespace Hub.Upload.Whole

open Hub.Store (Body)
open Hub.Upload.Token (Token)

variable {su : Setup} {s : State}

/-! ## Reading and writing a book -/

/-- An unopened book has no closure record and no promotion standing. -/
theorem book_unopened {k : Key} {i : SessId} (unopened : book s k i = .unopened) :
    s.closed k i = none ∧ stand (s.guard k) i = .absent ∧ s.owner k ≠ some i := by
  cases shut : s.closed k i with
  | some c =>
    simp only [book, shut] at unopened
    cases c <;> cases unopened
  | none =>
    rw [book_open shut] at unopened
    cases standing : stand (s.guard k) i with
    | absent =>
      by_cases held : s.owner k = some i
      · simp [standing, Stand.book, held] at unopened
      · exact ⟨rfl, rfl, held⟩
    | pending b => simp [standing, Stand.book] at unopened
    | stored b inc up => simp [standing, Stand.book] at unopened
    | refused => simp [standing, Stand.book] at unopened

/-- The book of the session whose book was just closed is the closure's. -/
theorem book_closeBook (s : State) (k : Key) (i : SessId) (c : Closure) :
    book (s.closeBook k i c) k i = c.book := by
  simp [book, State.closeBook]

/-- Closing one session's book leaves every other book as it was. -/
theorem book_closeBook_other (s : State) {k k' : Key} {i j : SessId} (c : Closure)
    (other : ¬(k' = k ∧ j = i)) : book (s.closeBook k i c) k' j = book s k' j := by
  refine book_congr ?_ rfl ?_
  · simp only [State.closeBook]
    exact set2_other _ _ other
  · simp only [State.closeBook]
    by_cases key : k' = k
    · subst key
      rw [set1_same]
      have distinct : j ≠ i := fun h => other ⟨rfl, h⟩
      by_cases mine : s.owner k' = some i
      · simp only [mine, ite_true, Option.some.injEq]
        constructor
        · intro h
          cases h
        · intro h
          exact absurd h.symm distinct
      · simp [mine]
    · rw [set1_other _ _ key]

/-! ## Who may write a key -/

/-- What holds of the reservation and the recorded tokens. -/
structure Tokens (su : Setup) (s : State) : Prop where
  /-- A pending promotion belongs to the session holding the reservation and
  is a PUT of its recorded token's bytes. -/
  pendingOwn : ∀ k i p, (s.guard k).pending = some p → p.id = promoteOp i →
    s.owner k = some i ∧ ∃ tok, s.recorded k i = some tok ∧ p.kind = .put tok.body
  /-- Any other pending operation began while the key was not reserved. -/
  pendingLegacy : ∀ k p, (s.guard k).pending = some p → p.id % 2 = 1 → s.owner k = none
  /-- A session whose promotion stands, with its book open, holds the
  reservation. -/
  holder : ∀ k i, stand (s.guard k) i ≠ .absent → s.closed k i = none → s.owner k = some i
  /-- A recorded token was signed, for this session and this key. -/
  signed : ∀ k i tok, s.recorded k i = some tok → tok ∈ s.issued ∧ tok.session = i ∧ tok.key = k
  /-- A token is recorded only once the promotion stands or the book is
  closed. -/
  recordedOpen : ∀ k i, s.recorded k i ≠ none →
    s.closed k i ≠ none ∨ stand (s.guard k) i ≠ .absent

/-- The empty state satisfies the writer facts. -/
theorem Tokens.init (su : Setup) : Tokens su (.init su) where
  pendingOwn := fun _ _ _ pending => nomatch pending
  pendingLegacy := fun _ _ pending => nomatch pending
  holder := fun _ _ standing => absurd rfl standing
  signed := fun _ _ _ recorded => nomatch recorded
  recordedOpen := fun _ _ recorded => absurd rfl recorded

/-- A step that leaves the guards, the reservations, the closure records,
and the recorded tokens alone, and withdraws no signature, keeps the writer
facts. -/
theorem Tokens.frame (inv : Tokens su s) (sql : Tables) (life : Key → SessId → Lifecycle.State)
    (settled : Key → SessId → Option Bool) (deleted : Key → SessId → Bool) (issued : List Token)
    (snaps : List Snap) (grows : ∀ tok ∈ s.issued, tok ∈ issued) :
    Tokens su { s with sql, life, settled, deleted, issued, snaps } :=
  ⟨inv.pendingOwn, inv.pendingLegacy, inv.holder,
    fun k i tok recorded =>
      ⟨grows tok (inv.signed k i tok recorded).1, (inv.signed k i tok recorded).2⟩,
    inv.recordedOpen⟩

/-- A pending promotion is a PUT. -/
theorem Tokens.puts (inv : Tokens su s) (k : Key) (i : SessId) :
    ∀ p, (s.guard k).pending = some p → p.id = promoteOp i → ∃ body, p.kind = .put body :=
  fun p pending mine =>
    let ⟨tok, _, kind⟩ := (inv.pendingOwn k i p pending mine).2
    ⟨tok.body, kind⟩

/-- A session whose promotion is pending has a pending book. -/
theorem Tokens.pending_book (core : Core su s) (inv : Tokens su s) {k : Key} {i : SessId}
    {p : Effect.Intent} (pending : (s.guard k).pending = some p) (mine : p.id = promoteOp i) :
    ∃ body, book s k i = .pending body := by
  obtain ⟨held, tok, _, kind⟩ := inv.pendingOwn k i p pending mine
  refine ⟨tok.body, ?_⟩
  rw [book_open (core.owned k i held)]
  simp [stand, pending, mine, ofIntent, kind, Stand.book]

/-- What a guard step does to a standing, as the two facts the writer
invariant uses: a standing that appears was begun by the promotion's own
`begin`, and a standing disappears only under a closed book. -/
theorem stand_sides (core : Core su s) (inv : Tokens su s) {k : Key} {e : Effect.Event}
    (allowed : Effect.Allowed su.cfg.guard (s.guard k) e) (i : SessId)
    (begins : ∀ kind, e = .begin (promoteOp i) kind → ∃ body, kind = .put body) :
    (stand (Effect.apply (s.guard k) e) i ≠ .absent → s.closed k i = none →
      stand (s.guard k) i ≠ .absent ∨ ∃ body, e = .begin (promoteOp i) (.put body)) ∧
    (stand (s.guard k) i ≠ .absent →
      s.closed k i ≠ none ∨ stand (Effect.apply (s.guard k) e) i ≠ .absent) := by
  rcases stand_step allowed (inv.puts k i) begins with same | ⟨body, isBegin, _, now⟩ |
      ⟨body, was, now⟩ | isRetire
  · rw [same]
    exact ⟨fun h _ => .inl h, fun h => .inr h⟩
  · exact ⟨fun _ _ => .inr ⟨body, isBegin⟩, fun _ => .inr (by simp [now])⟩
  · refine ⟨fun _ _ => .inl (by simp [was]), fun _ => .inr ?_⟩
    rcases now with ⟨incarnation, upload, now⟩ | now <;> simp [now]
  · subst isRetire
    obtain ⟨rc, receipt, at_, gone, _⟩ := allowed
    have shut := core.retired k i rc receipt (by simp [gone])
    exact ⟨fun _ h => absurd h shut, fun _ => .inl shut⟩

/-- A key's guard takes a step that begins no promotion. -/
theorem Tokens.guardLegacy (core : Core su s) (inv : Tokens su s) {k : Key} {e : Effect.Event}
    (allowed : Effect.Allowed su.cfg.guard (s.guard k) e)
    (legacy : ∀ id kind, e = .begin id kind → id % 2 = 1 ∧ s.owner k = none) :
    Tokens su { s with guard := set1 s.guard k (Effect.apply (s.guard k) e) } := by
  have odd : ∀ i kind, e = .begin (promoteOp i) kind → False := by
    intro i kind isBegin
    have parity : promoteOp i % 2 = 1 := (legacy _ _ isBegin).1
    have even : promoteOp i % 2 = 0 := (promoteOp_even i).1
    omega
  refine ⟨?_, ?_, ?_, inv.signed, ?_⟩
  · intro k' i p pending mine
    by_cases key : k' = k
    · subst key
      simp only [set1_same] at pending
      by_cases isBegin : ∃ id kind, e = .begin id kind
      · obtain ⟨id, kind, rfl⟩ := isBegin
        simp only [Effect.apply, Option.some.injEq] at pending
        subst pending
        exact absurd rfl (fun h : Effect.Event.begin id kind = .begin id kind => odd i kind (mine ▸ h))
      · obtain ⟨q, was, sameId, sameKind⟩ :=
          pending_kept (fun id kind h => isBegin ⟨id, kind, h⟩) allowed pending
        obtain ⟨held, tok, recorded, kind⟩ := inv.pendingOwn k' i q was (sameId.trans mine)
        exact ⟨held, tok, recorded, sameKind ▸ kind⟩
    · simp only [set1_other _ _ key] at pending
      exact inv.pendingOwn k' i p pending mine
  · intro k' p pending parity
    by_cases key : k' = k
    · subst key
      simp only [set1_same] at pending
      by_cases isBegin : ∃ id kind, e = .begin id kind
      · obtain ⟨id, kind, rfl⟩ := isBegin
        exact (legacy id kind rfl).2
      · obtain ⟨q, was, sameId, _⟩ :=
          pending_kept (fun id kind h => isBegin ⟨id, kind, h⟩) allowed pending
        exact inv.pendingLegacy k' q was (sameId ▸ parity)
    · simp only [set1_other _ _ key] at pending
      exact inv.pendingLegacy k' p pending parity
  · intro k' i standing shut
    by_cases key : k' = k
    · subst key
      simp only [set1_same] at standing
      have sides := stand_sides core inv allowed i (fun kind h => (odd i kind h).elim)
      rcases sides.1 standing shut with before | ⟨body, isBegin⟩
      · exact inv.holder k' i before shut
      · exact (odd i _ isBegin).elim
    · simp only [set1_other _ _ key] at standing
      exact inv.holder k' i standing shut
  · intro k' i recorded
    by_cases key : k' = k
    · subst key
      simp only [set1_same]
      have sides := stand_sides core inv allowed i (fun kind h => (odd i kind h).elim)
      rcases inv.recordedOpen k' i recorded with shut | standing
      · exact .inl shut
      · exact sides.2 standing
    · simp only [set1_other _ _ key]
      exact inv.recordedOpen k' i recorded

/-- A key's guard accepts a signed token of the session holding the
reservation, records it, and begins the promotion. -/
theorem Tokens.promote (core : Core su s) (inv : Tokens su s) {k : Key} {tok : Token}
    (allowed : Effect.Allowed su.cfg.guard (s.guard k)
      (.begin (promoteOp tok.session) (.put tok.body)))
    (held : s.owner k = some tok.session) (signed : tok ∈ s.issued) (key : tok.key = k) :
    Tokens su
      { s with
        guard :=
          set1 s.guard k (Effect.apply (s.guard k) (.begin (promoteOp tok.session) (.put tok.body)))
        recorded := set2 s.recorded k tok.session (some tok) } := by
  have begins : ∀ i kind,
      Effect.Event.begin (promoteOp tok.session) (.put tok.body) = .begin (promoteOp i) kind →
      ∃ body, kind = .put body := by
    intro i kind same
    exact ⟨tok.body, (Effect.Event.begin.inj same).2.symm⟩
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro k' i p pending mine
    by_cases here : k' = k
    · subst here
      simp only [set1_same, Effect.apply, Option.some.injEq] at pending
      subst pending
      have same : tok.session = i := promoteOp_injective mine
      subst same
      exact ⟨held, tok, by simp, rfl⟩
    · simp only [set1_other _ _ here] at pending
      have other : ¬(k' = k ∧ i = tok.session) := fun h => here h.1
      simp only [set2_other _ _ other]
      exact inv.pendingOwn k' i p pending mine
  · intro k' p pending parity
    by_cases here : k' = k
    · subst here
      simp only [set1_same, Effect.apply, Option.some.injEq] at pending
      subst pending
      have odd : promoteOp tok.session % 2 = 1 := parity
      have even : promoteOp tok.session % 2 = 0 := (promoteOp_even tok.session).1
      omega
    · simp only [set1_other _ _ here] at pending
      exact inv.pendingLegacy k' p pending parity
  · intro k' i standing shut
    by_cases here : k' = k
    · subst here
      simp only [set1_same] at standing
      rcases (stand_sides core inv allowed i (begins i)).1 standing shut with before | ⟨body, isBegin⟩
      · exact inv.holder k' i before shut
      · have same : tok.session = i := promoteOp_injective (Effect.Event.begin.inj isBegin).1
        exact same ▸ held
    · simp only [set1_other _ _ here] at standing
      exact inv.holder k' i standing shut
  · intro k' i other recorded
    by_cases here : k' = k ∧ i = tok.session
    · obtain ⟨rfl, rfl⟩ := here
      simp only [set2_same, Option.some.injEq] at recorded
      subst recorded
      exact ⟨signed, rfl, key⟩
    · simp only [set2_other _ _ here] at recorded
      exact inv.signed k' i other recorded
  · intro k' i recorded
    by_cases here : k' = k
    · subst here
      simp only [set1_same]
      by_cases mine : i = tok.session
      · subst mine
        right
        have quiet : (s.guard k').pending = none := allowed.1
        simp [stand, Effect.apply, ofIntent]
      · have other : ¬(k' = k' ∧ i = tok.session) := fun h => mine h.2
        simp only [set2_other _ _ other] at recorded
        rcases inv.recordedOpen k' i recorded with shut | standing
        · exact .inl shut
        · exact (stand_sides core inv allowed i (begins i)).2 standing
    · have other : ¬(k' = k ∧ i = tok.session) := fun h => here h.1
      simp only [set2_other _ _ other] at recorded
      simp only [set1_other _ _ here]
      exact inv.recordedOpen k' i recorded

/-- Closing a book whose promotion is not pending keeps the writer facts. -/
theorem Tokens.closeBook (core : Core su s) (inv : Tokens su s) (k : Key) (i : SessId)
    (c : Closure) (quiet : ∀ body, book s k i ≠ .pending body) : Tokens su (s.closeBook k i c) := by
  have keeps : ∀ k' j, ¬(k' = k ∧ j = i) → s.owner k' = some j →
      set1 s.owner k (if s.owner k = some i then none else s.owner k) k' = some j := by
    intro k' j other held
    by_cases key : k' = k
    · subst key
      rw [set1_same]
      have distinct : ¬s.owner k' = some i := by
        rw [held]
        intro h
        exact other ⟨rfl, Option.some.inj h⟩
      simpa [distinct] using held
    · rw [set1_other _ _ key]
      exact held
  refine ⟨?_, ?_, ?_, inv.signed, ?_⟩
  · intro k' j p pending mine
    obtain ⟨held, found⟩ := inv.pendingOwn k' j p pending mine
    refine ⟨keeps k' j ?_ held, found⟩
    rintro ⟨rfl, rfl⟩
    obtain ⟨body, isPending⟩ := inv.pending_book core pending mine
    exact quiet body isPending
  · intro k' p pending parity
    have free := inv.pendingLegacy k' p pending parity
    simp only [State.closeBook]
    by_cases key : k' = k
    · subst key
      simp [free]
    · rw [set1_other _ _ key]
      exact free
  · intro k' j standing shut
    simp only [State.closeBook] at shut ⊢
    have other : ¬(k' = k ∧ j = i) := by
      rintro ⟨rfl, rfl⟩
      simp at shut
    rw [set2_other _ _ other] at shut
    exact keeps k' j other (inv.holder k' j standing shut)
  · intro k' j recorded
    rcases inv.recordedOpen k' j recorded with shut | standing
    · left
      simp only [State.closeBook]
      by_cases here : k' = k ∧ j = i
      · simp [set2, here]
      · rw [set2_other _ _ here]
        exact shut
    · exact .inr standing

/-- The conditions of a strict release say the book is open with nothing
recorded at the final key. -/
theorem strict_release (strict : su.rules = .strict) {k : Key} {i : SessId}
    (allowed : ∀ c ∈ releasePre su s k i, c.1 = true) :
    (book s k i).closed = false ∧ (book s k i).named = none ∧
      (((s.sql.rows k i) = none ∧ (book s k i).holds = true) ∨
        s.rowIs k i (·.phase.aborting) = true) := by
  simpa [releasePre, strict, Rules.strict] using allowed

/-- Every step keeps the writer facts. -/
theorem Tokens.step (valid : su.Valid) (core : Core su s) (inv : Tokens su s) {e : Event}
    (allowed : Allowed su s e) : Tokens su (apply su s e) := by
  obtain ⟨before, own, _⟩ := allowed
  cases e with
  | admit k i declared pins now => exact inv.frame _ _ _ _ _ _ (fun _ h => h)
  | sql k i op =>
    simp only [apply]
    split
    · refine inv.frame _ _ _ _ _ _ ?_
      intro tok member
      cases op <;> first | exact member | exact List.mem_cons_of_mem _ member
    · exact inv
  | adopt k i incarnation upload =>
    simp only [apply]
    split
    · exact inv.frame _ _ _ _ _ _ (fun _ h => h)
    · exact inv
  | stage k i e => exact inv.frame _ _ _ _ _ _ (fun _ h => h)
  | freezeJ k i => exact inv.frame _ _ _ _ _ _ (fun _ h => h)
  | promotedJ k i => exact inv.frame _ _ _ _ _ _ (fun _ h => h)
  | wind k i => exact inv.frame _ _ _ _ _ _ (fun _ h => h)
  | markSettled k i => exact inv.frame _ _ _ _ _ _ (fun _ h => h)
  | deleteJournal k i => exact inv.frame _ _ _ _ _ _ (fun _ h => h)
  | tick elapsed => exact inv.frame _ _ _ _ _ _ (fun _ h => h)
  | reserve k i =>
    have all := before
    simp [pre] at all
    obtain ⟨_, _, free, idle⟩ := all
    refine ⟨?_, ?_, ?_, inv.signed, inv.recordedOpen⟩
    · intro k' j p pending mine
      have key : k' ≠ k := by
        rintro rfl
        simp only [apply] at pending
        rw [idle] at pending
        cases pending
      simp only [apply, set1_other _ _ key]
      exact inv.pendingOwn k' j p pending mine
    · intro k' p pending parity
      have key : k' ≠ k := by
        rintro rfl
        simp only [apply] at pending
        rw [idle] at pending
        cases pending
      simp only [apply, set1_other _ _ key]
      exact inv.pendingLegacy k' p pending parity
    · intro k' j standing shut
      have held := inv.holder k' j standing shut
      have key : k' ≠ k := by
        rintro rfl
        rw [free] at held
        cases held
      simp only [apply, set1_other _ _ key]
      exact held
  | promote k tok =>
    have all := before
    simp [pre, valid.unforgeable] at all
    obtain ⟨signed, key, held, _, _⟩ := all
    exact inv.promote core own held signed key
  | reissue k i now =>
    simp only [apply]
    split
    · exact inv.frame _ _ _ _ _ _ (fun _ h => List.mem_cons_of_mem _ h)
    · exact inv
  | guard k e =>
    refine inv.guardLegacy core own ?_
    intro id kind isBegin
    subst isBegin
    exact strict_begin (su := su) (kind := kind) before
  | ack k i =>
    have all := before
    simp [pre] at all
    simp only [apply]
    split
    · rename_i body incarnation upload stored
      exact inv.closeBook core k i _ (fun b h => by rw [stored] at h; cases h)
    · exact inv
  | release k i =>
    obtain ⟨_, unnamed, _⟩ := strict_release valid.strict (k := k) (i := i) before
    exact inv.closeBook core k i _ (fun b h => by rw [h] at unnamed; cases unnamed)
  | orphan k i =>
    simp only [apply]
    split
    · rename_i body incarnation upload final
      exact inv.closeBook core k i _ (fun b h => by rw [h] at final; cases final)
    · exact inv
  | snapshot => exact inv.frame _ _ _ _ _ _ (fun _ h => h)
  | restore index =>
    simp only [apply]
    cases found : s.snaps[index]? with
    | none => exact inv
    | some x => exact ⟨inv.pendingOwn, inv.pendingLegacy, inv.holder, inv.signed, inv.recordedOpen⟩

/-! ## Every step moves every book forwards -/

/-- Whatever step is taken, each session's book stays where it is or moves
by one of the moves of `Moves`. A database restore moves none. -/
theorem book_moves (valid : su.Valid) (core : Core su s) (inv : Tokens su s) {e : Event}
    (allowed : Allowed su s e) (k' : Key) (j : SessId) :
    Moves (book s k' j) (book (apply su s e) k' j) := by
  obtain ⟨before, own, _⟩ := allowed
  have guarded : ∀ {k : Key} {g : Effect.Event} (recorded : Key → SessId → Option Token),
      Effect.Allowed su.cfg.guard (s.guard k) g →
      (∀ kind, g = .begin (promoteOp j) kind → ∃ body, kind = .put body) →
      Moves (book s k' j)
        (book { s with guard := set1 s.guard k (Effect.apply (s.guard k) g), recorded } k' j) := by
    intro k g recorded ok begins
    by_cases key : k' = k
    · subst key
      exact book_step rfl rfl (set1_same _ _ _) ok (inv.puts k' j) begins (core.retired k' j)
    · have same : book { s with guard := set1 s.guard k (Effect.apply (s.guard k) g), recorded } k' j =
          book s k' j := book_congr rfl (by simp [set1_other _ _ key]) Iff.rfl
      rw [same]
      exact .same _
  cases e with
  | admit k i declared pins now => exact .same _
  | sql k i op =>
    simp only [apply]
    split <;> exact .same _
  | adopt k i incarnation upload =>
    simp only [apply]
    split <;> exact .same _
  | stage k i e => exact .same _
  | freezeJ k i => exact .same _
  | promotedJ k i => exact .same _
  | wind k i => exact .same _
  | markSettled k i => exact .same _
  | deleteJournal k i => exact .same _
  | tick elapsed => exact .same _
  | reserve k i =>
    have all := before
    simp [pre] at all
    obtain ⟨_, unopened, free, _⟩ := all
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      obtain ⟨shut, standing, _⟩ := book_unopened unopened
      have after : book (apply su s (.reserve k' j)) k' j = .reserved := by
        rw [book_open (s := apply su s (.reserve k' j)) shut]
        simp [apply, standing, Stand.book]
      rw [after, unopened]
      exact .reserved
    · have same : book (apply su s (.reserve k i)) k' j = book s k' j := by
        refine book_congr rfl rfl ?_
        simp only [apply]
        by_cases key : k' = k
        · subst key
          rw [set1_same, free]
          have distinct : j ≠ i := fun h => here ⟨rfl, h⟩
          constructor
          · intro h
            cases h
            exact absurd rfl distinct
          · intro h
            cases h
        · rw [set1_other _ _ key]
      rw [same]
      exact .same _
  | promote k tok =>
    refine guarded _ own ?_
    intro kind same
    exact ⟨tok.body, (Effect.Event.begin.inj same).2.symm⟩
  | reissue k i now =>
    simp only [apply]
    split <;> exact .same _
  | guard k e =>
    refine guarded s.recorded own ?_
    intro kind isBegin
    subst isBegin
    have parity : promoteOp j % 2 = 1 := (strict_begin (su := su) (kind := kind) before).1
    have even : promoteOp j % 2 = 0 := (promoteOp_even j).1
    omega
  | ack k i =>
    simp only [apply]
    split
    · rename_i body incarnation upload stored
      by_cases here : k' = k ∧ j = i
      · obtain ⟨rfl, rfl⟩ := here
        rw [book_closeBook, stored]
        exact .closedStored body incarnation upload
      · rw [book_closeBook_other _ _ here]
        exact .same _
    · exact .same _
  | release k i =>
    obtain ⟨«open», unnamed, _⟩ := strict_release valid.strict (k := k) (i := i) before
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      simp only [apply]
      rw [book_closeBook]
      refine .closedAborted _ «open» ?_
      cases known : book s k' j <;> simp_all [Book.named, Book.final]
    · simp only [apply]
      rw [book_closeBook_other _ _ here]
      exact .same _
  | orphan k i =>
    simp only [apply]
    split
    · rename_i body incarnation upload final
      by_cases here : k' = k ∧ j = i
      · obtain ⟨rfl, rfl⟩ := here
        rw [book_closeBook]
        cases known : book s k' j <;> simp only [known, Book.final, reduceCtorEq] at final
        · simp only [Option.some.injEq, Prod.mk.injEq] at final
          obtain ⟨rfl, rfl, rfl⟩ := final
          exact .closedStored _ _ _
        · simp only [Option.some.injEq, Prod.mk.injEq] at final
          obtain ⟨rfl, rfl, rfl⟩ := final
          exact .same _
      · rw [book_closeBook_other _ _ here]
        exact .same _
    · exact .same _
  | snapshot => exact .same _
  | restore index =>
    simp only [apply]
    cases found : s.snaps[index]? with
    | none => exact .same _
    | some x => exact .same _

/-- Every step keeps what a row's agreement with its book needs. -/
theorem later_step (valid : su.Valid) (core : Core su s) (inv : Tokens su s) {e : Event}
    (allowed : Allowed su s e) (k' : Key) (j : SessId) : Later s (apply su s e) k' j := by
  refine (book_moves valid core inv allowed k' j).later ?_
  intro c settled
  obtain ⟨before, _, _⟩ := allowed
  cases e with
  | markSettled k i =>
    have all := before
    simp [pre] at all
    simp only [apply, State.stageStep]
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      rw [all.2.1] at settled
      cases settled
    · rw [set2_other _ _ here]
      exact settled
  | sql k i op =>
    simp only [apply]
    split <;> exact settled
  | adopt k i incarnation upload =>
    simp only [apply]
    split <;> exact settled
  | reissue k i now =>
    simp only [apply]
    split <;> exact settled
  | ack k i =>
    simp only [apply]
    split <;> exact settled
  | orphan k i =>
    simp only [apply]
    split <;> exact settled
  | restore index =>
    simp only [apply]
    split <;> exact settled
  | _ => exact settled

end Hub.Upload.Whole
