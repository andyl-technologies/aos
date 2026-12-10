import Hub.Upload.WholeTokens

/-!
# The invariant of the whole protocol, restores included

`Hub.Upload.Invariant` proves an invariant of `Hub.Upload.Complete` that a
database restore falsifies: it says a session whose promotion is stored has a
`promoting` or `committed` row, and a restore can put any earlier row back.
This module states the invariant that survives, and proves it for
`Hub.Upload.Whole` over every step, a restore among them.

The shape is: **the guard's book is the truth, and a row may lag it.** A row
never says more than its book.

* A `promoting` row's book was opened.
* A committed row's book records the row's admitted bytes at the final key,
  at the incarnation and upload version the row copied.
* An aborted row's book is closed without the row's bytes, and its journal
  is settled.
* The accounting columns agree with the phase.

The same is required of the row in every backup, against the books *as they
are now* (`Agree.snaps`). That is what makes a restore harmless: the row it
brings back already agrees with the present books, because a book only moves
forwards (`Hub.Upload.WholeTokens.later_step`) and each clause is kept by
every forward move (`Ok.mono`).

Beside the rows:

* a settled journal belongs to a closed book, says committed exactly when
  the book does, and has ended its staging lifecycle; an ended lifecycle is
  settled, and a deleted journal was settled;
* each session's staging upload satisfies the lifecycle's own invariant;
* the slot pool is conserved: free slots plus rows holding a slot is the
  pool's size, in the live tables and in every backup (`Pool`).

## Theorems

* `Ok.mono`: a row that agrees with a book agrees with every later book.
* `ok_after`, `ok_adopted`: a row transition with its evidence, and an adoption,
  leave the row in agreement.
* `ended_stays`, `ended_origin`: an ended staging lifecycle stays ended, and
  only the settling step ends one.
* `Agree.init`, `Agree.step`: the agreement holds initially and after every step.
* `Setup.Valid.stageSafe`: a valid setup gives every staging lifecycle a safe one.
* `Agree.rows_kept`, `Agree.snaps_kept`, `Agree.journal_kept`,
  `Agree.life_kept`, `Agree.keep`, `Agree.rowed`, `Agree.staging`: the cases of
  that step.
* `count_update`: changing one entry of a duplicate-free list changes a count by that entry alone.
* `after_slot`: no row transition takes a slot.
* `Tables.Wf.put`, `Tables.Wf.admit`: a row change and an admission conserve the pool.
* `Pool.init`, `Pool.step`: the pool is conserved initially and after every step.
* `Inv.init`, `Inv.step`, `Inv.reach`, `Inv.along`: the invariant holds in every
  reachable state, restores included.
-/

namespace Hub.Upload.Whole

open Hub.Store (Body)
open Hub.Upload.Token (Token)

variable {su : Setup} {s : State}

/-! ## A row agrees with its book -/

/-- What a row, live or in a backup, may say given the state of the guard
and the journal. -/
def Ok (s : State) (k : Key) (i : SessId) : Option Row → Prop
  | none => True
  | some r =>
    r.wf = true ∧ (r.phase = .promoting → book s k i ≠ .unopened) ∧
      (r.phase = .committed → ∃ incarnation upload, r.final = some (incarnation, upload) ∧
        (book s k i).final = some (r.declared, incarnation, upload)) ∧
      (r.phase = .aborted →
        (book s k i).doneWithout r.declared = true ∧ (s.settled k i).isSome = true)

/-- A row that agrees with a book agrees with every later book. -/
theorem Ok.mono {t : State} {k : Key} {i : SessId} {row : Option Row} (ok : Ok s k i row)
    (later : Later s t k i) : Ok t k i row := by
  cases row with
  | none => trivial
  | some r =>
    obtain ⟨wf, promoting, committed, aborted⟩ := ok
    refine ⟨wf, fun h => later.opened (promoting h), ?_, ?_⟩
    · intro h
      obtain ⟨incarnation, upload, final, recorded⟩ := committed h
      exact ⟨incarnation, upload, final, later.final _ recorded⟩
    · intro h
      obtain ⟨done, settled⟩ := aborted h
      refine ⟨?_, ?_⟩
      · rw [later.fixed (Book.doneWithout_closed done)]
        exact done
      · cases marker : s.settled k i with
        | none => simp [marker] at settled
        | some c => simp [later.settled c marker]

/-- A row transition that the row accepts, with its evidence, leaves the row
in agreement with the book. -/
theorem ok_after {k : Key} {i : SessId} {r : Row} {op : Op} (ok : Ok s k i (some r))
    (can : r.Can su.cfg.tm op) (found : evidence s k i r op = true) :
    Ok s k i (some (r.after su.cfg.tm op)) := by
  refine ⟨Row.wf_after ok.1 can, ?_, ?_, ?_⟩
  · intro phase
    obtain ⟨expected, current, now, rfl⟩ := Row.after_promoting can phase
    have reserved : book s k i = .reserved := by simpa [evidence] using found
    simp [reserved]
  · intro phase
    have live := Row.can_live can
    cases op <;> simp_all [Row.Can, Row.after, evidence, Phase.terminal]
  · intro phase
    obtain ⟨expected, rfl⟩ := Row.after_aborted can phase
    simpa [evidence, Row.after] using found

/-- A row adopted on the book's record agrees with the book. -/
theorem ok_adopted {k : Key} {i : SessId} {r : Row} {incarnation upload : Nat}
    (final : (book s k i).final = some (r.declared, incarnation, upload)) :
    Ok s k i (some (adopted r incarnation upload)) := by
  refine ⟨?_, (fun h => by simp [adopted] at h), (fun _ => ⟨incarnation, upload, rfl, final⟩),
    (fun h => by simp [adopted] at h)⟩
  simp [Row.wf, adopted]

/-! ## The staging lifecycle's phase -/

/-- An ended staging lifecycle stays ended. -/
theorem ended_stays {lsu : Lifecycle.Setup} {x : Lifecycle.State} {e : Lifecycle.Event}
    (allowed : Lifecycle.Allowed lsu x e) (over : x.phase = .ended) :
    (Lifecycle.apply lsu x e).phase = .ended := by
  cases e <;> simp_all [Lifecycle.Allowed, Lifecycle.conditions, Lifecycle.apply]

/-- Only the settling step ends a staging lifecycle. -/
theorem ended_origin {lsu : Lifecycle.Setup} {x : Lifecycle.State} {e : Lifecycle.Event}
    (other : e ≠ .finish) (over : (Lifecycle.apply lsu x e).phase = .ended) :
    x.phase = .ended := by
  cases e <;> simp_all [Lifecycle.apply]

/-! ## The agreement -/

/-- The rows, the journals, and the staging uploads agree with the guards. -/
structure Agree (su : Setup) (s : State) : Prop where
  /-- Every row agrees with its book. -/
  rows : ∀ k i, Ok s k i (s.sql.rows k i)
  /-- Every backup's rows agree with the books as they are now. -/
  snaps : ∀ x ∈ s.snaps, ∀ k i, Ok s k i (x.tables.rows k i)
  /-- A settled journal belongs to a closed book, says committed exactly when
  the book does, and has ended its staging lifecycle. -/
  journal : ∀ k i c, s.settled k i = some c →
    (book s k i).closed = true ∧ c = (book s k i).final.isSome ∧ (s.life k i).phase = .ended
  /-- An ended staging lifecycle has its settled marker. -/
  ended : ∀ k i, (s.life k i).phase = .ended → (s.settled k i).isSome = true
  /-- A deleted journal was settled. -/
  deleted : ∀ k i, s.deleted k i = true → (s.settled k i).isSome = true
  /-- Each staging upload satisfies the lifecycle's invariant. -/
  staged : ∀ k i, Lifecycle.Inv (su.stage k i) (s.life k i)

/-- The empty state agrees. -/
theorem Agree.init (su : Setup) : Agree su (.init su) where
  rows := fun _ _ => trivial
  snaps := fun _ member => nomatch member
  journal := fun _ _ _ settled => nomatch settled
  ended := fun _ _ over => nomatch over
  deleted := fun _ _ gone => nomatch gone
  staged := fun _ _ => Lifecycle.Inv.init

/-- A valid setup gives every session a safe staging provider. -/
theorem Setup.Valid.stageSafe (valid : su.Valid) (k : Key) (i : SessId) : (su.stage k i).Safe :=
  valid.safe

variable {t : State}

/-- Rows that did not change still agree after every book moved forwards. -/
theorem Agree.rows_kept (inv : Agree su s) (later : ∀ k i, Later s t k i)
    (rows : t.sql.rows = s.sql.rows) : ∀ k i, Ok t k i (t.sql.rows k i) := fun k i => by
  rw [rows]
  exact (inv.rows k i).mono (later k i)

/-- Backups that did not change still agree after every book moved
forwards. -/
theorem Agree.snaps_kept (inv : Agree su s) (later : ∀ k i, Later s t k i)
    (snaps : t.snaps = s.snaps) : ∀ x ∈ t.snaps, ∀ k i, Ok t k i (x.tables.rows k i) :=
  fun x member k i => by
    rw [snaps] at member
    exact (inv.snaps x member k i).mono (later k i)

/-- Journals that did not change still belong to their closed books. -/
theorem Agree.journal_kept (inv : Agree su s) (later : ∀ k i, Later s t k i)
    (life : t.life = s.life) (settled : t.settled = s.settled) :
    ∀ k i c, t.settled k i = some c →
      (book t k i).closed = true ∧ c = (book t k i).final.isSome ∧ (t.life k i).phase = .ended :=
  fun k i c marker => by
    rw [settled] at marker
    obtain ⟨closed, same, over⟩ := inv.journal k i c marker
    rw [(later k i).fixed closed, life]
    exact ⟨closed, same, over⟩

/-- Journals and staging uploads that did not change keep their markers and
their invariant. -/
theorem Agree.life_kept (inv : Agree su s) (life : t.life = s.life)
    (settled : t.settled = s.settled) (deleted : t.deleted = s.deleted) :
    (∀ k i, (t.life k i).phase = .ended → (t.settled k i).isSome = true) ∧
      (∀ k i, t.deleted k i = true → (t.settled k i).isSome = true) ∧
      ∀ k i, Lifecycle.Inv (su.stage k i) (t.life k i) := by
  rw [life, settled, deleted]
  exact ⟨inv.ended, inv.deleted, inv.staged⟩

/-- A step that leaves the tables, the backups, and the journals alone keeps
the agreement, given that every book only moved forwards. -/
theorem Agree.keep (inv : Agree su s) (later : ∀ k i, Later s t k i)
    (sql : t.sql = s.sql) (snaps : t.snaps = s.snaps) (life : t.life = s.life)
    (settled : t.settled = s.settled) (deleted : t.deleted = s.deleted) : Agree su t :=
  have rest := inv.life_kept life settled deleted
  ⟨inv.rows_kept later (congrArg Tables.rows sql), inv.snaps_kept later snaps,
    inv.journal_kept later life settled, rest.1, rest.2.1, rest.2.2⟩

/-- A step that replaces one row by one that agrees with its book, and
leaves the backups and the journals alone, keeps the agreement. -/
theorem Agree.rowed (inv : Agree su s) (later : ∀ k i, Later s t k i) {k : Key}
    {i : SessId} {r : Row} (rows : t.sql.rows = set2 s.sql.rows k i (some r))
    (ok : Ok s k i (some r)) (snaps : t.snaps = s.snaps) (life : t.life = s.life)
    (settled : t.settled = s.settled) (deleted : t.deleted = s.deleted) : Agree su t := by
  have rest := inv.life_kept life settled deleted
  refine ⟨?_, inv.snaps_kept later snaps, inv.journal_kept later life settled, rest.1, rest.2.1,
    rest.2.2⟩
  intro k' j
  rw [rows]
  by_cases here : k' = k ∧ j = i
  · obtain ⟨rfl, rfl⟩ := here
    rw [set2_same]
    exact ok.mono (later k' j)
  · rw [set2_other _ _ here]
    exact (inv.rows k' j).mono (later k' j)

/-- One session's staging lifecycle takes a step that does not settle it;
everything else is as it was. -/
theorem Agree.staging (valid : su.Valid) (inv : Agree su s) (k : Key) (i : SessId)
    {e : Lifecycle.Event} (later : ∀ k' j, Later s (s.stageStep su k i e) k' j)
    (allowed : Lifecycle.Allowed (su.stage k i) (s.life k i) e)
    (other : e ≠ .finish) : Agree su (s.stageStep su k i e) := by
  refine ⟨inv.rows_kept later rfl, inv.snaps_kept later rfl, ?_, ?_, inv.deleted, ?_⟩
  · intro k' j c marker
    obtain ⟨closed, same, over⟩ := inv.journal k' j c marker
    rw [(later k' j).fixed closed]
    refine ⟨closed, same, ?_⟩
    simp only [State.stageStep]
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      rw [set2_same]
      exact ended_stays allowed over
    · rw [set2_other _ _ here]
      exact over
  · intro k' j over
    simp only [State.stageStep] at over
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      rw [set2_same] at over
      exact inv.ended k' j (ended_origin other over)
    · rw [set2_other _ _ here] at over
      exact inv.ended k' j over
  · intro k' j
    simp only [State.stageStep]
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      rw [set2_same]
      exact (inv.staged k' j).step (valid.stageSafe k' j) allowed
    · rw [set2_other _ _ here]
      exact inv.staged k' j

/-- Every step keeps the agreement. -/
theorem Agree.step (valid : su.Valid) (core : Core su s) (tokens : Tokens su s)
    (inv : Agree su s) {e : Event} (allowed : Allowed su s e) : Agree su (apply su s e) := by
  have later := later_step valid core tokens allowed
  obtain ⟨before, own, evidenced⟩ := allowed
  cases e with
  | admit k i declared pins now =>
    refine inv.rowed later rfl ?_ rfl rfl rfl rfl
    exact ⟨rfl, (fun h => by simp [Row.admit] at h), (fun h => by simp [Row.admit] at h),
      (fun h => by simp [Row.admit] at h)⟩
  | sql k i op =>
    cases row : s.sql.rows k i with
    | none => simpa only [apply, row] using inv
    | some r =>
      have can : r.Can su.cfg.tm op := own r row
      have found : evidence s k i r op = true := by
        have all := evidenced
        simpa [post, State.rowIs, row] using all
      have next : apply su s (.sql k i op) =
          { s with sql := s.sql.put k i r (r.after su.cfg.tm op),
                   issued := signedBy su k i r s.issued op } := by
        simp only [apply, row]
      rw [next] at later ⊢
      exact inv.rowed later rfl (ok_after (row ▸ inv.rows k i) can found) rfl rfl rfl rfl
  | adopt k i incarnation upload =>
    cases row : s.sql.rows k i with
    | none => simpa only [apply, row] using inv
    | some r =>
      have all := before
      simp [pre, State.rowIs, row] at all
      have next : apply su s (.adopt k i incarnation upload) =
          { s with sql := s.sql.put k i r (adopted r incarnation upload) } := by
        simp only [apply, row]
      rw [next] at later ⊢
      exact inv.rowed later rfl (ok_adopted all.2) rfl rfl rfl rfl
  | stage k i e =>
    have all := before
    simp [pre] at all
    refine inv.staging valid k i later own ?_
    rintro rfl
    simp [journalStep] at all
  | freezeJ k i => exact inv.staging valid k i later own (fun h => nomatch h)
  | promotedJ k i => exact inv.staging valid k i later own (fun h => nomatch h)
  | wind k i => exact inv.staging valid k i later own (fun h => nomatch h)
  | markSettled k i =>
    have all := before
    simp [pre] at all
    obtain ⟨_, fresh, closed⟩ := all
    have finish : Lifecycle.Allowed (su.stage k i) (s.life k i) .finish := own
    refine ⟨inv.rows_kept later rfl, inv.snaps_kept later rfl, ?_, ?_, ?_, ?_⟩
    · intro k' j c marker
      simp only [apply, State.stageStep] at marker
      by_cases here : k' = k ∧ j = i
      · obtain ⟨rfl, rfl⟩ := here
        rw [set2_same] at marker
        cases marker
        refine ⟨closed, rfl, ?_⟩
        simp [apply, State.stageStep, Lifecycle.apply]
      · rw [set2_other _ _ here] at marker
        obtain ⟨shut, same, over⟩ := inv.journal k' j c marker
        rw [(later k' j).fixed shut]
        refine ⟨shut, same, ?_⟩
        simp only [apply, State.stageStep, set2_other _ _ here]
        exact over
    · intro k' j over
      simp only [apply, State.stageStep] at over ⊢
      by_cases here : k' = k ∧ j = i
      · obtain ⟨rfl, rfl⟩ := here
        simp
      · rw [set2_other _ _ here] at over
        rw [set2_other _ _ here]
        exact inv.ended k' j over
    · intro k' j gone
      simp only [apply, State.stageStep]
      by_cases here : k' = k ∧ j = i
      · obtain ⟨rfl, rfl⟩ := here
        simp
      · rw [set2_other _ _ here]
        exact inv.deleted k' j gone
    · intro k' j
      simp only [apply, State.stageStep]
      by_cases here : k' = k ∧ j = i
      · obtain ⟨rfl, rfl⟩ := here
        rw [set2_same]
        exact (inv.staged k' j).step (valid.stageSafe k' j) finish
      · rw [set2_other _ _ here]
        exact inv.staged k' j
  | deleteJournal k i =>
    have all := before
    simp [pre] at all
    refine ⟨inv.rows_kept later rfl, inv.snaps_kept later rfl, inv.journal_kept later rfl rfl,
      inv.ended, ?_, inv.staged⟩
    intro k' j gone
    simp only [apply] at gone
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      exact all.2.1
    · rw [set2_other _ _ here] at gone
      exact inv.deleted k' j gone
  | tick elapsed =>
    refine ⟨inv.rows_kept later rfl, inv.snaps_kept later rfl, ?_, ?_, inv.deleted, ?_⟩
    · intro k i c marker
      obtain ⟨closed, same, over⟩ := inv.journal k i c marker
      rw [(later k i).fixed closed]
      exact ⟨closed, same, over⟩
    · intro k i over
      exact inv.ended k i over
    · intro k i
      exact (inv.staged k i).step (valid.stageSafe k i) (e := .tick elapsed) (fun _ h => nomatch h)
  | reserve k i => exact inv.keep later rfl rfl rfl rfl rfl
  | promote k tok => exact inv.keep later rfl rfl rfl rfl rfl
  | reissue k i now =>
    cases row : s.sql.rows k i with
    | none => simpa only [apply, row] using inv
    | some r =>
      simp only [apply, row] at later ⊢
      exact inv.keep later rfl rfl rfl rfl rfl
  | guard k e => exact inv.keep later rfl rfl rfl rfl rfl
  | ack k i =>
    cases known : book s k i with
    | stored body incarnation upload =>
      simp only [apply, known] at later ⊢
      exact inv.keep later rfl rfl rfl rfl rfl
    | _ => simpa only [apply, known] using inv
  | release k i => exact inv.keep later rfl rfl rfl rfl rfl
  | orphan k i =>
    cases final : (book s k i).final with
    | none => simpa only [apply, final] using inv
    | some f =>
      obtain ⟨body, incarnation, upload⟩ := f
      simp only [apply, final] at later ⊢
      exact inv.keep later rfl rfl rfl rfl rfl
  | snapshot =>
    have rest := inv.life_kept (t := apply su s .snapshot) rfl rfl rfl
    refine ⟨inv.rows_kept later rfl, ?_, inv.journal_kept later rfl rfl, rest.1, rest.2.1,
      rest.2.2⟩
    intro x member k i
    simp only [apply] at member
    rcases List.mem_append.mp member with old | new
    · exact (inv.snaps x old k i).mono (later k i)
    · have same : x = ⟨s.sql, fun k => (s.guard k).done⟩ := by simpa using new
      subst same
      exact (inv.rows k i).mono (later k i)
  | restore index =>
    cases found : s.snaps[index]? with
    | none => simpa only [apply, found] using inv
    | some x =>
      simp only [apply, found] at later ⊢
      have member : x ∈ s.snaps := List.mem_of_getElem? found
      have rest := inv.life_kept
        (t := { s with sql := x.tables,
                       guard := fun k => Effect.apply (s.guard k) (.restoreSql (x.done k)) })
        rfl rfl rfl
      refine ⟨?_, inv.snaps_kept later rfl, inv.journal_kept later rfl rfl, rest.1, rest.2.1,
        rest.2.2⟩
      intro k i
      exact (inv.snaps x member k i).mono (later k i)

/-! ## The slot pool -/

/-- Changing one entry of a duplicate-free list changes the number of
entries that satisfy a test by that entry alone. -/
theorem count_update {α : Type} (f g : α → Bool) (a : α) :
    ∀ l : List α, l.Nodup → a ∈ l → (∀ b, b ≠ a → g b = f b) →
      (l.filter g).length + (if f a then 1 else 0) = (l.filter f).length + (if g a then 1 else 0)
  | [], _, member, _ => nomatch member
  | b :: rest, nodup, member, same => by
    obtain ⟨fresh, tail⟩ := List.nodup_cons.mp nodup
    by_cases here : b = a
    · subst here
      have equal : rest.filter g = rest.filter f := by
        refine List.filter_congr ?_
        intro c inside
        exact same c (fun h => fresh (h ▸ inside))
      simp only [List.filter_cons, equal]
      cases f b <;> cases g b <;> simp <;> omega
    · have inside : a ∈ rest := by
        rcases List.mem_cons.mp member with head | inside
        · exact absurd head.symm here
        · exact inside
      have ih := count_update f g a rest tail inside same
      simp only [List.filter_cons, same b here]
      cases f b <;> simp <;> omega

/-- Whether an identifier's row holds a slot. -/
def slotHeld (t : Tables) (p : Key × SessId) : Bool :=
  match t.rows p.1 p.2 with
  | some r => r.slot
  | none => false

/-- The number of rows holding a slot. -/
def Tables.held (t : Tables) : Nat :=
  (t.ids.filter (slotHeld t)).length

/-- The upload tables are consistent: each row is listed once, and free
slots plus held slots is the size of the pool. -/
structure Tables.Wf (su : Setup) (t : Tables) : Prop where
  /-- No identifier is listed twice. -/
  nodup : t.ids.Nodup
  /-- The listed identifiers are exactly those with a row. -/
  listed : ∀ k i, (t.rows k i).isSome = true ↔ (k, i) ∈ t.ids
  /-- The pool is conserved. -/
  conserve : t.free + t.held = su.slots

/-- No row transition takes a slot: a row that holds one afterwards held it
before. -/
theorem after_slot (tm : Timing) (r : Row) (op : Op) (held : (r.after tm op).slot = true) :
    r.slot = true := by
  cases op <;> first | exact held | cases held

/-- Replacing a row by one that holds no slot the old one did not hold
conserves the pool: a slot given up is returned in the same write. -/
theorem Tables.Wf.put {t : Tables} (wf : t.Wf su) {k : Key} {i : SessId} {r r' : Row}
    (row : t.rows k i = some r) (kept : r'.slot = true → r.slot = true) :
    (t.put k i r r').Wf su := by
  have member : (k, i) ∈ t.ids := (wf.listed k i).mp (by simp [row])
  refine ⟨wf.nodup, ?_, ?_⟩
  · intro k' j
    simp only [Tables.put]
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      simp [member]
    · rw [set2_other _ _ here]
      exact wf.listed k' j
  · have counted := count_update (slotHeld t) (slotHeld (t.put k i r r')) (k, i) t.ids wf.nodup
      member (by
        intro b other
        have apart : ¬(b.1 = k ∧ b.2 = i) := fun h => other (Prod.ext h.1 h.2)
        simp [slotHeld, Tables.put, set2_other _ _ apart])
    have before : slotHeld t (k, i) = r.slot := by simp [slotHeld, row]
    have after : slotHeld (t.put k i r r') (k, i) = r'.slot := by simp [slotHeld, Tables.put]
    rw [before, after] at counted
    have total := wf.conserve
    simp only [Tables.held] at total ⊢
    have ids : (t.put k i r r').ids = t.ids := rfl
    have free : (t.put k i r r').free = t.free + returned r r' := rfl
    rw [ids, free]
    unfold returned
    cases old : r.slot <;> cases new : r'.slot <;> simp [old, new] at counted kept ⊢ <;> omega

/-- An admission takes exactly one slot from the pool. -/
theorem Tables.Wf.admit {t : Tables} (wf : t.Wf su) {k : Key} {i : SessId} (r : Row)
    (fresh : t.rows k i = none) (available : 0 < t.free) (holds : r.slot = true) :
    Tables.Wf su ⟨set2 t.rows k i (some r), t.free - 1, (k, i) :: t.ids⟩ := by
  have absent : (k, i) ∉ t.ids := fun member => by
    have present := (wf.listed k i).mpr member
    simp [fresh] at present
  refine ⟨List.nodup_cons.mpr ⟨absent, wf.nodup⟩, ?_, ?_⟩
  · intro k' j
    by_cases here : k' = k ∧ j = i
    · obtain ⟨rfl, rfl⟩ := here
      simp
    · have apart : (k', j) ≠ (k, i) := fun h => here ⟨congrArg Prod.fst h, congrArg Prod.snd h⟩
      simp only [set2_other _ _ here, List.mem_cons, apart, false_or]
      exact wf.listed k' j
  · have equal : t.ids.filter (slotHeld ⟨set2 t.rows k i (some r), t.free - 1, (k, i) :: t.ids⟩) =
        t.ids.filter (slotHeld t) := by
      refine List.filter_congr ?_
      intro b inside
      have apart : ¬(b.1 = k ∧ b.2 = i) := fun h => absent (by
        have same : b = (k, i) := Prod.ext h.1 h.2
        exact same ▸ inside)
      simp [slotHeld, set2_other _ _ apart]
    have total := wf.conserve
    simp only [Tables.held] at total ⊢
    have head : slotHeld ⟨set2 t.rows k i (some r), t.free - 1, (k, i) :: t.ids⟩ (k, i) = true := by
      simp [slotHeld, holds]
    simp only [List.filter_cons, head, ite_true, List.length_cons, equal]
    omega

/-- The pool is conserved in the live tables and in every backup. -/
structure Pool (su : Setup) (s : State) : Prop where
  /-- The live tables are consistent. -/
  live : s.sql.Wf su
  /-- Every backup's tables are consistent. -/
  snaps : ∀ x ∈ s.snaps, x.tables.Wf su

/-- The empty state has a full, consistent pool. -/
theorem Pool.init (su : Setup) : Pool su (.init su) where
  live := ⟨List.nodup_nil, fun _ _ => by simp [State.init], rfl⟩
  snaps := fun _ member => nomatch member

/-- Every step conserves the pool. A restore does because a backup holds the
rows and the pool together. -/
theorem Pool.step (inv : Pool su s) {e : Event} (allowed : Allowed su s e) :
    Pool su (apply su s e) := by
  obtain ⟨before, own, _⟩ := allowed
  cases e with
  | admit k i declared pins now =>
    have all := before
    simp [pre] at all
    exact ⟨inv.live.admit _ all.1 all.2.2 rfl, inv.snaps⟩
  | sql k i op =>
    cases row : s.sql.rows k i with
    | none => simpa only [apply, row] using inv
    | some r =>
      simp only [apply, row]
      exact ⟨inv.live.put row (after_slot su.cfg.tm r op), inv.snaps⟩
  | adopt k i incarnation upload =>
    cases row : s.sql.rows k i with
    | none => simpa only [apply, row] using inv
    | some r =>
      simp only [apply, row]
      exact ⟨inv.live.put row (fun h => nomatch h), inv.snaps⟩
  | reissue k i now =>
    cases row : s.sql.rows k i with
    | none => simpa only [apply, row] using inv
    | some r =>
      simp only [apply, row]
      exact ⟨inv.live, inv.snaps⟩
  | ack k i =>
    simp only [apply]
    split <;> exact ⟨inv.live, inv.snaps⟩
  | orphan k i =>
    simp only [apply]
    split <;> exact ⟨inv.live, inv.snaps⟩
  | snapshot =>
    refine ⟨inv.live, ?_⟩
    intro x member
    simp only [apply] at member
    rcases List.mem_append.mp member with old | new
    · exact inv.snaps x old
    · have same : x = ⟨s.sql, fun k => (s.guard k).done⟩ := by simpa using new
      subst same
      exact inv.live
  | restore index =>
    cases found : s.snaps[index]? with
    | none => simpa only [apply, found] using inv
    | some x =>
      simp only [apply, found]
      exact ⟨inv.snaps x (List.mem_of_getElem? found), inv.snaps⟩
  | _ => exact ⟨inv.live, inv.snaps⟩

/-! ## The invariant -/

/-- What holds in every reachable state of the whole protocol. -/
structure Inv (su : Setup) (s : State) : Prop where
  /-- The guards and the closure records. -/
  core : Core su s
  /-- Who may write each key. -/
  tokens : Tokens su s
  /-- The rows, the journals, and the staging uploads agree with the
  guards. -/
  agree : Agree su s
  /-- The slot pool is conserved. -/
  pool : Pool su s

/-- The empty state satisfies the invariant. -/
theorem Inv.init (su : Setup) : Inv su (.init su) :=
  ⟨.init su, .init su, .init su, .init su⟩

/-- Every step keeps the invariant, a database restore included. -/
theorem Inv.step (valid : su.Valid) (inv : Inv su s) {e : Event} (allowed : Allowed su s e) :
    Inv su (apply su s e) :=
  ⟨inv.core.step valid allowed, inv.tokens.step valid inv.core allowed,
    inv.agree.step valid inv.core inv.tokens allowed, inv.pool.step allowed⟩

/-- The invariant holds in every reachable state. -/
theorem Inv.reach (valid : su.Valid) (run : Star (Step su) (.init su) s) : Inv su s := by
  refine Star.invariant (inv := Inv su) ?_ run (.init su)
  rintro a b inv ⟨e, allowed, rfl⟩
  exact inv.step valid allowed

/-- The invariant holds along any run from a state that satisfies it. -/
theorem Inv.along (valid : su.Valid) (inv : Inv su s) {t : State} (run : Star (Step su) s t) :
    Inv su t := by
  refine Star.invariant (inv := Inv su) ?_ run inv
  rintro a b held ⟨e, allowed, rfl⟩
  exact held.step valid allowed

end Hub.Upload.Whole
