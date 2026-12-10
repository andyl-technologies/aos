import Hub.Base

/-!
# Checked batches

Every Hub mutation reaches the database as a *checked batch*: a fixed list of
statements run in one transaction, each optionally asserting the exact number
of rows it affected. If any statement's count differs from the count it
asserts, the transaction rolls back and nothing is written. A batch cannot read
a value and branch on it, so everything the mutation depends on is a `WHERE`
predicate of one of its statements, checked through that statement's row
count.

## The model

The database is an abstract state `σ`. A statement (`Stmt`) is two functions
of the state it runs in:

* `write`: the state after the statement. A statement whose `WHERE` matches
  nothing writes nothing, and that is part of `write`.
* `guard`: whether the statement's row count equals the count the batch
  asserts for it. A statement with no assertion has the guard `true`.

`Batch.run` runs the statements in order, each against the state its
predecessors left, and stops at the first failed guard. It returns the
committed state, or `none` for a rollback. `Batch.commit` is the database
afterwards: the committed state, or the state before the batch.

## What an implementer must do

* Express every precondition of a mutation as a guard of a statement in the
  same batch. A check made by a query before the batch is advice; only the
  guard decides.
* Give every statement that carries a precondition an exact expected row
  count. A statement without one can match nothing and the batch still
  commits.
* Treat a failed batch as "nothing happened" (`Batch.commit_unchanged`) and a
  committed one as "every guard held, in order" (`Batch.run_eq_some_iff`).

## The final assertion

A second way to make a batch all-or-nothing does not rely on a row-count
mismatch aborting it. Every statement runs whether or not earlier ones matched,
and the batch ends with a statement that is always attempted and inserts an
assertion row. The row's `ok` column is computed from the final state, and a
`CHECK (ok = 1)` constraint fails the batch when it is false. A constraint
failure is an SQL error, and an SQL error rolls back a transaction on every
engine.

`Batch.runAsserted` is that form: apply every write, then test the assertion.
`Batch.runAsserted_eq_run` proves it commits exactly when the per-statement
form does, and with the same result, provided the assertion can see what each
statement did. Each statement has a `mark`, a fact about the state that the
final assertion tests, and:

* the marks are false before the batch (`fresh`): nothing is yet attributed
  to this batch;
* a statement's write makes its mark true exactly when its guard held
  (`Marked.Exact`);
* no statement changes another statement's mark (`Marked.Apart`).

The Hub meets these by starting such a batch with the insertion of a *claim*
row under a unique key, stamping every row a later statement writes with the
claim, and adding "the claim exists and owns the guard row" to every later
`WHERE`. A row stamped with a new claim cannot predate the batch, which gives
`fresh`. A statement gated that way writes nothing when its predicate is
false (`Stmt.gated`), so its mark, "the expected number of rows carry this
claim", is exact as soon as its write sets it (`Batch.gated_exact`). The
assertion then tests the claim and every expected final count.

The specification requires both forms together for the multi-row mutations
that advance a guard row: per-statement counts wherever the engine reports
them, and the final assertion as the check that holds on every engine.

## Replay

A batch whose commit makes its own guards false cannot commit twice.
`Batch.commit_idempotent` states the consequence: sending the same batch
again, after a lost reply or a crash, leaves the database as the first commit
left it. A batch led by the insertion of a unique claim has this shape.

## Theorems

* `Batch.run_eq_some_iff`: a batch commits exactly when every guard holds in
  the state its predecessors left, and the result is every write applied in
  order.
* `Batch.run_eq_none_iff`: a batch rolls back exactly when some guard fails.
* `Batch.firstFailure_eq_none_iff`: no statement fails exactly when every
  guard holds.
* `Batch.firstFailure_spec`: the reported failing statement is the first
  whose guard fails; every earlier guard held.
* `Batch.run_append`: a batch run in two parts is the first part, then the
  second from where the first ended.
* `Batch.commit_unchanged`: a rolled-back batch leaves the database
  unchanged.
* `Batch.commit_all_or_nothing`: after a batch the database is either
  untouched or holds every write.
* `Batch.commit_idempotent`: a batch that falsifies its own guards changes
  the database at most once however often it is sent.
* `Batch.mark_writes`: statements that leave a mark alone leave it alone
  together.
* `Batch.assertion_iff_holds`: the final assertion is true exactly when every
  guard held.
* `Batch.runAsserted_eq_run`: a batch closed by a final assertion commits the
  same state, under the same conditions, as the per-statement form.
* `Batch.gated_exact`: a statement that writes only under its own predicate
  has an exact mark as soon as its write sets the mark.
-/

namespace Hub.Sql

/-- One statement of a batch, as two functions of the state it runs in. -/
structure Stmt (σ : Type) where
  /-- Whether the row count the statement reports equals the count the batch
  asserts for it. A statement with no assertion always passes. -/
  guard : σ → Bool
  /-- The state after the statement. A statement that matches no row returns
  the state unchanged. -/
  write : σ → σ

namespace Stmt

variable {σ : Type}

/-- A statement that affects `rows s` rows in state `s`, with the exact count
the batch asserts, or `none` for a statement the batch does not check. -/
def counted (rows : σ → Nat) (expect : Option Nat) (write : σ → σ) : Stmt σ :=
  { guard := fun s =>
      match expect with
      | some n => rows s == n
      | none => true
    write }

/-- A statement whose `WHERE` is `gate` and which is asserted to match: it
performs `write` when the gate holds and nothing otherwise. -/
def gated (gate : σ → Bool) (write : σ → σ) : Stmt σ :=
  { guard := gate
    write := fun s => if gate s then write s else s }

end Stmt

namespace Batch

variable {σ : Type}

/-! ## Running a batch -/

/-- Runs a batch: each statement against the state its predecessors left,
stopping at the first failed guard. `none` is a rollback. -/
def run : List (Stmt σ) → σ → Option σ
  | [], s => some s
  | st :: rest, s => if st.guard s then run rest (st.write s) else none

/-- Every write of the batch applied in order, guards ignored. -/
def writes : List (Stmt σ) → σ → σ
  | [], s => s
  | st :: rest, s => writes rest (st.write s)

/-- Every guard holds in the state its predecessors left. -/
def Holds : List (Stmt σ) → σ → Prop
  | [], _ => True
  | st :: rest, s => st.guard s = true ∧ Holds rest (st.write s)

/-- The position of the first statement whose guard fails, if any. -/
def firstFailure : List (Stmt σ) → σ → Option Nat
  | [], _ => none
  | st :: rest, s =>
    if st.guard s then (firstFailure rest (st.write s)).map (· + 1) else some 0

/-- The database after the batch: the committed state, or the state before
it when the batch rolled back. -/
def commit (batch : List (Stmt σ)) (s : σ) : σ :=
  (run batch s).getD s

/-- A batch commits exactly when every guard holds in the state its
predecessors left, and the committed state is every write applied in order. -/
theorem run_eq_some_iff {batch : List (Stmt σ)} {s t : σ} :
    run batch s = some t ↔ Holds batch s ∧ t = writes batch s := by
  induction batch generalizing s with
  | nil => simp [run, Holds, writes, eq_comm]
  | cons st rest ih => cases h : st.guard s <;> simp [run, Holds, writes, h, ih]

/-- No statement fails exactly when every guard holds. -/
theorem firstFailure_eq_none_iff {batch : List (Stmt σ)} {s : σ} :
    firstFailure batch s = none ↔ Holds batch s := by
  induction batch generalizing s with
  | nil => simp [firstFailure, Holds]
  | cons st rest ih => cases h : st.guard s <;> simp [firstFailure, Holds, h, ih]

/-- A batch rolls back exactly when some guard fails. -/
theorem run_eq_none_iff {batch : List (Stmt σ)} {s : σ} :
    run batch s = none ↔ ¬ Holds batch s := by
  constructor
  · intro none holds
    have committed := run_eq_some_iff.mpr ⟨holds, rfl⟩
    rw [none] at committed
    cases committed
  · intro fails
    cases h : run batch s with
    | none => rfl
    | some t => exact absurd (run_eq_some_iff.mp h).1 fails

/-- The reported failing statement is the first whose guard fails: every
statement before it passed, and it failed in the state they left. -/
theorem firstFailure_spec {batch : List (Stmt σ)} {s : σ} {i : Nat}
    (h : firstFailure batch s = some i) :
    ∃ st, batch[i]? = some st ∧ Holds (batch.take i) s ∧
      st.guard (writes (batch.take i) s) = false := by
  induction batch generalizing s i with
  | nil => simp [firstFailure] at h
  | cons st rest ih =>
    cases hg : st.guard s with
    | false =>
      simp only [firstFailure, hg, Bool.false_eq_true, ite_false, Option.some.injEq] at h
      subst h
      exact ⟨st, rfl, trivial, hg⟩
    | true =>
      simp only [firstFailure, hg, ite_true, Option.map_eq_some_iff] at h
      obtain ⟨j, hj, rfl⟩ := h
      obtain ⟨found, at_j, held, failed⟩ := ih hj
      exact ⟨found, by simpa using at_j, ⟨hg, held⟩, failed⟩

/-- A batch run in two parts is the first part, then the second from where
the first ended. -/
theorem run_append (first second : List (Stmt σ)) (s : σ) :
    run (first ++ second) s = (run first s).bind (run second) := by
  induction first generalizing s with
  | nil => rfl
  | cons st rest ih => cases h : st.guard s <;> simp [run, h, ih]

/-! ## All or nothing -/

/-- A rolled-back batch leaves the database unchanged. -/
theorem commit_unchanged {batch : List (Stmt σ)} {s : σ} (h : run batch s = none) :
    commit batch s = s := by
  simp [commit, h]

/-- After a batch the database is either untouched, because a guard failed,
or holds every write, because every guard held. There is no state in
between. -/
theorem commit_all_or_nothing (batch : List (Stmt σ)) (s : σ) :
    (¬ Holds batch s ∧ commit batch s = s) ∨
      (Holds batch s ∧ commit batch s = writes batch s) := by
  cases h : run batch s with
  | none => exact .inl ⟨run_eq_none_iff.mp h, commit_unchanged h⟩
  | some t =>
    obtain ⟨holds, rfl⟩ := run_eq_some_iff.mp h
    exact .inr ⟨holds, by simp [commit, h]⟩

/-- A batch whose commit falsifies its own guards changes the database at
most once: sending it again leaves the state the first commit produced. -/
theorem commit_idempotent {batch : List (Stmt σ)}
    (once : ∀ s, Holds batch s → ¬ Holds batch (writes batch s)) (s : σ) :
    commit batch (commit batch s) = commit batch s := by
  rcases commit_all_or_nothing batch s with ⟨_, same⟩ | ⟨holds, wrote⟩
  · rw [same, same]
  · rw [wrote]
    exact commit_unchanged (run_eq_none_iff.mpr (once s holds))

/-! ## The final assertion -/

/-- A statement together with the fact the final assertion tests to learn
that the statement did its work. -/
structure Marked (σ : Type) where
  /-- The statement. -/
  stmt : Stmt σ
  /-- The trace the statement leaves, such as "the expected number of rows
  carry this batch's claim". -/
  mark : σ → Bool

/-- The statement's write makes its mark true exactly when its guard held,
and never clears it. -/
def Marked.Exact (m : Marked σ) : Prop :=
  ∀ s, m.mark (m.stmt.write s) = (m.mark s || m.stmt.guard s)

/-- Neither statement changes the other's mark. -/
def Marked.Apart (m n : Marked σ) : Prop :=
  (∀ s, m.mark (n.stmt.write s) = m.mark s) ∧ (∀ s, n.mark (m.stmt.write s) = n.mark s)

/-- The statements of a marked batch. -/
def stmts (batch : List (Marked σ)) : List (Stmt σ) :=
  batch.map (·.stmt)

/-- The value of the assertion row's `ok` column: every mark is present. -/
def assertion (batch : List (Marked σ)) (s : σ) : Bool :=
  batch.all (·.mark s)

/-- Runs a batch whose only check is the final assertion: every statement is
attempted, then the assertion row is inserted, and its constraint rolls the
batch back when the assertion is false. -/
def runAsserted (batch : List (Marked σ)) (s : σ) : Option σ :=
  if assertion batch (writes (stmts batch) s) then some (writes (stmts batch) s) else none

/-- Statements that each leave a mark alone leave it alone together. -/
theorem mark_writes {mark : σ → Bool} {batch : List (Stmt σ)}
    (alone : ∀ st ∈ batch, ∀ s, mark (st.write s) = mark s) (s : σ) :
    mark (writes batch s) = mark s := by
  induction batch generalizing s with
  | nil => rfl
  | cons st rest ih =>
    simp only [writes]
    rw [ih (fun n mem => alone n (List.mem_cons_of_mem _ mem)), alone st List.mem_cons_self]

/-- When the marks start false, are exact, and are kept apart, the final
assertion is true exactly when every guard held in sequence. -/
theorem assertion_iff_holds {batch : List (Marked σ)} {s : σ}
    (exact : ∀ m ∈ batch, m.Exact) (apart : batch.Pairwise Marked.Apart)
    (fresh : ∀ m ∈ batch, m.mark s = false) :
    assertion batch (writes (stmts batch) s) = true ↔ Holds (stmts batch) s := by
  induction batch generalizing s with
  | nil => simp [assertion, stmts, Holds]
  | cons m rest ih =>
    obtain ⟨apart_head, apart_rest⟩ := List.pairwise_cons.mp apart
    -- The rest of the batch does not touch the head's mark, so after the
    -- whole batch it is what the head's own write made it.
    have head_mark : m.mark (writes (stmts rest) (m.stmt.write s)) = m.stmt.guard s := by
      have kept := mark_writes (mark := m.mark) (batch := stmts rest) (by
        intro st mem t
        obtain ⟨n, n_mem, rfl⟩ := List.mem_map.mp mem
        exact (apart_head n n_mem).1 t) (m.stmt.write s)
      rw [kept, exact m List.mem_cons_self s, fresh m List.mem_cons_self, Bool.false_or]
    -- The head does not touch the marks of the rest, so they are still
    -- false when the rest begins.
    have rest_iff := ih (s := m.stmt.write s)
      (fun n mem => exact n (List.mem_cons_of_mem _ mem)) apart_rest
      (fun n mem => by
        rw [(apart_head n mem).2 s]
        exact fresh n (List.mem_cons_of_mem _ mem))
    simp only [assertion, stmts, List.map_cons, writes, List.all_cons, Bool.and_eq_true,
      Holds] at head_mark rest_iff ⊢
    rw [head_mark, rest_iff]

/-- A batch closed by a final assertion commits exactly when the same batch
with per-statement row counts does, and commits the same state. The assertion
pattern is as strong as checking every count. -/
theorem runAsserted_eq_run {batch : List (Marked σ)} {s : σ}
    (exact : ∀ m ∈ batch, m.Exact) (apart : batch.Pairwise Marked.Apart)
    (fresh : ∀ m ∈ batch, m.mark s = false) :
    runAsserted batch s = run (stmts batch) s := by
  have iff := assertion_iff_holds exact apart fresh
  cases h : assertion batch (writes (stmts batch) s) with
  | true =>
    simp only [runAsserted, h, ite_true]
    exact (run_eq_some_iff.mpr ⟨iff.mp h, rfl⟩).symm
  | false =>
    simp only [runAsserted, h, Bool.false_eq_true, ite_false]
    refine (run_eq_none_iff.mpr fun holds => ?_).symm
    rw [iff.mpr holds] at h
    cases h

/-- A statement that writes only under its own predicate has an exact mark
as soon as its write sets the mark. This is what gating every statement of a
batch on the batch's claim buys: a statement whose predicate is false leaves
no trace the assertion could mistake for success. -/
theorem gated_exact {gate mark : σ → Bool} {write : σ → σ}
    (sets : ∀ s, gate s = true → mark (write s) = true) :
    (Marked.mk (Stmt.gated gate write) mark).Exact := by
  intro s
  cases h : gate s with
  | true => simp [Stmt.gated, h, sets s h]
  | false => simp [Stmt.gated, h]

end Batch

end Hub.Sql
