import Hub.Sql.Batch
import Hub.Sql.Guard

/-!
# Concurrent transactions under two isolation levels

The Hub runs on three database engines. SQLite and a Durable Object's SQLite
run transactions one at a time. PostgreSQL runs them concurrently, and the Hub
sets no isolation level, so PostgreSQL's default applies: each *statement*
reads a snapshot taken when the statement starts. A guard that reads a row the
statement does not itself lock is therefore evaluated against a snapshot, and a
transaction that commits a moment later can make it false before this
transaction commits.

Every other module of the model treats one transaction as one atomic step.
This module states when that is justified, and proves it.

## The model

A transaction (`Txn`) has:

* `locks`: the rows it locks in its first statements, before it reads
  anything else (`SELECT ... FOR UPDATE`, or a no-op update that must affect
  one row). Two transactions that share a lock never overlap: the second waits
  for the first to finish, and what it reads afterwards includes everything
  the first committed.
* `observed`: the guards it reads from a snapshot. They are evaluated when
  the transaction begins.
* `backed`: the guards evaluated against the newest committed state while the
  transaction holds the rows they read, so they are true at the moment of
  commit. A version comparison on a row the same statement updates is one. An
  insert against a unique key is one.
* `write`: what it does to the database, applied at commit.

A schedule is a list of events over a fixed list of transactions, named by
position. `begin i` takes transaction `i`'s locks and evaluates its observed
guards; it waits (the event does nothing but is logged) while a transaction
sharing a lock is in flight. `commit i` evaluates the backed guards against
the current state and, if every guard held, applies the write; otherwise the
transaction rolls back. `abort i` is a rollback for any other reason: a
dropped connection, a crash, a deadlock victim.

`run` executes a schedule under one of two readings (`Mode`):

* `serializable`: the observed guards are evaluated again at commit. This is
  what the atomic model assumes, and what SQLite and a Durable Object give.
* `statementSnapshot`: the commit uses what the observed guards answered at
  `begin`. This is PostgreSQL at its default level.

`Serial` is the atomic model itself: one step runs one whole transaction, all
guards and the write, against one state.

## When the atomic model is justified

`snapshot_serial` proves that every statement-snapshot run takes only atomic
steps, provided every ordered pair of distinct transactions `(t, u)` satisfies
one of three conditions (`Discipline`):

* `Stable t u`: `u`'s write cannot make `t`'s observed guards false. Reads of
  immutable rows and of monotone facts are stable.
* `t` and `u` share a lock. They never overlap.
* `Fenced epoch t u`: both of `t`'s guard sets pin a counter to one value, and
  `u`'s write advances that counter. If `u` commits while `t` is in flight,
  `t`'s compare-and-swap fails. This is the Hub's epoch row.

So a transaction may be modelled as one atomic step when each of its guards is
evaluated at commit, is stable, or is protected by a lock or counter it shares
with every transaction that could falsify it. `Hub.Sql.Guard` names these
cases; `guarded_serial` is the same theorem for transactions built from guards
tagged with that vocabulary. A guard tagged `observed` is exactly one for which
none of the three conditions is claimed, and `Hub.Sql.WriteSkew` shows what
happens to it.

## What an implementer must do

* A lock counts only if the statement that takes it precedes every statement
  that reads the facts it protects. A row locked or compared later in the
  batch does not stop an earlier statement from having read a stale snapshot.
* A value a transaction writes must be a parameter or come from a row it
  holds. A value copied from an unlocked row in the same batch is an observed
  read of that row.
* To exclude two transactions that each must see the other's row absent, make
  both compare-and-swap one existing row and advance its version
  (`cas_at_most_one`), or make both lock it first. A unique key on the
  conflicting rows themselves does the same (`latch_at_most_one`).

## Assumptions

* A statement's own predicate on the row it updates is evaluated against the
  newest committed version of that row, and the row stays locked until commit.
* A unique constraint is enforced against concurrent uncommitted inserts: the
  later insert waits and then fails.
* A row lock is released when its transaction commits or rolls back, and a
  lost connection rolls its transaction back.

These hold for PostgreSQL, MySQL/InnoDB, and trivially for the serial engines.
They are carried by the definition of `step`.

## Theorems

* `Txn.conflicts_iff`, `Txn.conflicts_comm`: two transactions conflict when
  they share a lock, in either order.
* `mem_release`: releasing a transaction removes its entries and no others.
* `step_effect`: every event begins a transaction, commits one whose guards
  held, or writes nothing.
* `step_abort_releases`: after `abort`, the transaction is no longer in
  flight and the database is unchanged.
* `free_iff`: a transaction that need not wait shares no lock with any
  transaction in flight.
* `serializable_serial`: a serializable run takes only atomic steps.
* `Sound.start`, `Sound.step`: in every run that keeps the discipline, an
  observation recorded as true is still true or its transaction can no longer
  commit, and transactions in flight share no lock.
* `snapshot_serial_from`, `snapshot_serial`: under a `Discipline`, a
  statement-snapshot run takes only atomic steps.
* `snapshot_invariant`: under a `Discipline`, a property every atomic step
  preserves holds after every statement-snapshot run.
* `Discipline.ofStable`: pairwise stability is a discipline.
* `Discipline.ofUnobserved`: transactions with no observed guards form a
  discipline.
* `latch_at_most_one`: among transactions that each require a latch open and
  close it, at most one commits, under either mode.
* `cas_at_most_one`: among transactions that each compare-and-swap one
  version from the same value, at most one commits, under either mode.
* `guarded_serial`: transactions built from guards none of which is
  `observed`, whose `stableFact` guards are stable, refine the atomic model.
* `Txn.ofBatch_atomic`: a checked batch with no snapshot reads commits as one
  atomic step exactly when the batch commits.
-/

namespace Hub.Sql

variable {κ σ : Type}

/-! ## Transactions -/

/-- One transaction: the rows it locks first, the guards it reads from a
snapshot, the guards true at commit, and its write. `κ` names lockable rows. -/
structure Txn (κ σ : Type) where
  /-- The rows locked before anything else is read. -/
  locks : List κ
  /-- The guards read from the snapshot taken when the transaction begins. -/
  observed : σ → Bool
  /-- The guards evaluated against the committed state at commit. -/
  backed : σ → Bool
  /-- The write applied at commit. -/
  write : σ → σ

namespace Txn

/-- One whole transaction as a single atomic step: every guard holds in the
state the write is applied to. -/
def Atomic (t : Txn κ σ) (s s' : σ) : Prop :=
  t.observed s = true ∧ t.backed s = true ∧ s' = t.write s

/-- A checked batch that reads nothing from a snapshot, as a transaction: its
guards are the batch's guards and its write is the batch's writes. -/
def ofBatch (locks : List κ) (batch : List (Stmt σ)) : Txn κ σ :=
  { locks
    observed := fun _ => true
    backed := fun s => (Batch.run batch s).isSome
    write := fun s => Batch.commit batch s }

/-- A checked batch with no snapshot reads commits as one atomic step exactly
when the batch commits, and to the batch's result. -/
theorem ofBatch_atomic (locks : List κ) (batch : List (Stmt σ)) (s s' : σ) :
    (ofBatch locks batch).Atomic s s' ↔ Batch.run batch s = some s' := by
  cases h : Batch.run batch s <;> simp [Atomic, ofBatch, Batch.commit, h, eq_comm]

variable [DecidableEq κ]

/-- Whether two transactions share a lock. -/
def conflicts (t u : Txn κ σ) : Bool :=
  t.locks.any fun k => u.locks.contains k

/-- Two transactions conflict when some row is locked by both. -/
theorem conflicts_iff (t u : Txn κ σ) :
    t.conflicts u = true ↔ ∃ k, k ∈ t.locks ∧ k ∈ u.locks := by
  simp [conflicts]

/-- Sharing a lock is symmetric. -/
theorem conflicts_comm (t u : Txn κ σ) : t.conflicts u = u.conflicts t := by
  rw [Bool.eq_iff_iff, conflicts_iff, conflicts_iff]
  constructor <;> exact fun ⟨k, a, b⟩ => ⟨k, b, a⟩

end Txn

/-- The atomic model: one step runs one whole transaction. -/
def Serial (txns : List (Txn κ σ)) (s s' : σ) : Prop :=
  ∃ t, t ∈ txns ∧ t.Atomic s s'

/-! ## Schedules -/

/-- How a commit learns whether the observed guards hold. -/
inductive Mode where
  /-- They are evaluated again at commit. -/
  | serializable
  /-- The answer from `begin` is used. -/
  | statementSnapshot
  deriving DecidableEq, Repr

/-- The observed-guard answer a commit uses: the one recorded at `begin`, or
the one true now. -/
def Mode.observation : Mode → Bool → Bool → Bool
  | .serializable, _, now => now
  | .statementSnapshot, seen, _ => seen

/-- One event of a schedule. Transactions are named by position. -/
inductive Event where
  /-- The transaction takes its locks and evaluates its observed guards. -/
  | begin (i : Nat)
  /-- The transaction evaluates its backed guards and commits or rolls back. -/
  | commit (i : Nat)
  /-- The transaction rolls back: its connection dropped, or its process
  crashed, or the database chose it as a deadlock victim. -/
  | abort (i : Nat)
  deriving DecidableEq, Repr

/-- The database together with the transactions in flight. -/
structure Conc (σ : Type) where
  /-- The committed state. -/
  db : σ
  /-- The transactions in flight, each with what its observed guards answered
  when it began. -/
  pending : List (Nat × Bool)
  /-- The transactions that committed, in commit order. -/
  committed : List Nat
  /-- The transactions that rolled back, in order. -/
  aborted : List Nat
  /-- The `begin` events that had to wait for a lock, in order. -/
  waited : List Nat
  deriving DecidableEq, Repr

/-- A database with nothing in flight. -/
def Conc.start (s : σ) : Conc σ :=
  { db := s, pending := [], committed := [], aborted := [], waited := [] }

variable [DecidableEq κ]

/-- Whether transaction `i` must wait: it is already in flight, or a
transaction in flight shares a lock with it. -/
def blocked (txns : List (Txn κ σ)) (pending : List (Nat × Bool)) (i : Nat) (t : Txn κ σ) :
    Bool :=
  pending.any fun p =>
    p.1 == i ||
      match txns[p.1]? with
      | some u => t.conflicts u
      | none => false

/-- The pending entries of every transaction but `i`. -/
def release (pending : List (Nat × Bool)) (i : Nat) : List (Nat × Bool) :=
  pending.filter fun p => p.1 != i

/-- One event. An event that does not apply (an unknown transaction, a commit
of a transaction not in flight) changes nothing. -/
def step (mode : Mode) (txns : List (Txn κ σ)) (c : Conc σ) : Event → Conc σ
  | .begin i =>
    match txns[i]? with
    | none => c
    | some t =>
      if blocked txns c.pending i t then { c with waited := c.waited ++ [i] }
      else { c with pending := (i, t.observed c.db) :: c.pending }
  | .commit i =>
    match txns[i]?, c.pending.find? (fun p => p.1 == i) with
    | some t, some p =>
      if mode.observation p.2 (t.observed c.db) && t.backed c.db then
        { c with db := t.write c.db, pending := release c.pending i,
                 committed := c.committed ++ [i] }
      else { c with pending := release c.pending i, aborted := c.aborted ++ [i] }
    | _, _ => c
  | .abort i =>
    match c.pending.find? (fun p => p.1 == i) with
    | some _ => { c with pending := release c.pending i, aborted := c.aborted ++ [i] }
    | none => c

/-- Runs a schedule. -/
def run (mode : Mode) (txns : List (Txn κ σ)) (c : Conc σ) (events : List Event) : Conc σ :=
  events.foldl (step mode txns) c

/-- Whether a schedule leaves the same database under both modes. -/
def agree [DecidableEq σ] (txns : List (Txn κ σ)) (s : σ) (events : List Event) : Bool :=
  decide ((run .statementSnapshot txns (.start s) events).db =
    (run .serializable txns (.start s) events).db)

/-! ## What one event can do -/

/-- The three things an event can do: put a transaction in flight, commit
one, or leave the database and the commit log alone. -/
inductive Effect (mode : Mode) (txns : List (Txn κ σ)) (c c' : Conc σ) : Prop where
  /-- A transaction began without waiting. -/
  | began (i : Nat) (t : Txn κ σ) (found : txns[i]? = some t)
      (free : blocked txns c.pending i t = false) (db : c'.db = c.db)
      (pending : c'.pending = (i, t.observed c.db) :: c.pending)
      (committed : c'.committed = c.committed)
  /-- A transaction in flight committed: the observation its mode uses held,
  and its backed guards held in the current state. -/
  | committed (i : Nat) (t : Txn κ σ) (seen : Bool) (found : txns[i]? = some t)
      (flying : (i, seen) ∈ c.pending)
      (observed : mode.observation seen (t.observed c.db) = true)
      (backed : t.backed c.db = true) (db : c'.db = t.write c.db)
      (pending : c'.pending = release c.pending i)
      (committed : c'.committed = c.committed ++ [i])
  /-- Nothing was written: a wait, a rollback, or an event that did not
  apply. -/
  | idle (db : c'.db = c.db) (committed : c'.committed = c.committed)
      (pending : ∀ p, p ∈ c'.pending → p ∈ c.pending)

/-- An entry that survives a release was in flight and is another
transaction's. -/
theorem mem_release {pending : List (Nat × Bool)} {i : Nat} {p : Nat × Bool} :
    p ∈ release pending i ↔ p ∈ pending ∧ p.1 ≠ i := by
  simp [release]

/-- Every event has one of the three effects. -/
theorem step_effect (mode : Mode) (txns : List (Txn κ σ)) (c : Conc σ) (e : Event) :
    Effect mode txns c (step mode txns c e) := by
  cases e with
  | «begin» i =>
    cases found : txns[i]? with
    | none =>
      simp only [step, found]
      exact .idle rfl rfl fun _ mem => mem
    | some t =>
      cases free : blocked txns c.pending i t with
      | true =>
        simp only [step, found, free, ite_true]
        exact .idle rfl rfl fun _ mem => mem
      | false =>
        simp only [step, found, free, Bool.false_eq_true, ite_false]
        exact .began i t found free rfl rfl rfl
  | commit i =>
    cases found : txns[i]? with
    | none =>
      simp only [step, found]
      exact .idle rfl rfl fun _ mem => mem
    | some t =>
      cases flying : c.pending.find? (fun p => p.1 == i) with
      | none =>
        simp only [step, found, flying]
        exact .idle rfl rfl fun _ mem => mem
      | some p =>
        have same : p.1 = i := by simpa using List.find?_some flying
        have mem : (i, p.2) ∈ c.pending := by
          have := List.mem_of_find?_eq_some flying
          rwa [← same]
        cases ok : mode.observation p.2 (t.observed c.db) && t.backed c.db with
        | true =>
          simp only [step, found, flying, ok, ite_true]
          rw [Bool.and_eq_true] at ok
          exact .committed i t p.2 found mem ok.1 ok.2 rfl rfl rfl
        | false =>
          simp only [step, found, flying, ok, Bool.false_eq_true, ite_false]
          exact .idle rfl rfl fun _ mem => (mem_release.mp mem).1
  | abort i =>
    cases flying : c.pending.find? (fun p => p.1 == i) with
    | none =>
      simp only [step, flying]
      exact .idle rfl rfl fun _ mem => mem
    | some p =>
      simp only [step, flying]
      exact .idle rfl rfl fun _ mem => (mem_release.mp mem).1

/-- After `abort`, the transaction is no longer in flight and the database is
unchanged. A lock is never held past a rollback, so a waiting transaction can
always be let through. -/
theorem step_abort_releases (mode : Mode) (txns : List (Txn κ σ)) (c : Conc σ) (i : Nat) :
    (step mode txns c (.abort i)).db = c.db ∧
      ∀ seen, (i, seen) ∉ (step mode txns c (.abort i)).pending := by
  cases flying : c.pending.find? (fun p => p.1 == i) with
  | none =>
    simp only [step, flying, true_and]
    intro seen mem
    have := List.find?_eq_none.mp flying (i, seen) mem
    simp at this
  | some p =>
    simp only [step, flying, true_and]
    intro seen mem
    exact (mem_release.mp mem).2 rfl

/-- What `blocked = false` says about each transaction in flight. -/
theorem free_iff {txns : List (Txn κ σ)} {pending : List (Nat × Bool)} {i : Nat}
    {t : Txn κ σ} (free : blocked txns pending i t = false) {p : Nat × Bool}
    (mem : p ∈ pending) :
    p.1 ≠ i ∧ ∀ u, txns[p.1]? = some u → t.conflicts u = false := by
  have none := List.any_eq_false.mp free p mem
  rw [Bool.or_eq_true, not_or] at none
  refine ⟨by simpa using none.1, fun u found => ?_⟩
  have := none.2
  rw [found] at this
  simpa using this

/-! ## The serializable reading -/

/-- A serializable run takes only atomic steps. -/
theorem serializable_serial (txns : List (Txn κ σ)) (c : Conc σ) (events : List Event) :
    Star (Serial txns) c.db (run .serializable txns c events).db := by
  induction events generalizing c with
  | nil => exact .refl _
  | cons e rest ih =>
    refine Star.trans ?_ (ih (step .serializable txns c e))
    cases step_effect .serializable txns c e with
    | began _ _ _ _ db => rw [db]; exact .refl _
    | idle db => rw [db]; exact .refl _
    | committed i t seen found _ observed backed db =>
      rw [db]
      exact .single ⟨t, List.mem_of_getElem? found, observed, backed, rfl⟩

/-! ## The discipline that makes snapshot reads safe -/

/-- `u`'s write cannot make `t`'s observed guards false. -/
def Stable (t u : Txn κ σ) : Prop :=
  ∀ s, u.backed s = true → t.observed s = true → t.observed (u.write s) = true

/-- `t` compares a counter with one value in both guard sets, and `u`'s write
advances that counter: `t` cannot commit once `u` has. -/
def Fenced (epoch : σ → Nat) (t u : Txn κ σ) : Prop :=
  (∃ e, (∀ s, t.observed s = true → epoch s = e) ∧ (∀ s, t.backed s = true → epoch s = e)) ∧
    ∀ s, u.backed s = true → epoch s < epoch (u.write s)

/-- The condition under which statement-snapshot runs are atomic: a counter
no transaction decreases, and for every ordered pair of distinct transactions
a reason the second cannot invalidate what the first observed. -/
structure Discipline (txns : List (Txn κ σ)) (epoch : σ → Nat) : Prop where
  /-- No write decreases the counter. -/
  monotone : ∀ u, u ∈ txns → ∀ s, u.backed s = true → epoch s ≤ epoch (u.write s)
  /-- Each pair is stable, or shares a lock, or is fenced by the counter. -/
  pair : ∀ (i j : Nat) (t u : Txn κ σ), i ≠ j → txns[i]? = some t → txns[j]? = some u →
    Stable t u ∨ t.conflicts u = true ∨ Fenced epoch t u

/-- Pairwise stability alone is a discipline. -/
theorem Discipline.ofStable {txns : List (Txn κ σ)}
    (stable : ∀ t, t ∈ txns → ∀ u, u ∈ txns → Stable t u) :
    Discipline txns (fun _ => 0) :=
  { monotone := fun _ _ _ _ => Nat.le_refl _
    pair := fun _ _ t u _ ft fu =>
      .inl (stable t (List.mem_of_getElem? ft) u (List.mem_of_getElem? fu)) }

/-- Transactions with no observed guards form a discipline. -/
theorem Discipline.ofUnobserved {txns : List (Txn κ σ)}
    (unobserved : ∀ t, t ∈ txns → ∀ s, t.observed s = true) :
    Discipline txns (fun _ => 0) :=
  .ofStable fun t mem _ _ _ _ _ => unobserved t mem _

/-- The transaction can never commit again: its backed guards pin the counter
to a value the counter has passed. -/
def Dead (epoch : σ → Nat) (t : Txn κ σ) (s : σ) : Prop :=
  ∃ e, (∀ s', t.backed s' = true → epoch s' = e) ∧ e < epoch s

/-- What holds of the transactions in flight in every run that keeps the
discipline. -/
structure Sound (txns : List (Txn κ σ)) (epoch : σ → Nat) (c : Conc σ) : Prop where
  /-- An observation recorded as true is still true, or its transaction can
  no longer commit. -/
  seen : ∀ p, p ∈ c.pending → p.2 = true → ∀ t, txns[p.1]? = some t →
    t.observed c.db = true ∨ Dead epoch t c.db
  /-- Distinct transactions in flight share no lock. -/
  apart : ∀ p, p ∈ c.pending → ∀ q, q ∈ c.pending → p.1 ≠ q.1 →
    ∀ t u, txns[p.1]? = some t → txns[q.1]? = some u → t.conflicts u = false

/-- Nothing is in flight at the start. -/
theorem Sound.start (txns : List (Txn κ σ)) (epoch : σ → Nat) (s : σ) :
    Sound txns epoch (.start s) :=
  { seen := fun _ mem => by simp [Conc.start] at mem
    apart := fun _ mem => by simp [Conc.start] at mem }

/-- Every event preserves soundness, under either mode. -/
theorem Sound.step {txns : List (Txn κ σ)} {epoch : σ → Nat} (d : Discipline txns epoch)
    {c : Conc σ} (h : Sound txns epoch c) (mode : Mode) (e : Event) :
    Sound txns epoch (step mode txns c e) := by
  cases step_effect mode txns c e with
  | idle db _ pending =>
    exact
      { seen := fun p mem => by rw [db]; exact h.seen p (pending p mem)
        apart := fun p pm q qm => h.apart p (pending p pm) q (pending q qm) }
  | began i t found free db pending _ =>
    refine { seen := fun p mem yes t' found' => ?_, apart := fun p pm q qm ne tp tq fp fq => ?_ }
    · rw [db]
      rw [pending] at mem
      rcases List.mem_cons.mp mem with rfl | old
      · rw [found] at found'
        cases found'
        exact .inl yes
      · exact h.seen p old yes t' found'
    · rw [pending] at pm qm
      rcases List.mem_cons.mp pm with rfl | pold <;> rcases List.mem_cons.mp qm with rfl | qold
      · exact absurd rfl ne
      · rw [found] at fp
        cases fp
        exact (free_iff free qold).2 tq fq
      · rw [found] at fq
        cases fq
        rw [Txn.conflicts_comm]
        exact (free_iff free pold).2 tp fp
      · exact h.apart p pold q qold ne tp tq fp fq
  | committed i u seen found flying _ backed db pending _ =>
    refine { seen := fun p mem yes t found' => ?_, apart := fun p pm q qm => ?_ }
    · rw [pending] at mem
      obtain ⟨old, other⟩ := mem_release.mp mem
      rw [db]
      have grows := d.monotone u (List.mem_of_getElem? found) c.db backed
      rcases h.seen p old yes t found' with holds | ⟨e, pin, passed⟩
      · rcases d.pair p.1 i t u other found' found with stable | shared | ⟨⟨e, pinSeen, pin⟩, bump⟩
        · exact .inl (stable c.db backed holds)
        · have := h.apart p old (i, seen) flying other t u found' found
          rw [this] at shared
          cases shared
        · have at_e := pinSeen c.db holds
          have := bump c.db backed
          exact .inr ⟨e, pin, by omega⟩
      · exact .inr ⟨e, pin, by omega⟩
    · rw [pending] at pm qm
      exact h.apart p (mem_release.mp pm).1 q (mem_release.mp qm).1

/-- Under the discipline, a statement-snapshot run from a sound state takes
only atomic steps. -/
theorem snapshot_serial_from {txns : List (Txn κ σ)} {epoch : σ → Nat}
    (d : Discipline txns epoch) {c : Conc σ} (h : Sound txns epoch c) (events : List Event) :
    Star (Serial txns) c.db (run .statementSnapshot txns c events).db := by
  induction events generalizing c with
  | nil => exact .refl _
  | cons e rest ih =>
    refine Star.trans ?_ (ih (h.step d .statementSnapshot e))
    cases step_effect .statementSnapshot txns c e with
    | began _ _ _ _ db => rw [db]; exact .refl _
    | idle db => rw [db]; exact .refl _
    | committed i t seen found flying observed backed db =>
      rw [db]
      have yes : seen = true := observed
      rcases h.seen (i, seen) flying yes t found with holds | ⟨e, pin, passed⟩
      · exact .single ⟨t, List.mem_of_getElem? found, holds, backed, rfl⟩
      · have := pin c.db backed
        omega

/-- **Refinement.** When every pair of transactions is stable, shares a lock,
or is fenced by a counter, every statement-snapshot run is a run of the atomic
model. Modelling each transaction as one atomic step is then justified on
PostgreSQL at its default isolation level. -/
theorem snapshot_serial {txns : List (Txn κ σ)} {epoch : σ → Nat}
    (d : Discipline txns epoch) (s : σ) (events : List Event) :
    Star (Serial txns) s (run .statementSnapshot txns (.start s) events).db :=
  snapshot_serial_from d (Sound.start txns epoch s) events

/-- Under the discipline, a property that every atomic step preserves holds
after every statement-snapshot run. This is how a module's safety theorems,
proved over atomic steps, carry over to PostgreSQL. -/
theorem snapshot_invariant {txns : List (Txn κ σ)} {epoch : σ → Nat}
    (d : Discipline txns epoch) {inv : σ → Prop}
    (preserve : ∀ s s', inv s → Serial txns s s' → inv s') {s : σ} (init : inv s)
    (events : List Event) : inv (run .statementSnapshot txns (.start s) events).db :=
  Star.invariant preserve (snapshot_serial d s events) init

/-! ## Mutual exclusion by a latch -/

/-- The latch invariant: no party has committed, or exactly one has and the
latch is spent. -/
def Latched (party : Nat → Bool) (spent : σ → Bool) (c : Conc σ) : Prop :=
  c.committed.filter party = [] ∨
    ((c.committed.filter party).length = 1 ∧ spent c.db = true)

/-- **At most one winner.** Suppose each of a set of transactions (the
parties) requires, in a guard evaluated at commit, that a latch is not spent,
and spends it by committing, and no transaction restores a spent latch. Then
at most one party commits in any schedule, under either mode. A unique key is
such a latch (the key's presence); so is a version compared and advanced. -/
theorem latch_at_most_one (mode : Mode) (txns : List (Txn κ σ)) (party : Nat → Bool)
    (spent : σ → Bool)
    (requires : ∀ i t, txns[i]? = some t → party i = true →
      ∀ s, t.backed s = true → spent s = false)
    (spends : ∀ i t, txns[i]? = some t → party i = true →
      ∀ s, t.backed s = true → spent (t.write s) = true)
    (keeps : ∀ t, t ∈ txns → ∀ s, t.backed s = true → spent s = true → spent (t.write s) = true)
    (s : σ) (events : List Event) :
    ((run mode txns (.start s) events).committed.filter party).length ≤ 1 := by
  have all : ∀ (c : Conc σ), Latched party spent c →
      Latched party spent (run mode txns c events) := by
    intro c
    induction events generalizing c with
    | nil => exact id
    | cons e rest ih =>
      intro h
      refine ih _ ?_
      cases step_effect mode txns c e with
      | began _ _ _ _ db _ committed => unfold Latched at h ⊢; rwa [db, committed]
      | idle db committed => unfold Latched at h ⊢; rwa [db, committed]
      | committed i t seen found _ _ backed db _ committed =>
        unfold Latched at h ⊢
        rw [db, committed, List.filter_append]
        cases is_party : party i with
        | false =>
          simp only [List.filter_cons, is_party, Bool.false_eq_true, ite_false, List.filter_nil,
            List.append_nil]
          rcases h with none | ⟨one, was⟩
          · exact .inl none
          · exact .inr ⟨one, keeps t (List.mem_of_getElem? found) c.db backed was⟩
        | true =>
          have open_now := requires i t found is_party c.db backed
          rcases h with none | ⟨_, was⟩
          · refine .inr ⟨?_, spends i t found is_party c.db backed⟩
            simp [none, is_party]
          · rw [was] at open_now
            cases open_now
  rcases all (.start s) (.inl rfl) with none | ⟨one, _⟩
  · simp [none]
  · omega

/-- **Compare-and-swap on a shared row.** Suppose each of a set of
transactions requires one version to equal `v` in a guard evaluated at commit
and advances it, and no transaction decreases it. Then at most one of them
commits in any schedule, under either mode. Two parties that must exclude each
other are made safe by giving both this guard on one existing row. -/
theorem cas_at_most_one (mode : Mode) (txns : List (Txn κ σ)) (party : Nat → Bool)
    (version : σ → Nat) (v : Nat)
    (expects : ∀ i t, txns[i]? = some t → party i = true →
      ∀ s, t.backed s = true → version s = v)
    (advances : ∀ i t, txns[i]? = some t → party i = true →
      ∀ s, t.backed s = true → version s < version (t.write s))
    (monotone : ∀ t, t ∈ txns → ∀ s, t.backed s = true → version s ≤ version (t.write s))
    (s : σ) (events : List Event) :
    ((run mode txns (.start s) events).committed.filter party).length ≤ 1 := by
  refine latch_at_most_one mode txns party (fun s => decide (v < version s)) ?_ ?_ ?_ s events
  · intro i t found is_party s backed
    have := expects i t found is_party s backed
    simp only [decide_eq_false_iff_not]
    omega
  · intro i t found is_party s backed
    have := expects i t found is_party s backed
    have := advances i t found is_party s backed
    simp only [decide_eq_true_eq]
    omega
  · intro t mem s backed was
    have := monotone t mem s backed
    simp only [decide_eq_true_eq] at was ⊢
    omega

/-! ## Transactions built from tagged guards -/

/-- One guard of a transaction with what backs it. -/
structure Guard (σ : Type) where
  /-- What holds the guard true until commit. -/
  backing : Backing
  /-- The guard as a predicate on the database. -/
  holds : σ → Bool

/-- The transaction a list of tagged guards describes. Guards whose backing
makes them true at commit are its backed guards; the rest are read from the
snapshot. -/
def Txn.ofGuards (locks : List κ) (guards : List (Guard σ)) (write : σ → σ) : Txn κ σ :=
  { locks
    observed := fun s => (guards.filter (!·.backing.atCommit)).all (·.holds s)
    backed := fun s => (guards.filter (·.backing.atCommit)).all (·.holds s)
    write }

/-- A transaction's guards as declarations, for `allBacked`. -/
def Guard.decl (transition : String) (g : Guard σ) : GuardDecl :=
  { transition, guard := "", backing := g.backing }

/-- **Backed guards refine the atomic model.** Take transactions built from
tagged guards, none tagged `observed`, in which every `stableFact` guard
really is stable: no transaction's write makes it false. Then every
statement-snapshot run is a run of the atomic model. The guards tagged
`compareAndSwap`, `uniqueKey`, `lockedRow`, and `sharedGuardRow` are taken as
evaluated at commit; that is the obligation the tag records. -/
theorem guarded_serial (specs : List (List κ × List (Guard σ) × (σ → σ)))
    (backed : ∀ spec, spec ∈ specs → allBacked (spec.2.1.map (Guard.decl "")) = true)
    (stable : ∀ spec, spec ∈ specs → ∀ g, g ∈ spec.2.1 → g.backing = .stableFact →
      ∀ other, other ∈ specs → ∀ s, g.holds s = true → g.holds (other.2.2 s) = true)
    (s : σ) (events : List Event) :
    Star (Serial (specs.map fun spec => Txn.ofGuards spec.1 spec.2.1 spec.2.2)) s
      (run .statementSnapshot (specs.map fun spec => Txn.ofGuards spec.1 spec.2.1 spec.2.2)
        (.start s) events).db := by
  refine snapshot_serial (.ofStable ?_) s events
  intro t t_mem u u_mem state _ seen
  obtain ⟨spec, spec_mem, rfl⟩ := List.mem_map.mp t_mem
  obtain ⟨other, other_mem, rfl⟩ := List.mem_map.mp u_mem
  simp only [Txn.ofGuards, List.all_eq_true, List.mem_filter, Bool.not_eq_true',
    and_imp] at seen ⊢
  intro g g_mem early
  have tagged : g.backing = .stableFact := by
    have ok := (allBacked_iff _).mp (backed spec spec_mem) (g.decl "")
      (List.mem_map.mpr ⟨g, g_mem, rfl⟩)
    cases tag : g.backing <;> simp [tag, Backing.atCommit, Guard.decl] at early ok ⊢
  exact stable spec spec_mem g g_mem tagged other other_mem state (seen g g_mem early)

end Hub.Sql
