import Hub.Sql.Rows
import Hub.Sql.WriteSkew

/-!
# The transaction snapshot: a third isolation reading

`Hub.Sql.Isolation` has two readings of a schedule: serializable (SQLite and
a Durable Object) and statement snapshot (PostgreSQL at its default level).
MySQL/InnoDB at its default level, REPEATABLE READ, is a third. This module
defines it, proves which of the Hub's recipes for backing a guard carry over
unchanged, and gives the counterexample for the one that does not.

## What is different

Under REPEATABLE READ a transaction's plain (non-locking) reads all come from
*one* snapshot, taken at the transaction's first plain read or when the
transaction is opened with a consistent snapshot. It is not refreshed by
later statements. Two kinds of read do not use it:

* a statement's predicate on the row it itself updates or deletes, and a
  unique-key check, are evaluated against the newest committed row, as on
  every engine;
* a *locking read* (`SELECT ... FOR UPDATE`, `SELECT ... FOR SHARE`, and the
  reads InnoDB makes on behalf of an `INSERT ... SELECT` or of a subquery in
  an `UPDATE` or `DELETE`) reads the newest committed rows and locks them.

The consequence for the Hub is one recipe. "Lock the guard row first, then
read the guarded facts" is sound under statement snapshots because the read is
a later statement, and a later statement's snapshot is taken after the lock
was acquired. Under a transaction snapshot the read may come from a snapshot
that is *older than the lock*: the transaction opened its snapshot, then
waited for the lock while another transaction committed, then read the stale
snapshot. The lock excluded nothing the read could see.

## The model

A schedule gains one event, `open i`: transaction `i` takes its snapshot now.
`begin i` is as before (take the locks, waiting for a conflicting transaction
to finish, then evaluate the observed guards), except for what the observed
guards are evaluated against:

* the current database, when transaction `i`'s guarded reads are locking
  reads (`locking i = true`), or when it has no snapshot yet (its first plain
  read takes one, at that moment);
* the snapshot taken by `open i` otherwise.

`commit` and `abort` are those of the statement-snapshot reading: the backed
guards are evaluated against the current database. They also end the
transaction's snapshot.

## Results

* **Carries over unchanged**, whatever kind of read is used:
  * a compare-and-swap on a row the statement writes, and a unique key
    (`latch_at_most_one`, `cas_at_most_one`, `uniqueKey_at_most_one`);
  * a guard on a stable fact, and a guard fenced by a counter that every
    conflicting transaction advances (`serial`, with a `Discipline` whose
    pairs are `Stable` or `Fenced`; `epochCas_exclusive`).
* **Carries over only with a locking read**: a guard protected by a lock that
  both parties take first (`Backing.lockedRow`, and `Backing.sharedGuardRow`
  when the sharing is by lock). `lockFirst_stale_view` is the counterexample
  with a plain read; `lockFirst_exclusive` proves the recipe with a locking
  read; `locking_eq_snapshot` proves in general that a schedule in which every
  guarded read is a locking read behaves exactly as it does under statement
  snapshots, so every theorem of `Hub.Sql.Isolation` applies to it.

`Discipline` and `serial` state the general condition in one theorem: each
ordered pair of distinct transactions is stable, or fenced by a counter, or
shares a lock *and the first of the pair reads with a locking read*.

## Classifying a guard for all three engines

`Hub.Sql.Guard` classifies a guard by what backs it. For the transaction
snapshot two more facts decide whether the backing holds: whether the guarded
facts are read by a locking read, and, for a shared guard row, whether the
sharing is by lock or by advancing a version. `Portable` records them,
`soundOn` says whether a guard is backed on an engine, and `portable` is the
check a module runs to claim all three engines.

## What an implementer must do

* Where a guard's backing is a lock taken first, read the guarded facts with
  a locking read on MySQL: put the read in the locking statement itself, or
  use `FOR SHARE` / `FOR UPDATE` on the rows read. Do not open a consistent
  snapshot, and do not issue a plain read, before the lock.
* Prefer compare-and-advance on the shared guard row where both parties
  already write it: it needs no statement ordering and no locking read on any
  engine.

## Assumptions

* Under REPEATABLE READ a predicate on the row a statement writes, and a
  unique-key check, see the newest committed row.
* A locking read sees the newest committed rows and waits for a conflicting
  lock.
* A transaction's snapshot is taken no earlier than its `open` event and is
  never refreshed.

## Theorems

* `view_mem`: a transaction's snapshot is one that was recorded for it.
* `step_conc_of_current`: an event whose reads come from the current
  database acts on the database exactly as under statement snapshots.
* `locking_eq_snapshot`: when every guarded read is a locking read, a
  transaction-snapshot run is the statement-snapshot run of the same
  schedule without its `open` events.
* `unopened_eq_snapshot`: a schedule with no `open` event runs as under
  statement snapshots.
* `Discipline.toSnapshot`: the transaction-snapshot discipline implies the
  statement-snapshot one.
* `Sound.start`, `Sound.step`: in a run that keeps the discipline, recorded
  observations and open snapshots that answered true are still true or their
  transaction can no longer commit.
* `serial`, `invariant`: under the discipline a transaction-snapshot run takes
  only atomic steps, so atomic-step invariants carry over.
* `step_effect`, `latch_at_most_one`, `cas_at_most_one`,
  `uniqueKey_at_most_one`: the commit-time recipes exclude under the
  transaction snapshot with any kind of read.
* `epochCas_exclusive`: compare-and-advance keeps apply and ticket begin
  exclusive with plain reads.
* `lockFirst_exclusive`: lock first keeps them exclusive when the guarded
  reads are locking reads.
* `lockFirst_stale_view`: lock first with a plain read from an earlier
  snapshot ends with a ticket and a deletion job both active, while the same
  schedule under the other two readings does not.
* `soundOn_serial`, `soundOn_statementSnapshot`, `soundOn_transaction_backed`,
  `soundOn_transaction_locking`: what `soundOn` says on each engine.
* `portable_iff`, `portable_allBacked`, `portable_of_commitTime`: the
  three-engine check.
-/

namespace Hub.Sql.Repeatable

variable {κ σ : Type}

/-! ## Schedules -/

/-- One event of a schedule under the transaction snapshot. -/
inductive Event where
  /-- The transaction takes its snapshot: it starts with a consistent
  snapshot, or issues a plain read before its batch. -/
  | «open» (i : Nat)
  /-- The transaction takes its locks and evaluates its observed guards. -/
  | begin (i : Nat)
  /-- The transaction evaluates its backed guards and commits or rolls back. -/
  | commit (i : Nat)
  /-- The transaction rolls back. -/
  | abort (i : Nat)
  deriving DecidableEq, Repr

/-- The database, the transactions in flight, and the snapshots open. -/
structure RConc (σ : Type) where
  /-- The database and the transactions in flight, as under the other
  readings. -/
  conc : Conc σ
  /-- The open snapshots, by transaction. -/
  views : List (Nat × σ)

/-- A database with nothing in flight and no snapshot open. -/
def RConc.start (s : σ) : RConc σ :=
  { conc := .start s, views := [] }

/-- The snapshot transaction `i` has open, if any. -/
def view (views : List (Nat × σ)) (i : Nat) : Option σ :=
  (views.find? fun v => v.1 == i).map (·.2)

/-- The snapshots of every transaction but `i`. -/
def closeView (views : List (Nat × σ)) (i : Nat) : List (Nat × σ) :=
  views.filter fun v => v.1 != i

/-- The schedule event of the other readings that an event corresponds to;
`open` has none. -/
def Event.plain : Event → Option Sql.Event
  | .open _ => none
  | .begin i => some (.begin i)
  | .commit i => some (.commit i)
  | .abort i => some (.abort i)

variable [DecidableEq κ]

/-- What transaction `i`'s observed guards are evaluated against at `begin`:
the current database for a locking read or a transaction with no snapshot,
and its snapshot otherwise. -/
def source (locking : Nat → Bool) (c : RConc σ) (i : Nat) : σ :=
  if locking i then c.conc.db else (view c.views i).getD c.conc.db

/-- One event. `locking i` says whether transaction `i` reads its observed
guards with locking reads. -/
def step (locking : Nat → Bool) (txns : List (Txn κ σ)) (c : RConc σ) : Event → RConc σ
  | .open i =>
    if (view c.views i).isSome || c.conc.pending.any (fun p => p.1 == i) then c
    else { c with views := (i, c.conc.db) :: c.views }
  | .begin i =>
    match txns[i]? with
    | none => c
    | some t =>
      if blocked txns c.conc.pending i t then
        { c with conc := { c.conc with waited := c.conc.waited ++ [i] } }
      else
        { c with
          conc := { c.conc with pending := (i, t.observed (source locking c i)) :: c.conc.pending } }
  | .commit i =>
    { conc := Sql.step .statementSnapshot txns c.conc (.commit i), views := closeView c.views i }
  | .abort i =>
    { conc := Sql.step .statementSnapshot txns c.conc (.abort i), views := closeView c.views i }

/-- Runs a schedule. -/
def run (locking : Nat → Bool) (txns : List (Txn κ σ)) (c : RConc σ) (events : List Event) :
    RConc σ :=
  events.foldl (step locking txns) c

/-- A transaction's snapshot is one recorded for it. -/
theorem view_mem {views : List (Nat × σ)} {i : Nat} {s : σ} (h : view views i = some s) :
    (i, s) ∈ views := by
  unfold view at h
  obtain ⟨v, found, rfl⟩ := Option.map_eq_some_iff.mp h
  have same : v.1 = i := by simpa using List.find?_some found
  have := List.mem_of_find?_eq_some found
  rwa [← same]

/-! ## When the transaction snapshot is the statement snapshot -/

/-- An event whose guarded reads come from the current database acts on the
database and the transactions in flight exactly as the corresponding event
does under statement snapshots. -/
theorem step_conc_of_current (locking : Nat → Bool) (txns : List (Txn κ σ)) (c : RConc σ)
    (e : Event) (current : ∀ i, e = .begin i → source locking c i = c.conc.db) :
    (step locking txns c e).conc =
      match e.plain with
      | some plain => Sql.step .statementSnapshot txns c.conc plain
      | none => c.conc := by
  cases e with
  | «open» i =>
    simp only [step, Event.plain]
    split <;> rfl
  | «begin» i =>
    simp only [step, Event.plain, Sql.step]
    cases txns[i]? with
    | none => rfl
    | some t =>
      simp only [current i rfl]
      split <;> rfl
  | commit i => rfl
  | abort i => rfl

/-- **Locking reads make the transaction snapshot harmless.** When every
transaction reads its observed guards with locking reads, a
transaction-snapshot run leaves the database, the commit log, and the
transactions in flight exactly as the statement-snapshot run of the same
schedule does, the `open` events doing nothing. Every theorem of
`Hub.Sql.Isolation` about statement-snapshot runs therefore holds of it. -/
theorem locking_eq_snapshot (locking : Nat → Bool) (all : ∀ i, locking i = true)
    (txns : List (Txn κ σ)) (c : RConc σ) (events : List Event) :
    (run locking txns c events).conc =
      Sql.run .statementSnapshot txns c.conc (events.filterMap Event.plain) := by
  induction events generalizing c with
  | nil => rfl
  | cons e rest ih =>
    have here := step_conc_of_current locking txns c e (fun i _ => by simp [source, all i])
    simp only [run, List.foldl_cons] at ih ⊢
    rw [ih, here]
    cases e <;> rfl

/-- A schedule with no `open` event runs as under statement snapshots: a
transaction that takes no snapshot before its batch reads its first statement
from the database as it is after the locks were taken. -/
theorem unopened_eq_snapshot (locking : Nat → Bool) (txns : List (Txn κ σ)) (s : σ)
    (events : List Sql.Event) :
    (run locking txns (.start s)
        (events.map fun e =>
          match e with
          | .begin i => Event.begin i
          | .commit i => Event.commit i
          | .abort i => Event.abort i)).conc =
      Sql.run .statementSnapshot txns (.start s) events := by
  suffices all : ∀ c : RConc σ, c.views = [] →
      (run locking txns c
          (events.map fun e =>
            match e with
            | .begin i => Event.begin i
            | .commit i => Event.commit i
            | .abort i => Event.abort i)).conc =
        Sql.run .statementSnapshot txns c.conc events from
    all (.start s) rfl
  induction events with
  | nil => intro c _; rfl
  | cons e rest ih =>
    intro c empty
    simp only [List.map_cons, run, List.foldl_cons, Sql.run]
    cases e with
    | «begin» i =>
      have here := step_conc_of_current locking txns c (.begin i)
        (fun j _ => by simp [source, view, empty])
      have kept : (step locking txns c (.begin i)).views = [] := by
        simp only [step]
        split
        · exact empty
        · split <;> exact empty
      have := ih _ kept
      simp only [run, Sql.run] at this
      rw [this, here]
      rfl
    | commit i =>
      have kept : (step locking txns c (.commit i)).views = [] := by
        simp [step, closeView, empty]
      have := ih _ kept
      simp only [run, Sql.run] at this
      rw [this]
      rfl
    | abort i =>
      have kept : (step locking txns c (.abort i)).views = [] := by
        simp [step, closeView, empty]
      have := ih _ kept
      simp only [run, Sql.run] at this
      rw [this]
      rfl

/-! ## The discipline for the transaction snapshot -/

/-- The condition under which transaction-snapshot runs are atomic: a counter
no transaction decreases, and for every ordered pair of distinct transactions
a reason the second cannot invalidate what the first observed. A shared lock
is such a reason only when the first reads with locking reads. -/
structure Discipline (locking : Nat → Bool) (txns : List (Txn κ σ)) (epoch : σ → Nat) :
    Prop where
  /-- No write decreases the counter. -/
  monotone : ∀ u, u ∈ txns → ∀ s, u.backed s = true → epoch s ≤ epoch (u.write s)
  /-- Each pair is stable, or fenced by the counter, or shares a lock that
  the first reads under. -/
  pair : ∀ (i j : Nat) (t u : Txn κ σ), i ≠ j → txns[i]? = some t → txns[j]? = some u →
    Stable t u ∨ Fenced epoch t u ∨ (locking i = true ∧ t.conflicts u = true)

/-- The transaction-snapshot discipline is at least the statement-snapshot
one: it allows the same reasons, with a condition added to one. -/
theorem Discipline.toSnapshot {locking : Nat → Bool} {txns : List (Txn κ σ)} {epoch : σ → Nat}
    (d : Discipline locking txns epoch) : Sql.Discipline txns epoch :=
  { monotone := d.monotone
    pair := fun i j t u ne ft fu =>
      match d.pair i j t u ne ft fu with
      | .inl stable => .inl stable
      | .inr (.inl fenced) => .inr (.inr fenced)
      | .inr (.inr shared) => .inr (.inl shared.2) }

/-- What holds in every transaction-snapshot run that keeps the discipline. -/
structure Sound (locking : Nat → Bool) (txns : List (Txn κ σ)) (epoch : σ → Nat) (c : RConc σ) :
    Prop where
  /-- The transactions in flight are sound as under statement snapshots. -/
  flying : Sql.Sound txns epoch c.conc
  /-- A snapshot in which a plainly reading transaction's observed guards
  hold: they still hold now, or the transaction can no longer commit. -/
  views : ∀ v, v ∈ c.views → locking v.1 = false → ∀ t, txns[v.1]? = some t →
    t.observed v.2 = true → t.observed c.conc.db = true ∨ Dead epoch t c.conc.db

/-- Nothing is in flight and no snapshot is open at the start. -/
theorem Sound.start (locking : Nat → Bool) (txns : List (Txn κ σ)) (epoch : σ → Nat) (s : σ) :
    Sound locking txns epoch (.start s) :=
  { flying := Sql.Sound.start txns epoch s
    views := fun _ mem => by simp [RConc.start] at mem }

/-- A commit or rollback of transaction `i` keeps the open snapshots of the
other transactions sound. -/
private theorem views_after {locking : Nat → Bool} {txns : List (Txn κ σ)} {epoch : σ → Nat}
    (d : Discipline locking txns epoch) {c : RConc σ} (h : Sound locking txns epoch c)
    (i : Nat) (e : Sql.Event) (names : e = .commit i ∨ e = .abort i) :
    ∀ v, v ∈ closeView c.views i → locking v.1 = false → ∀ t, txns[v.1]? = some t →
      t.observed v.2 = true →
      t.observed (Sql.step .statementSnapshot txns c.conc e).db = true ∨
        Dead epoch t (Sql.step .statementSnapshot txns c.conc e).db := by
  intro v mem plain t found yes
  simp only [closeView, List.mem_filter, bne_iff_ne, ne_eq] at mem
  obtain ⟨old, other⟩ := mem
  have before := h.views v old plain t found yes
  cases Sql.step_effect .statementSnapshot txns c.conc e with
  | idle db => rw [db]; exact before
  | began _ _ _ _ db => rw [db]; exact before
  | committed j u seen found_u flying _ backed db pending committed =>
    -- The committer is the transaction the event names.
    have same : j = i := by
      rcases names with rfl | rfl
      · simp only [Sql.step] at committed
        split at committed
        · split at committed
          · have last := congrArg List.getLast? committed
            simp only [List.getLast?_append, List.getLast?_singleton, Option.some_or,
              Option.some.injEq] at last
            exact last.symm
          · have := congrArg List.length committed
            simp at this
        · have := congrArg List.length committed
          simp at this
      · simp only [Sql.step] at committed
        split at committed <;>
          · have := congrArg List.length committed
            simp at this
    subst same
    rw [db]
    have grows := d.monotone u (List.mem_of_getElem? found_u) c.conc.db backed
    rcases before with holds | ⟨e, pin, passed⟩
    · rcases d.pair v.1 j t u other found found_u with stable | ⟨⟨e, pinSeen, pin⟩, bump⟩ | shared
      · exact .inl (stable c.conc.db backed holds)
      · have at_e := pinSeen c.conc.db holds
        have := bump c.conc.db backed
        exact .inr ⟨e, pin, by omega⟩
      · rw [plain] at shared
        cases shared.1
    · exact .inr ⟨e, pin, by omega⟩

/-- Every event preserves soundness. -/
theorem Sound.step {locking : Nat → Bool} {txns : List (Txn κ σ)} {epoch : σ → Nat}
    (d : Discipline locking txns epoch) {c : RConc σ} (h : Sound locking txns epoch c)
    (e : Event) : Sound locking txns epoch (step locking txns c e) := by
  cases e with
  | «open» i =>
    simp only [Repeatable.step]
    split
    · exact h
    · refine ⟨h.flying, fun v mem plain t found yes => ?_⟩
      rcases List.mem_cons.mp mem with rfl | old
      · exact .inl yes
      · exact h.views v old plain t found yes
  | commit i =>
    exact
      { flying := h.flying.step d.toSnapshot .statementSnapshot (.commit i)
        views := views_after d h i (.commit i) (.inl rfl) }
  | abort i =>
    exact
      { flying := h.flying.step d.toSnapshot .statementSnapshot (.abort i)
        views := views_after d h i (.abort i) (.inr rfl) }
  | «begin» i =>
    simp only [Repeatable.step]
    cases found : txns[i]? with
    | none => exact h
    | some t =>
      simp only []
      cases free : blocked txns c.conc.pending i t with
      | true =>
        simp only [ite_true]
        exact
          { flying :=
              { seen := h.flying.seen
                apart := h.flying.apart }
            views := h.views }
      | false =>
        simp only [Bool.false_eq_true, ite_false]
        refine { flying := { seen := ?_, apart := ?_ }, views := h.views }
        · intro p mem yes t' found'
          rcases List.mem_cons.mp mem with rfl | old
          · rw [found] at found'
            cases found'
            -- The new entry read the current database or its own snapshot.
            unfold source at yes
            cases reads : locking i with
            | true =>
              simp only [reads, ite_true] at yes
              exact .inl yes
            | false =>
              simp only [reads, Bool.false_eq_true, ite_false] at yes
              cases opened : view c.views i with
              | none =>
                simp only [opened, Option.getD_none] at yes
                exact .inl yes
              | some snapshot =>
                simp only [opened, Option.getD_some] at yes
                exact h.views (i, snapshot) (view_mem opened) reads t found yes
          · exact h.flying.seen p old yes t' found'
        · intro p pm q qm ne tp tq fp fq
          rcases List.mem_cons.mp pm with rfl | pold <;> rcases List.mem_cons.mp qm with rfl | qold
          · exact absurd rfl ne
          · rw [found] at fp
            cases fp
            exact (free_iff free qold).2 tq fq
          · rw [found] at fq
            cases fq
            rw [Txn.conflicts_comm]
            exact (free_iff free pold).2 tp fp
          · exact h.flying.apart p pold q qold ne tp tq fp fq

/-- **Refinement under the transaction snapshot.** When every pair of
transactions is stable, or fenced by a counter, or shares a lock under which
the first reads with locking reads, every transaction-snapshot run is a run of
the atomic model. -/
theorem serial {locking : Nat → Bool} {txns : List (Txn κ σ)} {epoch : σ → Nat}
    (d : Discipline locking txns epoch) (s : σ) (events : List Event) :
    Star (Serial txns) s (run locking txns (.start s) events).conc.db := by
  suffices all : ∀ c : RConc σ, Sound locking txns epoch c →
      Star (Serial txns) c.conc.db (run locking txns c events).conc.db from
    all _ (Sound.start locking txns epoch s)
  induction events with
  | nil => exact fun _ _ => .refl _
  | cons e rest ih =>
    intro c h
    refine Star.trans ?_ (ih _ (h.step d e))
    cases e with
    | «open» i =>
      simp only [Repeatable.step]
      split <;> exact .refl _
    | «begin» i =>
      simp only [Repeatable.step]
      split
      · exact .refl _
      · split <;> exact .refl _
    | commit i => exact snapshot_serial_from d.toSnapshot h.flying [.commit i]
    | abort i => exact snapshot_serial_from d.toSnapshot h.flying [.abort i]

/-- Under the discipline, a property that every atomic step preserves holds
after every transaction-snapshot run. -/
theorem invariant {locking : Nat → Bool} {txns : List (Txn κ σ)} {epoch : σ → Nat}
    (d : Discipline locking txns epoch) {inv : σ → Prop}
    (preserve : ∀ s s', inv s → Serial txns s s' → inv s') {s : σ} (init : inv s)
    (events : List Event) : inv (run locking txns (.start s) events).conc.db :=
  Star.invariant preserve (serial d s events) init

/-! ## The commit-time recipes -/

/-- What an event can do to the database and the commit log. -/
inductive Effect (txns : List (Txn κ σ)) (c c' : RConc σ) : Prop where
  /-- A transaction committed: its backed guards held in the current state. -/
  | committed (i : Nat) (t : Txn κ σ) (found : txns[i]? = some t)
      (backed : t.backed c.conc.db = true) (db : c'.conc.db = t.write c.conc.db)
      (committed : c'.conc.committed = c.conc.committed ++ [i])
  /-- Nothing was written. -/
  | idle (db : c'.conc.db = c.conc.db) (committed : c'.conc.committed = c.conc.committed)

/-- Every event has one of the two effects, whatever kind of read is used. -/
theorem step_effect (locking : Nat → Bool) (txns : List (Txn κ σ)) (c : RConc σ) (e : Event) :
    Effect txns c (step locking txns c e) := by
  have plain : ∀ e' : Sql.Event,
      Effect txns c
        { conc := Sql.step .statementSnapshot txns c.conc e', views := closeView c.views 0 } := by
    intro e'
    cases Sql.step_effect .statementSnapshot txns c.conc e' with
    | idle db committed => exact .idle db committed
    | began _ _ _ _ db _ committed => exact .idle db committed
    | committed i t _ found _ _ backed db _ committed => exact .committed i t found backed db committed
  cases e with
  | «open» i =>
    simp only [Repeatable.step]
    split <;> exact .idle rfl rfl
  | «begin» i =>
    simp only [Repeatable.step]
    split
    · exact .idle rfl rfl
    · split <;> exact .idle rfl rfl
  | commit i =>
    cases plain (.commit i) with
    | idle db committed => exact .idle db committed
    | committed j t found backed db committed => exact .committed j t found backed db committed
  | abort i =>
    cases plain (.abort i) with
    | idle db committed => exact .idle db committed
    | committed j t found backed db committed => exact .committed j t found backed db committed

/-- **At most one winner, under the transaction snapshot.** Among
transactions that each require, in a guard evaluated at commit, that a latch
is not spent, and spend it by committing, at most one commits in any
schedule, with plain or locking reads and with snapshots opened at any time.
The guard is evaluated against the newest committed row, so the snapshot
plays no part. -/
theorem latch_at_most_one (locking : Nat → Bool) (txns : List (Txn κ σ)) (party : Nat → Bool)
    (spent : σ → Bool)
    (requires : ∀ i t, txns[i]? = some t → party i = true →
      ∀ s, t.backed s = true → spent s = false)
    (spends : ∀ i t, txns[i]? = some t → party i = true →
      ∀ s, t.backed s = true → spent (t.write s) = true)
    (keeps : ∀ t, t ∈ txns → ∀ s, t.backed s = true → spent s = true → spent (t.write s) = true)
    (s : σ) (events : List Event) :
    ((run locking txns (.start s) events).conc.committed.filter party).length ≤ 1 := by
  have all : ∀ (c : RConc σ), Latched party spent c.conc →
      Latched party spent (run locking txns c events).conc := by
    intro c
    induction events generalizing c with
    | nil => exact id
    | cons e rest ih =>
      intro h
      refine ih _ ?_
      cases step_effect locking txns c e with
      | idle db committed => unfold Latched at h ⊢; rwa [db, committed]
      | committed i t found backed db committed =>
        unfold Latched at h ⊢
        rw [db, committed, List.filter_append]
        cases is_party : party i with
        | false =>
          simp only [List.filter_cons, is_party, Bool.false_eq_true, ite_false, List.filter_nil,
            List.append_nil]
          rcases h with none | ⟨one, was⟩
          · exact .inl none
          · exact .inr ⟨one, keeps t (List.mem_of_getElem? found) c.conc.db backed was⟩
        | true =>
          have open_now := requires i t found is_party c.conc.db backed
          rcases h with none | ⟨_, was⟩
          · refine .inr ⟨?_, spends i t found is_party c.conc.db backed⟩
            simp [none, is_party]
          · rw [was] at open_now
            cases open_now
  rcases all (.start s) (.inl rfl) with none | ⟨one, _⟩
  · simp [none]
  · omega

/-- **Compare-and-advance carries over.** Among transactions that each
compare one version with the same value at commit and advance it, at most one
commits under the transaction snapshot, with any kind of read. -/
theorem cas_at_most_one (locking : Nat → Bool) (txns : List (Txn κ σ)) (party : Nat → Bool)
    (version : σ → Nat) (v : Nat)
    (expects : ∀ i t, txns[i]? = some t → party i = true →
      ∀ s, t.backed s = true → version s = v)
    (advances : ∀ i t, txns[i]? = some t → party i = true →
      ∀ s, t.backed s = true → version s < version (t.write s))
    (monotone : ∀ t, t ∈ txns → ∀ s, t.backed s = true → version s ≤ version (t.write s))
    (s : σ) (events : List Event) :
    ((run locking txns (.start s) events).conc.committed.filter party).length ≤ 1 := by
  refine latch_at_most_one locking txns party (fun s => decide (v < version s)) ?_ ?_ ?_ s events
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

/-- **Unique keys carry over.** Among transactions that each insert one key,
at most one that inserts `k` commits under the transaction snapshot. -/
theorem uniqueKey_at_most_one (locking : Nat → Bool) (keys : List Nat) (k : Nat) (s : List Nat)
    (events : List Event) :
    ((run locking (keys.map WriteSkew.insertKey) (.start s) events).conc.committed.filter
      (fun i => keys[i]? == some k)).length ≤ 1 := by
  refine latch_at_most_one locking _ _ (fun s => s.contains k) ?_ ?_ ?_ s events
  · intro i t found is_k s backed
    simp only [List.getElem?_map, Option.map_eq_some_iff] at found
    obtain ⟨key, at_i, rfl⟩ := found
    simp only [at_i, beq_iff_eq, Option.some.injEq] at is_k
    subst is_k
    simpa [WriteSkew.insertKey] using backed
  · intro i t found is_k s _
    simp only [List.getElem?_map, Option.map_eq_some_iff] at found
    obtain ⟨key, at_i, rfl⟩ := found
    simp only [at_i, beq_iff_eq, Option.some.injEq] at is_k
    subst is_k
    simp [WriteSkew.insertKey]
  · intro t mem s _ was
    obtain ⟨key, _, rfl⟩ := List.mem_map.mp mem
    simp only [WriteSkew.insertKey, List.contains_cons, Bool.or_eq_true]
    exact .inr was

/-! ## Collection against upload, under the transaction snapshot -/

open WriteSkew in
/-- **Compare and advance needs no locking read.** With ticket begin
comparing and advancing the epoch, no transaction-snapshot schedule reaches a
ticket and a deletion job both active, with plain reads and snapshots opened
at any time. -/
theorem epochCas_exclusive (locking : Nat → Bool) (txns : List (Txn GuardRow Cache))
    (shapes : ∀ t, t ∈ txns → (∃ e, t = applyUnlocked e) ∨ ∃ e, t = ticketCas e)
    {s : Cache} (init : s.Exclusive) (events : List Event) :
    (run locking txns (.start s) events).conc.db.Exclusive := by
  have d : Discipline locking txns Cache.epoch :=
    { monotone := by
        intro u mem s _
        rcases shapes u mem with ⟨e, rfl⟩ | ⟨e, rfl⟩ <;>
          simp [applyUnlocked, applyWrite, ticketCas]
      pair := by
        intro i j t u _ ft fu
        refine .inr (.inl ⟨?_, ?_⟩)
        · rcases shapes t (List.mem_of_getElem? ft) with ⟨e, rfl⟩ | ⟨e, rfl⟩ <;>
            exact ⟨e, by simp [applyUnlocked, ticketCas], by simp [applyUnlocked, ticketCas]⟩
        · intro s _
          rcases shapes u (List.mem_of_getElem? fu) with ⟨e, rfl⟩ | ⟨e, rfl⟩ <;>
            simp [applyUnlocked, applyWrite, ticketCas] }
  refine invariant d (exclusive_serial fun t mem => ?_) init events
  rcases shapes t mem with ⟨e, rfl⟩ | ⟨e, rfl⟩
  · exact .inl ⟨e, rfl⟩
  · exact .inr (.inr (.inr ⟨e, rfl⟩))

open WriteSkew in
/-- **Lock first needs a locking read.** With apply and ticket begin both
locking the collection-state row first, and both reading the other party's
rows with locking reads, no transaction-snapshot schedule reaches a ticket
and a deletion job both active. -/
theorem lockFirst_exclusive (txns : List (Txn GuardRow Cache))
    (shapes : ∀ t, t ∈ txns → (∃ e, t = applyLockFirst e) ∨ t = ticketTouch)
    {s : Cache} (init : s.Exclusive) (events : List Event) :
    (run (fun _ => true) txns (.start s) events).conc.db.Exclusive := by
  rw [locking_eq_snapshot (fun _ => true) (fun _ => rfl)]
  exact WriteSkew.lockFirst_exclusive txns shapes init _

/-- The schedule that defeats lock first with a plain read: apply opens its
snapshot; ticket begin locks, reads, and commits; apply then takes the lock
and reads its old snapshot. -/
def staleView : List Event :=
  [.open 0, .begin 1, .commit 1, .begin 0, .commit 0]

open WriteSkew in
/-- **Counterexample: lock first with a plain read.** Apply locks the
collection-state row first, as the repair for statement snapshots requires,
but reads "no active ticket" with a plain read from a snapshot it opened
before it got the lock. The ticket committed in between is invisible to that
read, and the epoch did not move, so apply commits: a ticket and a deletion
job are both active. Under statement snapshots and under the serializable
reading the same schedule, without the `open`, rolls apply back; and with a
locking read the transaction snapshot does too. -/
theorem lockFirst_stale_view :
    (run (fun _ => false) [applyLockFirst 0, ticketTouch] (.start idle) staleView).conc.db =
        { epoch := 1, ticket := true, job := true } ∧
      (run (fun _ => true) [applyLockFirst 0, ticketTouch] (.start idle) staleView).conc.db =
        { epoch := 0, ticket := true, job := false } ∧
      (Sql.run .statementSnapshot [applyLockFirst 0, ticketTouch] (.start idle)
          (staleView.filterMap Event.plain)).db =
        { epoch := 0, ticket := true, job := false } ∧
      (Sql.run .serializable [applyLockFirst 0, ticketTouch] (.start idle)
          (staleView.filterMap Event.plain)).db =
        { epoch := 0, ticket := true, job := false } := by
  decide

/-! ## Classifying a guard for three engines -/

/-- The three isolation readings the Hub's engines give. -/
inductive Engine where
  /-- One transaction at a time: SQLite, a Durable Object. -/
  | serial
  /-- A snapshot per statement: PostgreSQL READ COMMITTED. -/
  | statementSnapshot
  /-- One snapshot per transaction, locking reads current: MySQL/InnoDB
  REPEATABLE READ. -/
  | transactionSnapshot
  deriving DecidableEq, Repr

/-- Every engine. -/
def Engine.all : List Engine :=
  [.serial, .statementSnapshot, .transactionSnapshot]

/-- How two parties share a guard row. -/
inductive Share where
  /-- Both lock it before they read the guarded facts. -/
  | lock
  /-- Both compare its version and advance it. -/
  | advance
  deriving DecidableEq, Repr

/-- A guard's declaration with the two facts the transaction snapshot needs. -/
structure Portable where
  /-- The guard and what backs it. -/
  decl : GuardDecl
  /-- Whether the statement that reads the guarded facts reads them with a
  locking read. -/
  lockingRead : Bool
  /-- For a shared guard row, how it is shared. Ignored otherwise. -/
  share : Share := .advance
  deriving DecidableEq, Repr

/-- Whether a guard is backed on an engine.

* Serial engines run one transaction at a time; every guard holds.
* Under statement snapshots a guard is backed as `Hub.Sql.Guard` says.
* Under the transaction snapshot a compare-and-swap, a unique key, and a
  stable fact are backed as they are; a locked row, and a guard row shared by
  lock, are backed only when the guarded facts are read by a locking read; a
  guard row shared by advancing its version is backed with any read. -/
def soundOn (engine : Engine) (g : Portable) : Bool :=
  match engine with
  | .serial => true
  | .statementSnapshot => g.decl.backing.isBacked
  | .transactionSnapshot =>
    match g.decl.backing with
    | .compareAndSwap | .uniqueKey | .stableFact => true
    | .lockedRow => g.lockingRead
    | .sharedGuardRow =>
      match g.share with
      | .advance => true
      | .lock => g.lockingRead
    | .observed => false

/-- Whether every guard is backed on every engine. -/
def portable (guards : List Portable) : Bool :=
  guards.all fun g => Engine.all.all fun engine => soundOn engine g

/-- The guards that are not backed on an engine: the ones to change before
running on it. -/
def unsoundOn (engine : Engine) (guards : List Portable) : List Portable :=
  guards.filter fun g => !soundOn engine g

/-- Every guard holds on a serial engine. -/
theorem soundOn_serial (g : Portable) : soundOn .serial g = true := rfl

/-- Under statement snapshots `soundOn` is the backing check of
`Hub.Sql.Guard`. -/
theorem soundOn_statementSnapshot (g : Portable) :
    soundOn .statementSnapshot g = g.decl.backing.isBacked := rfl

/-- A guard backed under the transaction snapshot is backed under statement
snapshots: the transaction snapshot only adds requirements. -/
theorem soundOn_transaction_backed {g : Portable} (h : soundOn .transactionSnapshot g = true) :
    soundOn .statementSnapshot g = true := by
  unfold soundOn at h ⊢
  cases tag : g.decl.backing <;> simp [tag, Backing.isBacked] at h ⊢

/-- A guard read by a locking read is backed under the transaction snapshot
exactly when it is backed under statement snapshots. -/
theorem soundOn_transaction_locking {g : Portable} (locking : g.lockingRead = true) :
    soundOn .transactionSnapshot g = soundOn .statementSnapshot g := by
  unfold soundOn
  cases tag : g.decl.backing <;> cases share : g.share <;> simp [Backing.isBacked, locking]

/-- A list is portable exactly when every guard is backed under the
transaction snapshot, the most demanding of the three readings. -/
theorem portable_iff (guards : List Portable) :
    portable guards = true ↔ ∀ g, g ∈ guards → soundOn .transactionSnapshot g = true := by
  simp only [portable, Engine.all, List.all_eq_true, List.mem_cons, List.not_mem_nil, or_false]
  constructor
  · exact fun h g mem => h g mem _ (.inr (.inr rfl))
  · rintro h g mem engine (rfl | rfl | rfl)
    · rfl
    · exact soundOn_transaction_backed (h g mem)
    · exact h g mem

/-- Portable guards pass the backing check of `Hub.Sql.Guard`. -/
theorem portable_allBacked {guards : List Portable} (h : portable guards = true) :
    allBacked (guards.map (·.decl)) = true := by
  rw [allBacked_iff]
  intro decl mem
  obtain ⟨g, g_mem, rfl⟩ := List.mem_map.mp mem
  have := soundOn_transaction_backed ((portable_iff guards).mp h g g_mem)
  rw [soundOn_statementSnapshot] at this
  exact (Backing.isBacked_iff _).mp this

/-- Guards that are all compare-and-swap or unique-key guards are portable
with no further condition: these are the recipes that need no statement
ordering and no locking read on any engine. -/
theorem portable_of_commitTime {guards : List Portable}
    (h : ∀ g, g ∈ guards → g.decl.backing = .compareAndSwap ∨ g.decl.backing = .uniqueKey) :
    portable guards = true := by
  rw [portable_iff]
  intro g mem
  rcases h g mem with tag | tag <;> simp [soundOn, tag]

/-! ## Schedules over rows -/

/-- Runs a schedule of transactions over rows under the transaction
snapshot. `locking` says which transactions read their observed conditions
with locking reads. -/
def runRows (locking : Nat → Bool) (txs : List Rows.Tx) (db : Rows.Db) (events : List Event) :
    RConc Rows.Db :=
  run locking (txs.map Rows.Tx.toTxn) (.start db) events

end Hub.Sql.Repeatable
