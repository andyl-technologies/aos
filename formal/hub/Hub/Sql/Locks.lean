import Hub.Sql.Isolation

/-!
# Row locks taken statement by statement, lock order, and deadlock

`Hub.Sql.Isolation` takes every lock of a transaction in one step when the
transaction begins. A real engine takes a row lock when the statement that
names the row runs, and keeps it until the transaction ends. Two transactions
can therefore each hold a row the other wants next, and wait for each other
forever. The engine breaks such a cycle by rolling one of them back (the
*victim*), and the Hub's database layer retries the victim's batch.

This module models exactly that, and proves the three things the Hub relies
on: a global lock order rules deadlock out; a victim's rollback and retry are
harmless; and the "lock the guard row first" recipe is as strong with
statement-time locks as it is with locks taken at begin.

## The model

A transaction (`Prog`) is a list of statements followed by a commit. Each
statement (`LStmt`) names

* `lock`: the row it locks that the transaction does not hold yet, if any.
  An `UPDATE`, a `DELETE`, a `SELECT ... FOR UPDATE`, and an insert of a key
  under a unique constraint all lock the row they name. A statement that
  touches only rows the transaction already holds has no new lock.
* `reads`: the guards it reads from its own statement snapshot, taken when
  the statement runs. These are the reads of rows the statement does not
  lock: a `NOT EXISTS` over another table.

The transaction's `backed` guards and its `write` are those of
`Hub.Sql.Isolation`: guards on rows the transaction holds, true at commit, and
the change applied at commit.

Each transaction has a `Slot`: how many of its statements have run (`pc`) and
whether every snapshot read so far answered true (`seen`). The locks it holds
are the locks of the statements it has run. The events are:

* `advance i`: transaction `i` runs its next statement. If the statement's
  lock is held by another transaction it waits: nothing changes and the wait
  is logged. Otherwise it takes the lock and records the statement's read.
* `commit i`: a transaction that has run every statement commits if its
  reads all answered true and its backed guards hold now; otherwise it rolls
  back. Either way it releases its locks and returns to its start.
* `abort i`: the transaction rolls back for any reason and releases its
  locks.
* `detect`: the engine's deadlock detector. If some transaction is on a cycle
  of waits it rolls back the first such transaction, the victim.

A rolled-back transaction is back at its start, so a later `advance` of the
same transaction is its retry.

Writes happen at commit. A statement of a real transaction writes when it
runs, but what it writes is on rows the transaction holds and is invisible to
every other transaction until commit, so nothing another transaction does can
depend on it; and a rollback discards it. The model therefore loses nothing by
applying the write at commit, and "a rollback leaves no partial effect"
(`rollback_keeps_db`) is the statement that it discards everything.

## Lock order

`Ordered rank p` says transaction `p` takes its locks in strictly increasing
`rank`. When every transaction is ordered by one `rank`:

* no cycle of waits exists in any state (`ordered_no_cycle`), so the
  detector never finds a victim (`ordered_detect_idle`);
* a transaction that waits is waiting, directly or through other waiters, on
  a transaction that is not waiting and can run its next statement or commit
  (`ordered_waiter_has_runner`). Nothing is stuck.

Neither statement needs an assumption about the reachable states: it holds in
every state of the model.

The Hub's order is stated and checked in `Hub.Sql.LockOrder`: the
organization's usage row, then the cache's or registry's state row, then the
rows that state row guards (claims, tickets, jobs, objects) in key order.
That module also has the counterexample, two transactions that take two rows
in opposite orders.

## Rollback and retry

* `rollback_keeps_db`: an abort, a failed commit, and the detector's
  rollback leave the database exactly as it was.
* `rollback_releases`: the rolled-back transaction holds no lock afterwards.
* `run_serial_writes`: whatever the schedule, the database changes only by
  whole committed writes of transactions whose backed guards held.
* `retry_commits_once`: a transaction whose backed guards require an unspent
  latch and whose write spends it (a unique claim key, a compared and
  advanced version: the guards `Hub.Sql.Guard` calls `uniqueKey` and
  `compareAndSwap`) commits at most once in any schedule, however many times
  it is rolled back and retried, and also when it is retried after it had in
  fact committed.

So the database layer may retry a deadlock victim's batch blindly, provided
the batch's guards are backed in the sense of `Hub.Sql.Guard`.

## Lock first, with statement-time locks

`LockFirst g progs` says every transaction's first statement locks the row
`g`. `lockFirst_serial` proves that every schedule of such transactions takes
only atomic steps of the corresponding `Hub.Sql.Isolation` transactions
(`Prog.toTxn`): from the moment a transaction holds `g`, no other transaction
can commit, so what its later statements read is still true when it commits.

`Hub.Sql.LockOrder` applies it to collection apply against ticket begin:
with the state row locked by the first statement of both, no schedule reaches
a ticket and a deletion job active together. It also gives the schedule that
breaks apply as it is shaped today, where the claim insert reads "no active
ticket" before the statement that locks the state row.

`Hub.Sql.LockRows` instantiates this module for the row database of
`Hub.Sql.Rows`, which is what the reference executable replays.

## What an implementer must do

* Take row locks in the order usage row, state row, guarded rows by key, in
  every batch. A batch that needs the state row names it in its first
  statement.
* Keep the retry of a deadlock victim (PostgreSQL `40P01`, MySQL `1213`), and
  retry only after the engine has acknowledged the rollback.
* Lead every retried batch with a guard its own commit falsifies.

## Assumptions

* A row lock is exclusive and is held until the transaction ends.
* A statement that needs a held row waits; it does not fail and does not
  read the row.
* The detector rolls back a transaction only when it is on a cycle of waits,
  and a rolled-back transaction has written nothing.

## Theorems

* `waits_rank`, `path_rank`: along a wait, and along a chain of waits, the
  rank of the wanted row strictly increases.
* `ordered_no_cycle`: with one lock order, no state has a cycle of waits.
* `chase_path`, `ordered_not_deadlocked`, `ordered_detect_idle`: the detector
  finds only real cycles, so with one lock order it never rolls anything
  back.
* `ordered_waiter_has_runner`: with one lock order, every waiter leads to a
  transaction that is not waiting.
* `advance_runs`: a transaction that is not waiting runs its next statement.
* `step_effect`, `step_move`: every event commits one transaction whose
  guards held, or leaves the database and the commit log alone; in detail, it
  runs one statement, commits, rolls one transaction back, or moves nothing.
* `step_held`: a row held after an event was held before by the same
  transaction, or was taken by this event from nobody.
* `rollback_keeps_db`, `rollback_releases`: a rollback writes nothing and
  holds nothing.
* `run_serial_writes`: the database changes only by whole committed writes.
* `retry_commits_once`: a latch-guarded transaction commits at most once
  across rollbacks and retries.
* `Exclusive.step`, `locks_exclusive`: in every run, no row is held by two
  transactions.
* `Sound.start`, `Sound.step`: under lock-first, locks are exclusive and a
  transaction's recorded reads are still true while it runs.
* `lockFirst_serial`: lock-first transactions with statement-time locks take
  only atomic steps.
-/

namespace Hub.Sql.Locks

variable {κ σ : Type}

/-! ## Transactions as statement lists -/

/-- One statement of a transaction, as far as locking and reading go. -/
structure LStmt (κ σ : Type) where
  /-- The row the statement locks that the transaction does not hold yet. -/
  lock : Option κ
  /-- The guards the statement reads from its own snapshot. -/
  reads : σ → Bool

/-- A transaction: its statements in order, the guards true at commit, and
the write applied at commit. -/
structure Prog (κ σ : Type) where
  /-- The statements, in the order they run. -/
  stmts : List (LStmt κ σ)
  /-- The guards evaluated against the committed state at commit, on rows the
  transaction holds. -/
  backed : σ → Bool
  /-- The write applied at commit. -/
  write : σ → σ

/-- The rows a transaction locks, in the order it locks them. -/
def Prog.locks (p : Prog κ σ) : List κ :=
  p.stmts.filterMap (·.lock)

/-- The `Hub.Sql.Isolation` transaction a program stands for: the same locks,
every statement's reads as its observed guards, and the same commit. -/
def Prog.toTxn (p : Prog κ σ) : Txn κ σ :=
  { locks := p.locks
    observed := fun s => p.stmts.all (·.reads s)
    backed := p.backed
    write := p.write }

/-- Where one transaction is. -/
structure Slot where
  /-- How many of its statements have run. -/
  pc : Nat
  /-- Whether every snapshot read so far answered true. -/
  seen : Bool
  deriving DecidableEq, Repr

/-- A transaction at its start. -/
def Slot.idle : Slot := ⟨0, true⟩

/-- The database, each transaction's position, and the logs. -/
structure State (σ : Type) where
  /-- The committed state. -/
  db : σ
  /-- Each transaction's position, by index. -/
  slot : Nat → Slot
  /-- The transactions that committed, in order. -/
  committed : List Nat
  /-- The transactions that rolled back, in order. -/
  aborted : List Nat
  /-- The statements that had to wait for a lock, by transaction, in order. -/
  waited : List Nat
  /-- The transactions the deadlock detector rolled back, in order. -/
  victims : List Nat

/-- A database with every transaction at its start. -/
def State.start (db : σ) : State σ :=
  { db, slot := fun _ => Slot.idle, committed := [], aborted := [], waited := [], victims := [] }

/-- The positions after transaction `i` moves to `to`. -/
def setSlot (slot : Nat → Slot) (i : Nat) (to : Slot) : Nat → Slot :=
  fun j => if j = i then to else slot j

/-- The state after transaction `i` rolls back: it is at its start, holds
nothing, and the database is as it was. -/
def rollback (s : State σ) (i : Nat) : State σ :=
  { s with slot := setSlot s.slot i Slot.idle, aborted := s.aborted ++ [i] }

variable [DecidableEq κ]

/-! ## Who holds and who waits -/

/-- Whether transaction `j` holds row `k`: a statement it has run locked it. -/
def held (progs : List (Prog κ σ)) (s : State σ) (j : Nat) (k : κ) : Bool :=
  match progs[j]? with
  | some p => (p.stmts.take (s.slot j).pc).any fun st => st.lock == some k
  | none => false

/-- The row transaction `i`'s next statement locks, if it has a next
statement and that statement locks one. -/
def want (progs : List (Prog κ σ)) (s : State σ) (i : Nat) : Option κ :=
  match progs[i]? with
  | some p => (p.stmts[(s.slot i).pc]?).bind (·.lock)
  | none => none

/-- A transaction other than `i` that holds row `k`. -/
def holder (progs : List (Prog κ σ)) (s : State σ) (i : Nat) (k : κ) : Option Nat :=
  (List.range progs.length).find? fun j => j != i && held progs s j k

/-- The transaction `i` is waiting for: the holder of the row its next
statement locks. -/
def waitsOn (progs : List (Prog κ σ)) (s : State σ) (i : Nat) : Option Nat :=
  match want progs s i with
  | some k => holder progs s i k
  | none => none

/-- A chain of waits from one transaction to another. -/
inductive Path (progs : List (Prog κ σ)) (s : State σ) : Nat → Nat → Prop where
  /-- `i` waits for `j`. -/
  | single {i j : Nat} : waitsOn progs s i = some j → Path progs s i j
  /-- `i` waits for `m`, from which a chain leads to `j`. -/
  | cons {i m j : Nat} : waitsOn progs s i = some m → Path progs s m j → Path progs s i j

/-- Follows waits from `j` for at most `fuel` steps, looking for `target`. -/
def chase (progs : List (Prog κ σ)) (s : State σ) : Nat → Nat → Nat → Bool
  | 0, _, _ => false
  | fuel + 1, j, target =>
    match waitsOn progs s j with
    | some h => h == target || chase progs s fuel h target
    | none => false

/-- Whether transaction `i` is on a cycle of waits. Each waiter waits for one
holder, so following waits for as many steps as there are transactions finds
every cycle. -/
def deadlocked (progs : List (Prog κ σ)) (s : State σ) (i : Nat) : Bool :=
  chase progs s progs.length i i

/-- The transaction the detector rolls back: the first one on a cycle. -/
def victim (progs : List (Prog κ σ)) (s : State σ) : Option Nat :=
  (List.range progs.length).find? (deadlocked progs s)

/-! ## Events -/

/-- One event of a schedule. Transactions are named by position. -/
inductive Event where
  /-- The transaction runs its next statement, or waits for its lock. -/
  | advance (i : Nat)
  /-- The transaction commits or, if a guard fails, rolls back. -/
  | commit (i : Nat)
  /-- The transaction rolls back: a dropped connection, a crash, a timeout. -/
  | abort (i : Nat)
  /-- The deadlock detector runs. -/
  | detect
  deriving DecidableEq, Repr

/-- One event. An event that does not apply (an unknown transaction, a
commit before the last statement) changes nothing. -/
def step (progs : List (Prog κ σ)) (s : State σ) : Event → State σ
  | .advance i =>
    match progs[i]? with
    | none => s
    | some p =>
      match p.stmts[(s.slot i).pc]? with
      | none => s
      | some st =>
        match waitsOn progs s i with
        | some _ => { s with waited := s.waited ++ [i] }
        | none =>
          { s with
            slot := setSlot s.slot i ⟨(s.slot i).pc + 1, (s.slot i).seen && st.reads s.db⟩ }
  | .commit i =>
    match progs[i]? with
    | none => s
    | some p =>
      if (s.slot i).pc = p.stmts.length then
        if (s.slot i).seen && p.backed s.db then
          { s with db := p.write s.db, slot := setSlot s.slot i Slot.idle,
                   committed := s.committed ++ [i] }
        else rollback s i
      else s
  | .abort i => if (s.slot i).pc = 0 then s else rollback s i
  | .detect =>
    match victim progs s with
    | some i => { rollback s i with victims := s.victims ++ [i] }
    | none => s

/-- Runs a schedule. -/
def run (progs : List (Prog κ σ)) (s : State σ) (events : List Event) : State σ :=
  events.foldl (step progs) s

/-! ## Lock order -/

/-- The transaction takes its locks in strictly increasing rank. -/
def Ordered (rank : κ → Nat) (p : Prog κ σ) : Prop :=
  p.locks.Pairwise fun a b => rank a < rank b

/-- Whether a transaction is ordered is decided by comparing its locks. -/
instance (rank : κ → Nat) (p : Prog κ σ) : Decidable (Ordered rank p) := by
  unfold Ordered; infer_instance

/-- A row a transaction holds ranks below the row it wants next. -/
private theorem held_below_want {rank : κ → Nat} {p : Prog κ σ} (ordered : Ordered rank p)
    {pc : Nat} {k k' : κ} (holds : ((p.stmts.take pc).any fun st => st.lock == some k) = true)
    (next : (p.stmts[pc]?).bind (·.lock) = some k') : rank k < rank k' := by
  obtain ⟨st, st_mem, st_lock⟩ := List.any_eq_true.mp holds
  obtain ⟨st', at_pc, st'_lock⟩ := Option.bind_eq_some_iff.mp next
  have later : st' ∈ p.stmts.drop pc := by
    refine List.mem_of_getElem? (i := 0) ?_
    rw [List.getElem?_drop]
    exact at_pc
  have split : p.locks =
      (p.stmts.take pc).filterMap (·.lock) ++ (p.stmts.drop pc).filterMap (·.lock) := by
    rw [← List.filterMap_append, List.take_append_drop]
    rfl
  unfold Ordered at ordered
  rw [split] at ordered
  refine (List.pairwise_append.mp ordered).2.2 k ?_ k' ?_
  · exact List.mem_filterMap.mpr ⟨st, st_mem, by simpa using st_lock⟩
  · exact List.mem_filterMap.mpr ⟨st', later, st'_lock⟩

/-- Along a wait the rank of the wanted row strictly increases: the row `i`
wants is one `j` already holds, and `j`, if it wants a row, wants a later
one. -/
theorem waits_rank {rank : κ → Nat} {progs : List (Prog κ σ)}
    (ordered : ∀ p, p ∈ progs → Ordered rank p) {s : State σ} {i j : Nat}
    (waits : waitsOn progs s i = some j) :
    ∃ k, want progs s i = some k ∧ ∀ k', want progs s j = some k' → rank k < rank k' := by
  unfold waitsOn at waits
  cases wanted : want progs s i with
  | none => simp [wanted] at waits
  | some k =>
    simp only [wanted] at waits
    refine ⟨k, rfl, fun k' next => ?_⟩
    have found := List.find?_some waits
    simp only [Bool.and_eq_true] at found
    have holds := found.2
    unfold held at holds
    unfold want at next
    cases at_j : progs[j]? with
    | none => simp [at_j] at holds
    | some p =>
      simp only [at_j] at holds next
      exact held_below_want (ordered p (List.mem_of_getElem? at_j)) holds next

/-- Along a chain of waits the rank of the wanted row strictly increases. -/
theorem path_rank {rank : κ → Nat} {progs : List (Prog κ σ)}
    (ordered : ∀ p, p ∈ progs → Ordered rank p) {s : State σ} {i j : Nat}
    (path : Path progs s i j) :
    ∃ k, want progs s i = some k ∧ ∀ k', want progs s j = some k' → rank k < rank k' := by
  induction path with
  | single waits => exact waits_rank ordered waits
  | cons waits _ ih =>
    obtain ⟨k, wanted, below⟩ := waits_rank ordered waits
    obtain ⟨km, wanted_m, below_m⟩ := ih
    exact ⟨k, wanted, fun k' next => Nat.lt_trans (below km wanted_m) (below_m k' next)⟩

/-- **One lock order, no deadlock.** When every transaction takes its locks
in increasing rank, no state has a cycle of waits. -/
theorem ordered_no_cycle {rank : κ → Nat} {progs : List (Prog κ σ)}
    (ordered : ∀ p, p ∈ progs → Ordered rank p) (s : State σ) (i : Nat) : ¬ Path progs s i i := by
  intro cycle
  obtain ⟨k, wanted, below⟩ := path_rank ordered cycle
  exact Nat.lt_irrefl _ (below k wanted)

/-- What the detector's search finds is a chain of waits. -/
theorem chase_path {progs : List (Prog κ σ)} {s : State σ} :
    ∀ (fuel j target : Nat), chase progs s fuel j target = true → Path progs s j target
  | 0, _, _, found => by simp [chase] at found
  | fuel + 1, j, target, found => by
    unfold chase at found
    cases waits : waitsOn progs s j with
    | none => simp [waits] at found
    | some h =>
      simp only [waits, Bool.or_eq_true, beq_iff_eq] at found
      rcases found with rfl | further
      · exact .single waits
      · exact .cons waits (chase_path fuel h target further)

/-- With one lock order the detector finds no transaction on a cycle. -/
theorem ordered_not_deadlocked {rank : κ → Nat} {progs : List (Prog κ σ)}
    (ordered : ∀ p, p ∈ progs → Ordered rank p) (s : State σ) (i : Nat) :
    deadlocked progs s i = false := by
  cases found : deadlocked progs s i with
  | false => rfl
  | true => exact absurd (chase_path _ _ _ found) (ordered_no_cycle ordered s i)

/-- With one lock order the detector never rolls a transaction back. -/
theorem ordered_detect_idle {rank : κ → Nat} {progs : List (Prog κ σ)}
    (ordered : ∀ p, p ∈ progs → Ordered rank p) (s : State σ) :
    step progs s .detect = s := by
  have none : victim progs s = none := by
    refine List.find?_eq_none.mpr fun i _ => ?_
    rw [ordered_not_deadlocked ordered s i]
    exact Bool.false_ne_true
  simp [step, none]

/-- **Nothing is stuck.** With one lock order, a transaction that waits is
waiting, directly or through other waiters, for a transaction that is not
waiting: one whose next statement or commit goes through. `bound` is any
number no lock's rank exceeds; a finite list of transactions always has one. -/
theorem ordered_waiter_has_runner {rank : κ → Nat} {progs : List (Prog κ σ)}
    (ordered : ∀ p, p ∈ progs → Ordered rank p) (bound : Nat)
    (bounded : ∀ p, p ∈ progs → ∀ k, k ∈ p.locks → rank k ≤ bound)
    (s : State σ) {i h : Nat} (waits : waitsOn progs s i = some h) :
    ∃ j, Path progs s i j ∧ waitsOn progs s j = none := by
  have bounded : ∀ j k, want progs s j = some k → rank k ≤ bound := by
    intro j k wanted
    unfold want at wanted
    cases at_j : progs[j]? with
    | none => simp [at_j] at wanted
    | some p =>
      simp only [at_j] at wanted
      obtain ⟨st, at_pc, locks⟩ := Option.bind_eq_some_iff.mp wanted
      exact bounded p (List.mem_of_getElem? at_j) k
        (List.mem_filterMap.mpr ⟨st, List.mem_of_getElem? at_pc, locks⟩)
  suffices climb : ∀ (room i h : Nat) (k : κ), want progs s i = some k → bound - rank k ≤ room →
      waitsOn progs s i = some h → ∃ j, Path progs s i j ∧ waitsOn progs s j = none by
    obtain ⟨k, wanted, _⟩ := waits_rank ordered waits
    exact climb _ i h k wanted (Nat.le_refl _) waits
  intro room
  induction room with
  | zero =>
    intro i h k wanted tight waits
    obtain ⟨k₀, wanted₀, below⟩ := waits_rank ordered waits
    rw [wanted] at wanted₀
    cases wanted₀
    refine ⟨h, .single waits, ?_⟩
    cases next : waitsOn progs s h with
    | none => rfl
    | some h' =>
      obtain ⟨k', wanted', _⟩ := waits_rank ordered next
      have := below k' wanted'
      have := bounded h k' wanted'
      omega
  | succ room ih =>
    intro i h k wanted near waits
    obtain ⟨k₀, wanted₀, below⟩ := waits_rank ordered waits
    rw [wanted] at wanted₀
    cases wanted₀
    cases next : waitsOn progs s h with
    | none => exact ⟨h, .single waits, next⟩
    | some h' =>
      obtain ⟨k', wanted', _⟩ := waits_rank ordered next
      have := below k' wanted'
      have := bounded h k' wanted'
      obtain ⟨j, path, runs⟩ := ih h h' k' wanted' (by omega) next
      exact ⟨j, .cons waits path, runs⟩

/-- A transaction that has a next statement and is not waiting runs it. -/
theorem advance_runs {progs : List (Prog κ σ)} {s : State σ} {i : Nat} {p : Prog κ σ}
    {st : LStmt κ σ} (found : progs[i]? = some p) (next : p.stmts[(s.slot i).pc]? = some st)
    (free : waitsOn progs s i = none) :
    ((step progs s (.advance i)).slot i).pc = (s.slot i).pc + 1 := by
  simp [step, found, next, free, setSlot]

/-! ## What one event can do -/

/-- The two things an event can do to the database and the commit log. -/
inductive Effect (progs : List (Prog κ σ)) (s s' : State σ) : Prop where
  /-- A transaction that had run every statement committed: its reads all
  answered true and its backed guards held in the current state. -/
  | committed (i : Nat) (p : Prog κ σ) (found : progs[i]? = some p)
      (finished : (s.slot i).pc = p.stmts.length) (seen : (s.slot i).seen = true)
      (backed : p.backed s.db = true) (db : s'.db = p.write s.db)
      (slot : s'.slot = setSlot s.slot i Slot.idle)
      (committed : s'.committed = s.committed ++ [i])
  /-- Nothing was written: a statement ran or waited, a transaction rolled
  back, or the event did not apply. -/
  | idle (db : s'.db = s.db) (committed : s'.committed = s.committed)

/-- Every event has one of the two effects. -/
theorem step_effect (progs : List (Prog κ σ)) (s : State σ) (e : Event) :
    Effect progs s (step progs s e) := by
  cases e with
  | advance i =>
    simp only [step]
    split
    · exact .idle rfl rfl
    · split
      · exact .idle rfl rfl
      · split <;> exact .idle rfl rfl
  | commit i =>
    cases found : progs[i]? with
    | none =>
      simp only [step, found]
      exact .idle rfl rfl
    | some p =>
      simp only [step, found]
      split
      · next finished =>
        cases ok : (s.slot i).seen && p.backed s.db with
        | true =>
          simp only [ite_true]
          rw [Bool.and_eq_true] at ok
          exact .committed i p found finished ok.1 ok.2 rfl rfl rfl
        | false =>
          simp only [Bool.false_eq_true, ite_false]
          exact .idle rfl rfl
      · exact .idle rfl rfl
  | abort i =>
    simp only [step]
    split <;> exact .idle rfl rfl
  | detect =>
    simp only [step]
    split <;> exact .idle rfl rfl

/-! ## Rollback and retry -/

/-- **No partial effect.** A rollback, whether an abort, a failed commit, or
the detector's choice of victim, leaves the database and the commit log
exactly as they were. -/
theorem rollback_keeps_db (s : State σ) (i : Nat) :
    (rollback s i).db = s.db ∧ (rollback s i).committed = s.committed :=
  ⟨rfl, rfl⟩

/-- A rolled-back transaction holds no lock, so no transaction waits for it. -/
theorem rollback_releases (progs : List (Prog κ σ)) (s : State σ) (i : Nat) (k : κ) :
    held progs (rollback s i) i k = false := by
  unfold held
  cases progs[i]? <;> simp [rollback, setSlot, Slot.idle]

/-- The database changes only by whole committed writes: every run, with any
waits, rollbacks, and retries, takes only steps that apply one transaction's
write in a state where its backed guards held. -/
theorem run_serial_writes (progs : List (Prog κ σ)) (s : State σ) (events : List Event) :
    Star (fun a b => ∃ p, p ∈ progs ∧ p.backed a = true ∧ b = p.write a) s.db
      (run progs s events).db := by
  induction events generalizing s with
  | nil => exact .refl _
  | cons e rest ih =>
    refine Star.trans ?_ (ih (step progs s e))
    cases step_effect progs s e with
    | idle db => rw [db]; exact .refl _
    | committed i p found _ _ backed db =>
      rw [db]
      exact .single ⟨p, List.mem_of_getElem? found, backed, rfl⟩

/-- **A retried transaction commits at most once.** Suppose the transactions
of a set (the parties: typically one batch and its retries) require, in a
guard evaluated at commit, that a latch is not spent, and spend it by
committing, and no transaction restores a spent latch. Then at most one party
commits in any schedule, however often a party is rolled back and run again,
including a retry sent after the first attempt had committed. A unique claim
key and a compared and advanced version are such latches. -/
theorem retry_commits_once (progs : List (Prog κ σ)) (party : Nat → Bool) (spent : σ → Bool)
    (requires : ∀ i p, progs[i]? = some p → party i = true →
      ∀ a, p.backed a = true → spent a = false)
    (spends : ∀ i p, progs[i]? = some p → party i = true →
      ∀ a, p.backed a = true → spent (p.write a) = true)
    (keeps : ∀ p, p ∈ progs → ∀ a, p.backed a = true → spent a = true → spent (p.write a) = true)
    (db : σ) (events : List Event) :
    ((run progs (.start db) events).committed.filter party).length ≤ 1 := by
  have all : ∀ (s : State σ),
      (s.committed.filter party = [] ∨
        ((s.committed.filter party).length = 1 ∧ spent s.db = true)) →
      ((run progs s events).committed.filter party = [] ∨
        (((run progs s events).committed.filter party).length = 1 ∧
          spent (run progs s events).db = true)) := by
    intro s
    induction events generalizing s with
    | nil => exact id
    | cons e rest ih =>
      intro h
      refine ih _ ?_
      cases step_effect progs s e with
      | idle db committed => rwa [db, committed]
      | committed i p found _ _ backed db _ committed =>
        rw [db, committed, List.filter_append]
        cases is_party : party i with
        | false =>
          simp only [List.filter_cons, is_party, Bool.false_eq_true, ite_false, List.filter_nil,
            List.append_nil]
          rcases h with none | ⟨one, was⟩
          · exact .inl none
          · exact .inr ⟨one, keeps p (List.mem_of_getElem? found) s.db backed was⟩
        | true =>
          have open_now := requires i p found is_party s.db backed
          rcases h with none | ⟨_, was⟩
          · refine .inr ⟨?_, spends i p found is_party s.db backed⟩
            simp [none, is_party]
          · rw [was] at open_now
            cases open_now
  rcases all (.start db) (.inl rfl) with none | ⟨one, _⟩
  · simp [none]
  · omega

/-! ## Exclusive locks -/

/-- What an event does to the positions, in the detail the lock arguments
need. -/
inductive Move (progs : List (Prog κ σ)) (s : State σ) (e : Event) (s' : State σ) : Prop where
  /-- Transaction `i` ran its next statement without waiting. -/
  | ran (i : Nat) (p : Prog κ σ) (st : LStmt κ σ) (event : e = .advance i)
      (found : progs[i]? = some p)
      (next : p.stmts[(s.slot i).pc]? = some st) (free : waitsOn progs s i = none)
      (db : s'.db = s.db)
      (slot : s'.slot = setSlot s.slot i ⟨(s.slot i).pc + 1, (s.slot i).seen && st.reads s.db⟩)
  /-- Transaction `i` committed. -/
  | committed (i : Nat) (p : Prog κ σ) (found : progs[i]? = some p)
      (finished : (s.slot i).pc = p.stmts.length) (seen : (s.slot i).seen = true)
      (backed : p.backed s.db = true) (db : s'.db = p.write s.db)
      (slot : s'.slot = setSlot s.slot i Slot.idle)
  /-- Transaction `i` rolled back. -/
  | reset (i : Nat) (db : s'.db = s.db) (slot : s'.slot = setSlot s.slot i Slot.idle)
  /-- No transaction moved. -/
  | still (db : s'.db = s.db) (slot : s'.slot = s.slot)

/-- Every event is one of the four moves. -/
theorem step_move (progs : List (Prog κ σ)) (s : State σ) (e : Event) :
    Move progs s e (step progs s e) := by
  cases e with
  | advance i =>
    cases found : progs[i]? with
    | none =>
      simp only [step, found]
      exact .still rfl rfl
    | some p =>
      cases next : p.stmts[(s.slot i).pc]? with
      | none =>
        simp only [step, found, next]
        exact .still rfl rfl
      | some st =>
        cases free : waitsOn progs s i with
        | some h =>
          simp only [step, found, next, free]
          exact .still rfl rfl
        | none =>
          simp only [step, found, next, free]
          exact .ran i p st rfl found next free rfl rfl
  | commit i =>
    cases found : progs[i]? with
    | none =>
      simp only [step, found]
      exact .still rfl rfl
    | some p =>
      simp only [step, found]
      split
      · next finished =>
        cases ok : (s.slot i).seen && p.backed s.db with
        | true =>
          simp only [ite_true]
          rw [Bool.and_eq_true] at ok
          exact .committed i p found finished ok.1 ok.2 rfl rfl
        | false =>
          simp only [Bool.false_eq_true, ite_false]
          exact .reset i rfl rfl
      · exact .still rfl rfl
  | abort i =>
    simp only [step]
    split
    · exact .still rfl rfl
    · exact .reset i rfl rfl
  | detect =>
    simp only [step]
    split
    · next i _ => exact .reset i rfl rfl
    · exact .still rfl rfl

/-- Whether a transaction holds a row depends only on its own position. -/
private theorem held_congr {progs : List (Prog κ σ)} {s s' : State σ} {j : Nat}
    (same : s'.slot j = s.slot j) (k : κ) : held progs s' j k = held progs s j k := by
  simp [held, same]

/-- A transaction at its start holds nothing. -/
private theorem held_idle {progs : List (Prog κ σ)} {s : State σ} {j : Nat}
    (idle : s.slot j = Slot.idle) (k : κ) : held progs s j k = false := by
  unfold held
  cases progs[j]? <;> simp [idle, Slot.idle]

/-- A transaction that holds a row after some transaction returned to its
start held it before. -/
private theorem held_of_reset {progs : List (Prog κ σ)} {s s' : State σ} {i j : Nat} {k : κ}
    (slot : s'.slot = setSlot s.slot i Slot.idle) (holds : held progs s' j k = true) :
    held progs s j k = true := by
  cases same : decide (j = i) with
  | true =>
    have idle : s'.slot j = Slot.idle := by simp [slot, setSlot, of_decide_eq_true same]
    rw [held_idle idle] at holds
    cases holds
  | false =>
    have kept : s'.slot j = s.slot j := by simp [slot, setSlot, of_decide_eq_false same]
    rwa [held_congr kept] at holds

/-- When no other transaction is found holding a row, none holds it. -/
private theorem holder_none {progs : List (Prog κ σ)} {s : State σ} {i : Nat} {k : κ}
    (none : holder progs s i k = none) {j : Nat} (other : j ≠ i) : held progs s j k = false := by
  cases holds : held progs s j k with
  | false => rfl
  | true =>
    have inRange : j < progs.length := by
      unfold held at holds
      cases at_j : progs[j]? with
      | none => simp [at_j] at holds
      | some p => exact (List.getElem?_eq_some_iff.mp at_j).1
    have := List.find?_eq_none.mp none j (List.mem_range.mpr inRange)
    simp [other, holds] at this

/-- A row held after an event was held before by the same transaction, or
was taken by this event from nobody. -/
theorem step_held (progs : List (Prog κ σ)) (s : State σ) (e : Event) {j : Nat} {k : κ}
    (holds : held progs (step progs s e) j k = true) :
    held progs s j k = true ∨ (e = .advance j ∧ ∀ j', j' ≠ j → held progs s j' k = false) := by
  cases step_move progs s e with
  | still _ slot => exact .inl (by rwa [held_congr (congrFun slot j)] at holds)
  | reset i _ slot => exact .inl (held_of_reset slot holds)
  | committed i _ _ _ _ _ _ slot => exact .inl (held_of_reset slot holds)
  | ran i p st event found next free _ slot =>
    by_cases same : j = i
    · subst same
      unfold held at holds ⊢
      simp only [found, slot, setSlot, ite_true, List.take_add_one, next, Option.toList_some,
        List.any_append, List.any_cons, List.any_nil, Bool.or_false, Bool.or_eq_true,
        beq_iff_eq] at holds ⊢
      rcases holds with before | taken
      · exact .inl before
      · refine .inr ⟨event, fun j' other => ?_⟩
        have wanted : want progs s j = some k := by simp [want, found, next, taken]
        unfold waitsOn at free
        rw [wanted] at free
        exact holder_none free other
    · have kept : (step progs s e).slot j = s.slot j := by simp [slot, setSlot, same]
      exact .inl (by rwa [held_congr kept] at holds)

/-- No row is held by two transactions. -/
def Exclusive (progs : List (Prog κ σ)) (s : State σ) : Prop :=
  ∀ i j k, held progs s i k = true → held progs s j k = true → i = j

/-- Every event keeps locks exclusive. -/
theorem Exclusive.step {progs : List (Prog κ σ)} {s : State σ} (h : Exclusive progs s)
    (e : Event) : Exclusive progs (step progs s e) := by
  intro i j k hi hj
  rcases step_held progs s e hi with was_i | ⟨by_i, free_i⟩
  · rcases step_held progs s e hj with was_j | ⟨_, free_j⟩
    · exact h i j k was_i was_j
    · apply Classical.byContradiction
      intro ne
      rw [free_j i ne] at was_i
      cases was_i
  · rcases step_held progs s e hj with was_j | ⟨by_j, _⟩
    · apply Classical.byContradiction
      intro ne
      rw [free_i j (fun eq => ne eq.symm)] at was_j
      cases was_j
    · rw [by_i] at by_j
      cases by_j
      rfl

/-- **Locks are exclusive.** In every run from a state with every transaction
at its start, no row is held by two transactions. -/
theorem locks_exclusive (progs : List (Prog κ σ)) (db : σ) (events : List Event) :
    Exclusive progs (run progs (.start db) events) := by
  have all : ∀ s : State σ, Exclusive progs s → Exclusive progs (run progs s events) := by
    intro s
    induction events generalizing s with
    | nil => exact id
    | cons e rest ih => exact fun h => ih _ (h.step e)
  refine all _ fun i j k hi => ?_
  rw [held_idle (s := State.start db) rfl] at hi
  cases hi

/-! ## Lock first -/

/-- Every transaction's first statement locks the row `g`. -/
def LockFirst (g : κ) (progs : List (Prog κ σ)) : Prop :=
  ∀ p, p ∈ progs → ∃ st rest, p.stmts = st :: rest ∧ st.lock = some g

/-- What holds in every run of lock-first transactions. -/
structure Sound (progs : List (Prog κ σ)) (s : State σ) : Prop where
  /-- No row is held by two transactions. -/
  exclusive : Exclusive progs s
  /-- Every read a running transaction recorded as true is true of the
  current database. -/
  fresh : ∀ i p, progs[i]? = some p → (s.slot i).seen = true →
    ∀ st, st ∈ p.stmts.take (s.slot i).pc → st.reads s.db = true

/-- Nothing is held and nothing has been read at the start. -/
theorem Sound.start (progs : List (Prog κ σ)) (db : σ) : Sound progs (.start db) :=
  { exclusive := locks_exclusive progs db []
    fresh := fun _ _ _ _ st mem => by simp [State.start, Slot.idle] at mem }

/-- A lock-first transaction that has run a statement holds the first row. -/
private theorem holds_first {g : κ} {progs : List (Prog κ σ)} (first : LockFirst g progs)
    {s : State σ} {i : Nat} {p : Prog κ σ} (found : progs[i]? = some p)
    (started : (s.slot i).pc ≠ 0) : held progs s i g = true := by
  obtain ⟨st, rest, shape, locks⟩ := first p (List.mem_of_getElem? found)
  obtain ⟨n, at_n⟩ := Nat.exists_eq_succ_of_ne_zero started
  simp [held, found, shape, at_n, locks]

/-- Every event of lock-first transactions keeps the run sound. -/
theorem Sound.step {g : κ} {progs : List (Prog κ σ)} (first : LockFirst g progs) {s : State σ}
    (h : Sound progs s) (e : Event) : Sound progs (step progs s e) := by
  refine ⟨h.exclusive.step e, fun j q found_j seen st mem => ?_⟩
  cases step_move progs s e with
  | still db slot =>
    rw [db]
    rw [slot] at seen mem
    exact h.fresh j q found_j seen st mem
  | reset i db slot =>
    rw [db]
    rw [slot] at seen mem
    by_cases same : j = i
    · simp [setSlot, same, Slot.idle] at mem
    · simp only [setSlot, same, ite_false] at seen mem
      exact h.fresh j q found_j seen st mem
  | ran i p st' _ found next _ db slot =>
    rw [db]
    rw [slot] at seen mem
    by_cases same : j = i
    · subst same
      rw [found] at found_j
      cases found_j
      simp only [setSlot, ite_true, Bool.and_eq_true] at seen
      simp only [setSlot, ite_true, List.take_add_one, next, Option.toList_some, List.mem_append,
        List.mem_singleton] at mem
      rcases mem with before | rfl
      · exact h.fresh j q found seen.1 st before
      · exact seen.2
    · simp only [setSlot, same, ite_false] at seen mem
      exact h.fresh j q found_j seen st mem
  | committed i p found finished _ _ _ slot =>
    -- The committer holds the first row, so no other transaction has started.
    rw [slot] at mem
    by_cases same : j = i
    · simp [setSlot, same, Slot.idle] at mem
    · simp only [setSlot, same, ite_false] at mem
      have started : (s.slot j).pc ≠ 0 := by
        intro zero
        simp [zero] at mem
      have committer : (s.slot i).pc ≠ 0 := by
        obtain ⟨_, _, shape, _⟩ := first p (List.mem_of_getElem? found)
        simp [finished, shape]
      exact absurd
        (h.exclusive j i g (holds_first first found_j started) (holds_first first found committer))
        same

/-- **Lock first, with statement-time locks.** When every transaction's first
statement locks one common row, every schedule takes only atomic steps of the
corresponding transactions: what a transaction read after taking the row is
still true when it commits, because nothing else could commit in between. -/
theorem lockFirst_serial {g : κ} {progs : List (Prog κ σ)} (first : LockFirst g progs) (db : σ)
    (events : List Event) :
    Star (Serial (progs.map Prog.toTxn)) db (run progs (.start db) events).db := by
  suffices all : ∀ s : State σ, Sound progs s →
      Star (Serial (progs.map Prog.toTxn)) s.db (run progs s events).db from
    all _ (Sound.start progs db)
  intro s
  induction events generalizing s with
  | nil => exact fun _ => .refl _
  | cons e rest ih =>
    intro h
    refine Star.trans ?_ (ih _ (h.step first e))
    cases step_move progs s e with
    | still db => rw [db]; exact .refl _
    | reset _ db => rw [db]; exact .refl _
    | ran _ _ _ _ _ _ _ db => rw [db]; exact .refl _
    | committed i p found finished seen backed db =>
      rw [db]
      refine .single ⟨p.toTxn, List.mem_map.mpr ⟨p, List.mem_of_getElem? found, rfl⟩, ?_, backed,
        rfl⟩
      refine List.all_eq_true.mpr fun st mem => h.fresh i p found seen st ?_
      rw [finished, List.take_length]
      exact mem

end Hub.Sql.Locks
