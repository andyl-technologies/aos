import Hub.Sql.Isolation

/-!
# Write skew between collection and upload, and two inserts of one key

Two worked cases of `Hub.Sql.Isolation`, in the shape the Hub has them.

## Collection against upload

A binary cache has one guard row, its collection state, holding an epoch.
Two transactions must exclude each other on an object key:

* *apply* turns a collection plan into deletion jobs. It must not run while a
  write ticket is active, because the ticket's upload would land on a key the
  job is about to delete.
* *ticket begin* admits an upload. It must not run while a deletion job is
  active on the key.

Each checks that the other's row is absent. Today the two transactions are
shaped as follows.

* Apply (`applyUnlocked`): its first statement inserts a claim row with a
  predicate that includes "no active ticket". Its second statement compares
  the epoch and advances it. The absence check is read from the first
  statement's snapshot. The epoch comparison comes after it.
* Ticket begin (`ticketTouch`): its first statement is a no-op update of the
  guard row, which locks the row but leaves the epoch alone. Its second
  statement inserts the ticket with a predicate that includes "no active
  deletion job".

`writeSkew_reached` is the schedule that breaks this under statement
snapshots. Apply reads "no ticket". Ticket begin then locks the guard row,
reads "no job", inserts its ticket, and commits. Apply's epoch comparison now
runs: the ticket did not move the epoch, so it passes, and apply commits its
jobs. A ticket and a deletion job are active together. `writeSkew_not_serial`
proves that no order of the two transactions run one at a time reaches that
state, so the schedule is a genuine anomaly and not a legal interleaving.
Neither the lock nor the epoch comparison helps, because the lock is not
shared and the comparison is against a counter the other party does not
advance.

The specification requires one of two repairs. Both are proved safe for every
schedule and any number of transactions.

* **Lock first** (`applyLockFirst` with `ticketTouch`,
  `lockFirst_exclusive`). Apply's first statement locks the guard row, before
  the statement that reads "no active ticket". Both parties now hold the same
  row from before their reads, so they never overlap. Ticket begin does not
  move the epoch, so an upload does not invalidate a collection plan.
* **Compare and advance** (`applyUnlocked` with `ticketCas`,
  `epochCas_exclusive`). Ticket begin compares the epoch it read and advances
  it. Whichever of the two commits second finds the epoch moved and rolls
  back. This needs no statement ordering, at the price that every admitted
  upload invalidates outstanding plans.

The specification prefers lock first where the guard row already exists and
is touched by both parties, and compare-and-advance where the two parties
already advance a common counter.

## Two inserts of one key

`insertKey k` inserts `k` under a unique constraint. `uniqueKey_at_most_one`
proves that among any transactions inserting keys, at most one that inserts
`k` commits, under either mode. `uniqueKey_exactly_one` checks every
interleaving of two inserts of one key: exactly one commits, and both modes
leave the same database. An absence check on the key a transaction itself
inserts needs no other protection.

## Theorems

* `exclusive_serial`: every atomic step of any of the four transaction shapes
  keeps a ticket and a deletion job from being active together.
* `writeSkew_reached`: with the current shapes, a statement-snapshot schedule
  ends with a ticket and a deletion job both active.
* `writeSkew_serializable`: the same schedule under the serializable reading
  commits the ticket and rolls apply back.
* `writeSkew_not_serial`: no run of the atomic model reaches a state with
  both active.
* `lockFirst_exclusive`: with apply locking the guard row first, no
  statement-snapshot schedule reaches a state with both active.
* `epochCas_exclusive`: with ticket begin comparing and advancing the epoch,
  no statement-snapshot schedule reaches a state with both active.
* `uniqueKey_at_most_one`: at most one insert of a given key commits, under
  either mode.
* `uniqueKey_exactly_one`: in every interleaving of two inserts of one key,
  exactly one commits and the two modes agree.
-/

namespace Hub.Sql.WriteSkew

/-! ## Collection against upload -/

/-- The rows the transactions lock. -/
inductive GuardRow where
  /-- The cache's collection-state row, which holds the epoch. -/
  | collectionState
  deriving DecidableEq, Repr

/-- One cache and one object key, as far as the exclusion is concerned. -/
structure Cache where
  /-- The epoch in the collection-state row. -/
  epoch : Nat
  /-- Whether a write ticket is active on the key. -/
  ticket : Bool
  /-- Whether a deletion job is active on the key. -/
  job : Bool
  deriving DecidableEq, Repr

/-- The property to keep: a ticket and a deletion job are never active
together. -/
def Cache.Exclusive (s : Cache) : Prop :=
  ¬ (s.ticket = true ∧ s.job = true)

/-- The write of apply: advance the epoch and create the deletion job. -/
def applyWrite (s : Cache) : Cache :=
  { s with epoch := s.epoch + 1, job := true }

/-- Apply as it is today. "No active ticket" is read from a snapshot; the
epoch comparison is on the row the transaction updates. Nothing is locked
before the read. -/
def applyUnlocked (e : Nat) : Txn GuardRow Cache :=
  { locks := []
    observed := fun s => !s.ticket && s.epoch == e
    backed := fun s => s.epoch == e
    write := applyWrite }

/-- Apply as specified under the lock-first repair: the same guards, with the
collection-state row locked before the read. -/
def applyLockFirst (e : Nat) : Txn GuardRow Cache :=
  { applyUnlocked e with locks := [.collectionState] }

/-- Ticket begin as it is today: lock the collection-state row without
changing it, then read "no active deletion job" and insert the ticket. -/
def ticketTouch : Txn GuardRow Cache :=
  { locks := [.collectionState]
    observed := fun s => !s.job
    backed := fun _ => true
    write := fun s => { s with ticket := true } }

/-- Ticket begin under the compare-and-advance repair: it compares the epoch
it read and advances it in the transaction that inserts the ticket. -/
def ticketCas (e : Nat) : Txn GuardRow Cache :=
  { locks := []
    observed := fun s => !s.job && s.epoch == e
    backed := fun s => s.epoch == e
    write := fun s => { s with epoch := s.epoch + 1, ticket := true } }

/-- A transaction of one of the four shapes. -/
def Shaped (t : Txn GuardRow Cache) : Prop :=
  (∃ e, t = applyUnlocked e) ∨ (∃ e, t = applyLockFirst e) ∨ t = ticketTouch ∨
    ∃ e, t = ticketCas e

/-- Run one at a time, every shape keeps the exclusion: apply runs only with
no ticket, and ticket begin only with no job. -/
theorem exclusive_serial {txns : List (Txn GuardRow Cache)} (shaped : ∀ t, t ∈ txns → Shaped t)
    (s s' : Cache) (h : s.Exclusive) (move : Serial txns s s') : s'.Exclusive := by
  obtain ⟨t, mem, observed, _, rfl⟩ := move
  revert h observed
  rcases shaped t mem with ⟨e, rfl⟩ | ⟨e, rfl⟩ | rfl | ⟨e, rfl⟩ <;>
    simp [Cache.Exclusive, applyUnlocked, applyLockFirst, applyWrite, ticketTouch, ticketCas] <;>
    intros <;> assumption

/-- The transactions as they are today: apply at epoch 0 and a ticket begin. -/
def current : List (Txn GuardRow Cache) :=
  [applyUnlocked 0, ticketTouch]

/-- An idle cache at epoch 0. -/
def idle : Cache :=
  { epoch := 0, ticket := false, job := false }

/-- The breaking schedule: apply reads, ticket begin reads and commits, apply
commits. -/
def skew : List Event :=
  [.begin 0, .begin 1, .commit 1, .commit 0]

/-- **Write skew.** With the current shapes, the schedule ends with a ticket
and a deletion job both active: each transaction read the other's row as
absent, and both committed. -/
theorem writeSkew_reached :
    (run .statementSnapshot current (.start idle) skew).db =
        { epoch := 1, ticket := true, job := true } ∧
      (run .statementSnapshot current (.start idle) skew).committed = [1, 0] := by
  decide

/-- Under the serializable reading the same schedule commits the ticket and
rolls apply back, as SQLite and a Durable Object would. -/
theorem writeSkew_serializable :
    (run .serializable current (.start idle) skew).db =
        { epoch := 0, ticket := true, job := false } ∧
      (run .serializable current (.start idle) skew).aborted = [0] := by
  decide

/-- No order of whole transactions reaches the state the skewed schedule
reached. The anomaly is not a legal interleaving. -/
theorem writeSkew_not_serial (s : Cache) (reach : Star (Serial current) idle s) : s.Exclusive := by
  have init : idle.Exclusive := by simp [Cache.Exclusive, idle]
  refine Star.invariant (exclusive_serial (txns := current) ?_) reach init
  intro t mem
  simp only [current, List.mem_cons, List.not_mem_nil, or_false] at mem
  rcases mem with rfl | rfl
  · exact .inl ⟨0, rfl⟩
  · exact .inr (.inr (.inl rfl))

/-- **Lock first.** When apply locks the collection-state row before it
reads, and ticket begin does too, no schedule of any number of applies and
ticket begins reaches a state with a ticket and a deletion job both active. -/
theorem lockFirst_exclusive (txns : List (Txn GuardRow Cache))
    (shapes : ∀ t, t ∈ txns → (∃ e, t = applyLockFirst e) ∨ t = ticketTouch)
    {s : Cache} (init : s.Exclusive) (events : List Event) :
    (run .statementSnapshot txns (.start s) events).db.Exclusive := by
  have d : Discipline txns Cache.epoch :=
    { monotone := by
        intro u mem s _
        rcases shapes u mem with ⟨e, rfl⟩ | rfl <;>
          simp [applyLockFirst, applyUnlocked, applyWrite, ticketTouch]
      pair := by
        intro i j t u _ ft fu
        refine .inr (.inl ?_)
        rcases shapes t (List.mem_of_getElem? ft) with ⟨e, rfl⟩ | rfl <;>
          rcases shapes u (List.mem_of_getElem? fu) with ⟨e', rfl⟩ | rfl <;> rfl }
  refine snapshot_invariant d (exclusive_serial fun t mem => ?_) init events
  rcases shapes t mem with ⟨e, rfl⟩ | rfl
  · exact .inr (.inl ⟨e, rfl⟩)
  · exact .inr (.inr (.inl rfl))

/-- **Compare and advance.** When ticket begin compares the epoch and
advances it, as apply does, no schedule of any number of applies and ticket
begins reaches a state with a ticket and a deletion job both active, with no
lock taken first. -/
theorem epochCas_exclusive (txns : List (Txn GuardRow Cache))
    (shapes : ∀ t, t ∈ txns → (∃ e, t = applyUnlocked e) ∨ ∃ e, t = ticketCas e)
    {s : Cache} (init : s.Exclusive) (events : List Event) :
    (run .statementSnapshot txns (.start s) events).db.Exclusive := by
  have d : Discipline txns Cache.epoch :=
    { monotone := by
        intro u mem s _
        rcases shapes u mem with ⟨e, rfl⟩ | ⟨e, rfl⟩ <;>
          simp [applyUnlocked, applyWrite, ticketCas]
      pair := by
        intro i j t u _ ft fu
        refine .inr (.inr ⟨?_, ?_⟩)
        · rcases shapes t (List.mem_of_getElem? ft) with ⟨e, rfl⟩ | ⟨e, rfl⟩ <;>
            exact ⟨e, by simp [applyUnlocked, ticketCas], by simp [applyUnlocked, ticketCas]⟩
        · intro s _
          rcases shapes u (List.mem_of_getElem? fu) with ⟨e, rfl⟩ | ⟨e, rfl⟩ <;>
            simp [applyUnlocked, applyWrite, ticketCas] }
  refine snapshot_invariant d (exclusive_serial fun t mem => ?_) init events
  rcases shapes t mem with ⟨e, rfl⟩ | ⟨e, rfl⟩
  · exact .inl ⟨e, rfl⟩
  · exact .inr (.inr (.inr ⟨e, rfl⟩))

/-! ## Two inserts of one key -/

/-- An insert of `k` into a table with a unique key, the table being the list
of keys present. The absence of `k` is checked at commit by the constraint. -/
def insertKey (k : Nat) : Txn GuardRow (List Nat) :=
  { locks := []
    observed := fun _ => true
    backed := fun s => !s.contains k
    write := fun s => k :: s }

/-- **Unique key.** Among transactions that each insert one key, at most one
that inserts `k` commits, in any schedule and under either mode. -/
theorem uniqueKey_at_most_one (mode : Mode) (keys : List Nat) (k : Nat) (s : List Nat)
    (events : List Event) :
    ((run mode (keys.map insertKey) (.start s) events).committed.filter
      (fun i => keys[i]? == some k)).length ≤ 1 := by
  refine latch_at_most_one mode _ _ (fun s => s.contains k) ?_ ?_ ?_ s events
  · intro i t found is_k s backed
    simp only [List.getElem?_map, Option.map_eq_some_iff] at found
    obtain ⟨key, at_i, rfl⟩ := found
    simp only [at_i, beq_iff_eq, Option.some.injEq] at is_k
    subst is_k
    simpa [insertKey] using backed
  · intro i t found is_k s _
    simp only [List.getElem?_map, Option.map_eq_some_iff] at found
    obtain ⟨key, at_i, rfl⟩ := found
    simp only [at_i, beq_iff_eq, Option.some.injEq] at is_k
    subst is_k
    simp [insertKey]
  · intro t mem s _ was
    obtain ⟨key, _, rfl⟩ := List.mem_map.mp mem
    simp only [insertKey, List.contains_cons, Bool.or_eq_true]
    exact .inr was

/-- Every interleaving of two transactions that each begin and then commit. -/
def races : List (List Event) :=
  [ [.begin 0, .commit 0, .begin 1, .commit 1],
    [.begin 0, .begin 1, .commit 0, .commit 1],
    [.begin 0, .begin 1, .commit 1, .commit 0],
    [.begin 1, .begin 0, .commit 0, .commit 1],
    [.begin 1, .begin 0, .commit 1, .commit 0],
    [.begin 1, .commit 1, .begin 0, .commit 0] ]

/-- In every interleaving of two inserts of one key, exactly one commits, the
other rolls back, the key is present once, and the two modes produce the same
result. -/
theorem uniqueKey_exactly_one :
    ∀ events ∈ races,
      (run .statementSnapshot [insertKey 7, insertKey 7] (.start []) events).committed.length = 1 ∧
      (run .statementSnapshot [insertKey 7, insertKey 7] (.start []) events).aborted.length = 1 ∧
      (run .statementSnapshot [insertKey 7, insertKey 7] (.start []) events).db = [7] ∧
      run .statementSnapshot [insertKey 7, insertKey 7] (.start []) events =
        run .serializable [insertKey 7, insertKey 7] (.start []) events := by
  decide

end Hub.Sql.WriteSkew
