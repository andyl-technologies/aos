import Hub.Base

/-!
# What backs a guard

Every Hub mutation is one database transaction made of a fixed list of
statements. The transaction cannot read a value and then decide what to do, so
every condition it depends on is a `WHERE` predicate of one of its statements:
a *guard*. The rest of the model treats a transaction as one atomic step. That
is exact on SQLite and on a Durable Object, where transactions run one at a
time. On PostgreSQL at its default isolation level each statement reads its
own snapshot, and a guard is only as good as what holds it true until the
transaction commits. `Hub.Sql.Isolation` makes that precise and proves when the
atomic reading is justified.

This module is the vocabulary the other modules use to state, for every guard
of every transition, what holds it true. A module lists one `GuardDecl` per
guard and proves `allBacked guards = true` by `decide`.

## The backings

* `compareAndSwap`: the guard is a predicate on a row this same statement
  updates or deletes (`UPDATE t SET ... WHERE id = ? AND version = ?`). The
  database evaluates it against the newest committed row while holding that
  row's lock, so it is true at commit.
* `uniqueKey`: the guard is "no row with this key exists" and the statement
  inserts that key under a `UNIQUE` or primary-key constraint. A second insert
  of the key fails, whichever commits first.
* `lockedRow`: the guard reads only a row that an *earlier* statement of the
  same transaction locked (`SELECT ... FOR UPDATE`, or a no-op
  `UPDATE t SET c = c WHERE ...` that must affect one row). No other
  transaction can change or delete that row before this one commits. This
  backs facts about a row that exists. It cannot back the absence of a row,
  because an absent row cannot be locked.
* `sharedGuardRow`: the guard reads rows of another table (typically "no
  conflicting row exists"), and every transaction that could make it false
  agrees with this one on a single existing guard row. Either both lock that
  row in a statement that precedes every statement reading the guarded facts,
  or both compare-and-swap its version and advance it. The Hub's per-cache and
  per-registry epoch rows are such guard rows.
* `stableFact`: the guard is read from a snapshot, and no committed
  transaction can make it false once it is true: the row is immutable, or the
  fact is monotone (a tombstone, a retired flag, a counter lower bound). The
  module that declares it owes the argument.
* `observed`: the guard is read from a snapshot and nothing holds it. Another
  transaction can commit a change that falsifies it after it was read and
  before this transaction commits. This is the class `Hub.Sql.snapshot_serial`
  requires to be stable; a guard that is not stable must be given one of the
  backings above. `allBacked` rejects it.

`Backing.atCommit` says which backings make the guard true at the moment of
commit, and which are read earlier and survive by stability.
`Hub.Sql.guarded_serial` proves that transactions built only from backed
guards refine the atomic model.

## Theorems

* `Backing.isBacked_iff`: every backing but `observed` is backed.
* `Backing.isBacked_of_atCommit`: a guard evaluated at commit is backed.
* `allBacked_iff`: `allBacked` holds exactly when no declaration is `observed`.
* `allBacked_nil`, `allBacked_cons`, `allBacked_append`: `allBacked` over
  lists built up from parts.
* `unbacked_eq_nil_iff`: the list of declarations to fix is empty exactly when
  `allBacked` holds.
-/

namespace Hub.Sql

/-- What holds a guard true from the moment it is evaluated until the
transaction commits. -/
inductive Backing where
  /-- A predicate on the row the same statement writes, such as a version
  comparison. -/
  | compareAndSwap
  /-- Absence of a key that the same statement inserts under a unique
  constraint. -/
  | uniqueKey
  /-- A fact about an existing row that an earlier statement of the
  transaction locked. -/
  | lockedRow
  /-- A fact about other rows, protected by one guard row that every
  conflicting transaction locks first or compares and advances. -/
  | sharedGuardRow
  /-- A fact that no committed transaction can make false once true. -/
  | stableFact
  /-- A snapshot read that nothing protects. -/
  | observed
  deriving DecidableEq, Repr

namespace Backing

/-- Whether the backing protects the guard. Only `observed` does not. -/
def isBacked : Backing → Bool
  | .observed => false
  | _ => true

/-- Whether the guard is true at the moment of commit, as opposed to read
from an earlier snapshot. -/
def atCommit : Backing → Bool
  | .compareAndSwap | .uniqueKey | .lockedRow | .sharedGuardRow => true
  | .stableFact | .observed => false

/-- Every backing but `observed` is backed. -/
theorem isBacked_iff (b : Backing) : b.isBacked = true ↔ b ≠ .observed := by
  cases b <;> simp [isBacked]

/-- A guard evaluated at commit is backed. -/
theorem isBacked_of_atCommit {b : Backing} (h : b.atCommit = true) : b.isBacked = true := by
  cases b <;> simp [atCommit, isBacked] at h ⊢

end Backing

/-- One guard of one transition, with what backs it. -/
structure GuardDecl where
  /-- The transition whose transaction evaluates the guard. -/
  transition : String
  /-- The guard in words, such as "the plan is unapplied". -/
  guard : String
  /-- What holds the guard true until commit. -/
  backing : Backing
  /-- The row, key, or lock that backs it, such as `cache_gc_state.epoch`. -/
  row : String := ""
  deriving DecidableEq, Repr

/-- Whether every declared guard is backed. -/
def allBacked (guards : List GuardDecl) : Bool :=
  guards.all (·.backing.isBacked)

/-- The declarations that are not backed: the guards to redesign. -/
def unbacked (guards : List GuardDecl) : List GuardDecl :=
  guards.filter (!·.backing.isBacked)

/-- `allBacked` holds exactly when no declaration is `observed`. -/
theorem allBacked_iff (guards : List GuardDecl) :
    allBacked guards = true ↔ ∀ g ∈ guards, g.backing ≠ .observed := by
  simp [allBacked, Backing.isBacked_iff]

/-- No guards are all backed. -/
@[simp] theorem allBacked_nil : allBacked [] = true := rfl

/-- A list is all backed when its head is backed and its tail is. -/
@[simp] theorem allBacked_cons (g : GuardDecl) (guards : List GuardDecl) :
    allBacked (g :: guards) = (g.backing.isBacked && allBacked guards) := by
  simp [allBacked]

/-- The guards of two transitions are all backed when each transition's are. -/
@[simp] theorem allBacked_append (first second : List GuardDecl) :
    allBacked (first ++ second) = (allBacked first && allBacked second) := by
  simp [allBacked]

/-- Nothing is left to fix exactly when every guard is backed. -/
theorem unbacked_eq_nil_iff (guards : List GuardDecl) :
    unbacked guards = [] ↔ allBacked guards = true := by
  simp [unbacked, allBacked]

end Hub.Sql
