import Hub.Sql.Locks
import Hub.Sql.WriteSkew

/-!
# The Hub's lock order

`Hub.Sql.Locks` proves that transactions which take their row locks in one
global order never deadlock, and that transactions whose first statement locks
one common row behave atomically. This module states the Hub's order, checks
the transaction shapes of `Hub.Sql.WriteSkew` against it, and gives the
counterexamples for a shape that breaks it.

## The order

Every batch takes its row locks in this order (`hubRank`):

1. `orgUsage`: the organization's usage row, which quota charges compare and
   update.
2. `state`: the cache's or registry's state row, which holds the epoch.
3. `guarded key`: the rows the state row guards (claims, write tickets,
   deletion jobs, object rows), in increasing key order.

A batch that needs fewer rows skips the ones it does not need; it never takes
an earlier row after a later one.

## The shapes

* `applyLockFirst e`: collection apply as specified. Its first statement
  locks the state row; its second inserts the claim and reads "no active
  ticket"; its third compares the epoch and advances it, on the row it
  already holds.
* `ticketBegin`: ticket begin. Its first statement locks the state row; its
  second inserts the ticket and reads "no active deletion job".
* `chargeThenState key`: a quota-charged write: the usage row, then the
  state row, then one guarded row.
* `applyClaimFirst e`: collection apply as it is shaped today. Its first
  statement inserts the claim and reads "no active ticket"; its second
  compares and advances the epoch. It takes a guarded row before the state
  row, and it reads before it holds the state row.

`shaped_ordered` proves the first three follow the order, so any number of
them never deadlock (`shaped_no_cycle`, `shaped_detect_idle`).
`lockFirst_exclusive` proves that any schedule of `applyLockFirst` and
`ticketBegin`, with locks taken statement by statement, keeps a ticket and a
deletion job from being active together. This is the lock-first repair of
`Hub.Sql.WriteSkew.lockFirst_exclusive`, without the simplification that all
locks are taken at begin: it rests only on the state row being locked by the
first statement of both parties.

`claimFirst_writeSkew` is the schedule that breaks `applyClaimFirst`, and
`claimFirst_out_of_order` records that it does not follow the order.
`opposite_orders_deadlock` shows what the order prevents: a transaction that
takes the state row before the usage row, run against one that follows the
order, reaches a cycle of waits. The detector rolls one back, the other
commits, and the victim's retry commits; nothing is lost and nothing is
applied twice, but only because the engine intervened.

## Theorems

* `hubRank_guard_order`: the usage row ranks below the state row, which
  ranks below every row it guards.
* `hubRank_injective`: distinct rows have distinct ranks, so the order is
  total.
* `applyLockFirst_ordered`, `ticketBegin_ordered`, `chargeThenState_ordered`,
  `shaped_ordered`: the specified shapes follow the order.
* `shaped_no_cycle`, `shaped_detect_idle`: any number of transactions of the
  specified shapes never deadlock, and the detector never rolls one back.
* `shaped_lockFirst`: apply and ticket begin both lock the state row first.
* `lockFirst_exclusive`: with statement-time locks, no schedule of applies
  and ticket begins has a ticket and a deletion job active together.
* `claimFirst_out_of_order`: apply as shaped today does not follow the order.
* `claimFirst_writeSkew`: apply as shaped today, against ticket begin,
  reaches a ticket and a deletion job active together.
* `opposite_orders_deadlock`: opposite lock orders deadlock; the detector's
  victim retries and both transactions commit once.
* `opposite_orders_not_ordered`: the deadlocking pair does not follow the
  order.
-/

namespace Hub.Sql.Locks.Order

open Hub.Sql.WriteSkew (Cache applyWrite idle Cache.Exclusive)

/-! ## The order -/

/-- The rows a Hub batch locks, as far as lock order is concerned. -/
inductive HubRow where
  /-- The organization's usage row. -/
  | orgUsage
  /-- The cache's or registry's state row, which holds the epoch. -/
  | state
  /-- A row the state row guards, named by its key's position in key order. -/
  | guarded (key : Nat)
  deriving DecidableEq, Repr

/-- The Hub's lock order: usage row, state row, guarded rows by key. -/
def hubRank : HubRow → Nat
  | .orgUsage => 0
  | .state => 1
  | .guarded key => key + 2

/-- The usage row comes before the state row, and the state row before every
row it guards. -/
theorem hubRank_guard_order (key : Nat) :
    hubRank .orgUsage < hubRank .state ∧ hubRank .state < hubRank (.guarded key) := by
  simp [hubRank]

/-- Distinct rows have distinct ranks: the order is total. -/
theorem hubRank_injective {a b : HubRow} (same : hubRank a = hubRank b) : a = b := by
  cases a <;> cases b <;> simp [hubRank] at same ⊢ <;> omega

/-! ## The shapes -/

/-- Collection apply as specified: lock the state row, then insert the claim
reading "no active ticket", then compare and advance the epoch. -/
def applyLockFirst (e : Nat) : Prog HubRow Cache :=
  { stmts :=
      [ ⟨some .state, fun _ => true⟩,
        ⟨some (.guarded 0), fun s => !s.ticket && s.epoch == e⟩,
        ⟨none, fun _ => true⟩ ]
    backed := fun s => s.epoch == e
    write := applyWrite }

/-- Ticket begin: lock the state row, then insert the ticket reading "no
active deletion job". -/
def ticketBegin : Prog HubRow Cache :=
  { stmts := [⟨some .state, fun _ => true⟩, ⟨some (.guarded 1), fun s => !s.job⟩]
    backed := fun _ => true
    write := fun s => { s with ticket := true } }

/-- A quota-charged write: the usage row, the state row, then one guarded
row. Its guards and write are whatever the mutation needs. -/
def chargeThenState (key : Nat) (backed : Cache → Bool) (write : Cache → Cache) :
    Prog HubRow Cache :=
  { stmts :=
      [ ⟨some .orgUsage, fun _ => true⟩,
        ⟨some .state, fun _ => true⟩,
        ⟨some (.guarded key), fun _ => true⟩ ]
    backed, write }

/-- Collection apply as it is shaped today: insert the claim reading "no
active ticket", then compare and advance the epoch. -/
def applyClaimFirst (e : Nat) : Prog HubRow Cache :=
  { stmts :=
      [ ⟨some (.guarded 0), fun s => !s.ticket && s.epoch == e⟩,
        ⟨some .state, fun _ => true⟩ ]
    backed := fun s => s.epoch == e
    write := applyWrite }

/-- A transaction of one of the specified shapes. -/
def Shaped (p : Prog HubRow Cache) : Prop :=
  (∃ e, p = applyLockFirst e) ∨ p = ticketBegin ∨ ∃ key backed write,
    p = chargeThenState key backed write

/-- Apply as specified follows the order. -/
theorem applyLockFirst_ordered (e : Nat) : Ordered hubRank (applyLockFirst e) := by
  simp [Ordered, Prog.locks, applyLockFirst, hubRank]

/-- Ticket begin follows the order. -/
theorem ticketBegin_ordered : Ordered hubRank ticketBegin := by
  decide

/-- A quota-charged write follows the order. -/
theorem chargeThenState_ordered (key : Nat) (backed : Cache → Bool) (write : Cache → Cache) :
    Ordered hubRank (chargeThenState key backed write) := by
  simp [Ordered, Prog.locks, chargeThenState, hubRank]

/-- Every specified shape follows the order. -/
theorem shaped_ordered {p : Prog HubRow Cache} (shaped : Shaped p) : Ordered hubRank p := by
  rcases shaped with ⟨e, rfl⟩ | rfl | ⟨key, backed, write, rfl⟩
  · exact applyLockFirst_ordered e
  · exact ticketBegin_ordered
  · exact chargeThenState_ordered key backed write

/-- **The Hub's order is deadlock-free.** Any number of transactions of the
specified shapes, in any state, have no cycle of waits. -/
theorem shaped_no_cycle {progs : List (Prog HubRow Cache)} (shaped : ∀ p, p ∈ progs → Shaped p)
    (s : State Cache) (i : Nat) : ¬ Path progs s i i :=
  ordered_no_cycle (fun p mem => shaped_ordered (shaped p mem)) s i

/-- With the specified shapes the deadlock detector never rolls a transaction
back. -/
theorem shaped_detect_idle {progs : List (Prog HubRow Cache)}
    (shaped : ∀ p, p ∈ progs → Shaped p) (s : State Cache) : step progs s .detect = s :=
  ordered_detect_idle (fun p mem => shaped_ordered (shaped p mem)) s

/-! ## Lock first -/

/-- Apply and ticket begin both lock the state row in their first statement. -/
theorem shaped_lockFirst {progs : List (Prog HubRow Cache)}
    (shapes : ∀ p, p ∈ progs → (∃ e, p = applyLockFirst e) ∨ p = ticketBegin) :
    LockFirst .state progs := by
  intro p mem
  rcases shapes p mem with ⟨e, rfl⟩ | rfl
  · exact ⟨_, _, rfl, rfl⟩
  · exact ⟨_, _, rfl, rfl⟩

/-- **Lock first holds with statement-time locks.** When apply and ticket
begin each lock the state row in their first statement, no schedule of any
number of them, with locks taken as each statement runs and with any waits,
rollbacks, and retries, reaches a ticket and a deletion job active
together. -/
theorem lockFirst_exclusive (progs : List (Prog HubRow Cache))
    (shapes : ∀ p, p ∈ progs → (∃ e, p = applyLockFirst e) ∨ p = ticketBegin)
    {db : Cache} (init : db.Exclusive) (events : List Event) :
    (run progs (.start db) events).db.Exclusive := by
  refine Star.invariant ?_ (lockFirst_serial (shaped_lockFirst shapes) db events) init
  rintro s s' h ⟨t, mem, observed, _, rfl⟩
  obtain ⟨p, p_mem, rfl⟩ := List.mem_map.mp mem
  revert h observed
  rcases shapes p p_mem with ⟨e, rfl⟩ | rfl <;>
    simp [Cache.Exclusive, Prog.toTxn, applyLockFirst, applyWrite, ticketBegin] <;>
    intros <;> assumption

/-! ## Counterexamples -/

/-- Apply as it is shaped today takes a guarded row before the state row. -/
theorem claimFirst_out_of_order (e : Nat) : ¬ Ordered hubRank (applyClaimFirst e) := by
  simp [Ordered, Prog.locks, applyClaimFirst, hubRank]

/-- **Write skew with statement-time locks.** With apply as it is shaped
today: apply inserts its claim and reads "no ticket"; ticket begin locks the
state row, reads "no job", inserts its ticket, and commits; apply then takes
the state row, finds the epoch unchanged, and commits. A ticket and a deletion
job are active together. Nothing waited and no deadlock occurred. -/
theorem claimFirst_writeSkew :
    (run [applyClaimFirst 0, ticketBegin] (.start idle)
        [.advance 0, .advance 1, .advance 1, .commit 1, .advance 0, .commit 0]).db =
      { epoch := 1, ticket := true, job := true } := by
  decide

/-- A transaction over a counter that locks the usage row and then the state
row, and one that locks them in the opposite order. -/
def opposite : List (Prog HubRow Nat) :=
  [ { stmts := [⟨some .orgUsage, fun _ => true⟩, ⟨some .state, fun _ => true⟩]
      backed := fun _ => true, write := (· + 1) },
    { stmts := [⟨some .state, fun _ => true⟩, ⟨some .orgUsage, fun _ => true⟩]
      backed := fun _ => true, write := (· + 1) } ]

/-- The state after each transaction has taken its first row and asked for
its second. -/
def opposite.stuck : State Nat :=
  run opposite (.start 0) [.advance 0, .advance 1, .advance 0, .advance 1]

/-- **Opposite orders deadlock.** Each transaction takes its first row and
waits for the other's. Both are on a cycle of waits and neither can run. The
detector rolls the first back; the second then finishes and commits; the
victim's retry runs and commits. Each write is applied exactly once. -/
theorem opposite_orders_deadlock :
    opposite.stuck.waited = [0, 1] ∧
      deadlocked opposite opposite.stuck 0 = true ∧
      deadlocked opposite opposite.stuck 1 = true ∧
      (step opposite opposite.stuck .detect).victims = [0] ∧
      (step opposite opposite.stuck .detect).db = 0 ∧
      (run opposite opposite.stuck
        [.detect, .advance 1, .commit 1, .advance 0, .advance 0, .commit 0]).db = 2 ∧
      (run opposite opposite.stuck
        [.detect, .advance 1, .commit 1, .advance 0, .advance 0, .commit 0]).committed = [1, 0] := by
  decide

/-- The deadlocking pair does not follow the order: its second transaction
takes the state row before the usage row. -/
theorem opposite_orders_not_ordered : ¬ ∀ p, p ∈ opposite → Ordered hubRank p := by
  decide

end Hub.Sql.Locks.Order
