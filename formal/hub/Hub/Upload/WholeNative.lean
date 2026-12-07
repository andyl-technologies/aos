import Hub.Upload.WholeRestore
import Hub.Upload.Runtimes

/-!
# The standalone native runtime of the whole protocol

The standalone native runtime has no separate guard and no separate journal.
One process performs the provider requests and keeps everything in one
database. This module specifies the runtime that conforms to
`Hub.Upload.Whole` and proves that it is the same protocol.

**The ledger.** For each final key the conforming runtime keeps, in its
database, the ledger `Hub.Effect` keeps: the pending intent with its attempt
and dispatch time, the receipts, the terminal marks, and the clock reading
of the last settlement. The whole protocol's `guard k` is that ledger; where
the hybrid runtime stores it in a separate object, the native runtime stores
it as rows. The rules are the same because the steps are the same: an intent
is written before its request is sent; a request whose answer was lost is
settled by observing the provider after the dispatch wait, never by assuming
either outcome; a reservation is a latch that only `release`, `ack`, or
`orphan` opens, each on the ledger's evidence.

**One actor.** The native runtime is one process, so steps that write only
database rows can share a transaction. A native transaction is a short,
fixed sequence of steps of the whole protocol, each allowed in the state the
previous one left, with nothing in between (`Native`, `Native.steps`). A
provider request is never inside a transaction.

**Why nothing is proved twice.** Every native transaction is a run of the
whole protocol (`native_refines`), so every state the native runtime reaches
is a state of the whole (`runtime_reach`) and the invariant and every safety
theorem hold of it (`runtime_inv`, `runtime_committed_has_object`,
`runtime_one_writer`). Every step of the whole is a native transaction of
one step, so the native runtime has every exit the whole has
(`runtime_session_can_finish`).

**The ledger and a restore.** A restore of the native database is the whole
protocol's `restore` only if the ledger rows are not rewound with the
session rows: `Hub.Effect`'s `restoreSql` rewinds the caller's records and
nothing else. The conforming runtime therefore keeps the ledger outside the
restored set, or replays it forward after a restore before any session
step. A runtime that rewinds the ledger together with the rows loses the
record of a write the provider has performed; that runtime is not this
specification, and none of the theorems here are about it.

**Three behaviours the specification excludes.** Each is replayed against
the whole protocol.

* A reaper that finalizes a session whose promotion is unanswered: with the
  promotion pending, the reaper's claim, the release, and the terminal abort
  are each refused (`reap_mid_promotion_refused`).
* An unknown write left unsettled: the conforming runtime settles it, and
  from every reachable state it can (`runtime_unknown_settles`).
* Writing the final key from a row that is not `promoting`: a promotion
  nobody permitted carries no signed token and is refused
  (`unpermitted_promotion_refused`).

## Theorems

* `native_refines`: every native transaction is a run of the whole protocol.
* `native_single`: every step of the whole protocol is a native transaction.
* `runtime_reach`: both runtimes reach only states of the whole protocol.
* `runtime_inv`: the invariant holds in every state either runtime reaches.
* `runtime_committed_has_object`: in either runtime, a committed session's bytes
  are at its final key.
* `runtime_one_writer`: in either runtime, a request that can still take effect
  at a final key belongs to the session that holds the key.
* `runtime_session_can_finish`: in either runtime, every session can end.
* `runtime_unknown_settles`: in either runtime, a pending promotion can be answered.
* `reap_mid_promotion_refused`: no reaper step is accepted while the promotion is pending.
* `unpermitted_promotion_refused`: a promotion without a permission is refused.
-/

namespace Hub.Upload.Whole

open Hub.Store (Body)

/-- One transaction of the standalone native runtime. -/
inductive Native where
  /-- Any single step of the protocol. -/
  | single (e : Event)
  /-- Freeze Complete: the row and the journal's frozen request. -/
  | freezeComplete (k : Key) (i : SessId) (expected current now : Nat)
  /-- Before the first write to the final key: the permission, its token,
  and the ledger's intent. -/
  | beginFinal (k : Key) (i : SessId) (expected current now : Nat) (body : Body)
  /-- Commit the row and close the session's book. -/
  | commitAck (k : Key) (i : SessId) (expected incarnation upload : Nat)
  /-- Start an abort before any permission: the row, and the reservation
  given back. -/
  | abortStart (k : Key) (i : SessId) (expected : Nat)
  /-- Finish an abort: the journal's settled marker and the row. -/
  | abortFinish (k : Key) (i : SessId) (expected : Nat)

/-- The steps a native transaction performs, in order. -/
def Native.steps (su : Setup) : Native → List Event
  | .single e => [e]
  | .freezeComplete k i expected current now =>
    [.sql k i (.freeze expected current now), .freezeJ k i]
  | .beginFinal k i expected current now body =>
    [.sql k i (.permit expected current now),
     .promote k ⟨i, expected + 1, k, body, now + su.cfg.tm.permitLifetime⟩]
  | .commitAck k i expected incarnation upload =>
    [.sql k i (.commit expected incarnation upload), .ack k i]
  | .abortStart k i expected => [.sql k i (.abort expected), .release k i]
  | .abortFinish k i expected => [.markSettled k i, .sql k i (.abortSettled expected)]

/-- The step relation of a runtime. -/
def runtimeStep (rt : Runtime) (su : Setup) : State → State → Prop :=
  match rt with
  | .hybrid => Step su
  | .native => Atomic.Tx (Allowed su) (apply su) (Native.steps su)

variable {su : Setup} {s : State}

/-- Every native transaction is a run of the whole protocol. -/
theorem native_refines {t : State}
    (tx : Atomic.Tx (Allowed su) (apply su) (Native.steps su) s t) : Star (Step su) s t :=
  Atomic.tx_refines tx

/-- Every step of the whole protocol is a native transaction. -/
theorem native_single {t : State} (step : Step su s t) :
    Atomic.Tx (Allowed su) (apply su) (Native.steps su) s t :=
  Atomic.tx_single (fun e => ⟨.single e, rfl⟩) step

/-- A run of either runtime is a run of the whole protocol. -/
theorem runtime_reach (rt : Runtime) {a : State} (run : Star (runtimeStep rt su) a s) :
    Star (Step su) a s := by
  cases rt with
  | hybrid => exact run
  | native => exact Atomic.tx_reach run

/-- The invariant holds in every state either runtime reaches. -/
theorem runtime_inv (rt : Runtime) (valid : su.Valid)
    (run : Star (runtimeStep rt su) (.init su) s) : Inv su s :=
  Inv.reach valid (runtime_reach rt run)

/-- In either runtime, a committed session's bytes are at its final key. -/
theorem runtime_committed_has_object (rt : Runtime) (valid : su.Valid)
    (run : Star (runtimeStep rt su) (.init su) s) {k : Key} {i : SessId} {r : Row}
    (row : s.sql.rows k i = some r) (committed : r.phase = .committed) :
    ∃ incarnation upload, r.final = some (incarnation, upload) ∧
      (book s k i).final = some (r.declared, incarnation, upload) ∧
      Holds (s.guard k) incarnation upload r.declared :=
  committed_has_object (runtime_inv rt valid run) row committed

/-- In either runtime, a request that can still take effect at a final key
belongs to the ledger's pending intent. That intent is an operation begun
while nobody held the key, or the promotion of the session that holds it,
begun with a signed token for the bytes it writes. -/
theorem runtime_one_writer (rt : Runtime) (valid : su.Valid)
    (run : Star (runtimeStep rt su) (.init su) s) {k : Key} {attempt : Nat}
    (lands : Effect.Allowed su.cfg.guard (s.guard k) (.land attempt)) :
    ∃ p, (s.guard k).pending = some p ∧ p.attempt = attempt ∧
      ((p.id % 2 = 1 ∧ s.owner k = none) ∨
        ∃ j tok, p.id = promoteOp j ∧ s.owner k = some j ∧ s.recorded k j = some tok ∧
          tok ∈ s.issued ∧ tok.session = j ∧ tok.key = k ∧ p.kind = .put tok.body) :=
  one_writer (runtime_inv rt valid run) lands

/-- In either runtime, every session can end: a terminal row, its slot
returned, its book closed, no reservation held, its journal settled. -/
theorem runtime_session_can_finish (rt : Runtime) (valid : su.Valid)
    (run : Star (runtimeStep rt su) (.init su) s) {k : Key} {i : SessId} {r : Row}
    (row : s.sql.rows k i = some r) : CanReach (runtimeStep rt su) (Finished k i) s := by
  have can := can_finish valid (runtime_inv rt valid run) row
  cases rt with
  | hybrid => exact can
  | native => exact Atomic.tx_canReach (fun e => ⟨.single e, rfl⟩) can

/-- In either runtime, a promotion whose outcome is unknown can be answered:
the ledger's clock passes the dispatch wait and the provider is observed.
The book then says stored or refused. -/
theorem runtime_unknown_settles (rt : Runtime) (valid : su.Valid)
    (run : Star (runtimeStep rt su) (.init su) s) {k : Key} {i : SessId} {body : Body}
    (pending : book s k i = .pending body) :
    CanReach (runtimeStep rt su)
      (fun t => (∃ incarnation upload, book t k i = .stored body incarnation upload) ∨
        book t k i = .refused) s := by
  obtain ⟨t, steps, _, _, outcome⟩ := settle_pending valid (runtime_inv rt valid run) pending
  have can : CanReach (Step su)
      (fun t => (∃ incarnation upload, book t k i = .stored body incarnation upload) ∨
        book t k i = .refused) s := ⟨t, steps, outcome⟩
  cases rt with
  | hybrid => exact can
  | native => exact Atomic.tx_canReach (fun e => ⟨.single e, rfl⟩) can

/-! ## What the specification excludes -/

/-- A session's promotion is pending; then the reaper's finalize is offered
as the steps it would have to be: the claim, the release, and the terminal
abort. -/
def reapMidPromotion : List Event :=
  staged ++
    [.sql 0 1 (.permit 3 1 60), .promote 0 permitted, .sql 0 1 (.reapClaim 4 5000),
     .release 0 1, .sql 0 1 (.abortSettled 4)]

/-- With the promotion pending, every step of a reaper's finalize is
refused: the row stays `promoting` and the session keeps the key. -/
theorem reap_mid_promotion_refused :
    let su := Setup.standard
    let out := run su (.init su) reapMidPromotion
    (out.1.take 17).all (·.isNone) = true ∧ (out.1.drop 17).all (·.isSome) = true ∧
      out.1.length = 20 ∧ book out.2 0 1 = .pending bytes ∧
      out.2.rowIs 0 1 (fun r => decide (r.phase = .promoting)) = true ∧
      out.2.owner 0 = some 1 := by
  decide

/-- A promotion presented for a row that was never permitted is refused:
no token was signed for it, and the final key is not written. -/
theorem unpermitted_promotion_refused :
    let su := Setup.standard
    let out := run su (.init su) (staged ++ [.promote 0 permitted])
    out.1.getLast? = some (some .forged) ∧ book out.2 0 1 = .reserved ∧
      (out.2.guard 0).pending.isNone = true := by
  decide

end Hub.Upload.Whole
