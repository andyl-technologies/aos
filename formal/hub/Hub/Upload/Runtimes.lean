import Hub.Upload.Native
import Hub.Upload.TokenLiveness
import Hub.Upload.RestoreReconcile
import Hub.Upload.LifecycleLiveness

/-!
# Both runtimes, for the token, the restore, and the staging lifecycle

`Hub.Upload.Native` shows the hybrid runtime and the standalone native
runtime are one protocol for `Hub.Upload.Complete`. This module does the
same for the three protocols that complete it: the promotion permission as a
token (`Hub.Upload.Token`), a database restore (`Hub.Upload.Restore`), and
the staging upload's lifecycle (`Hub.Upload.Lifecycle`).

The two runtimes differ in one way. In the hybrid runtime the session row,
the journal, and the final key's guard are three stores, and every step
writes one of them. In the standalone native runtime the journal and the
guard are rows of the same database as the session row, so a step that
writes only those rows can share a transaction with another such step. A
provider request is never part of a transaction in either runtime.

A native transaction is therefore a fixed, short sequence of the protocol's
steps, each allowed in the state the previous one left, performed with
nothing in between (`Atomic.Tx`). That is all the native runtime adds, and it
is why nothing needs to be proved twice:

* every native transaction is a run of the protocol (`Atomic.tx_refines`),
  so every state the native runtime reaches is a state of the protocol, and
  every invariant and every safety theorem holds of it;
* every step of the protocol is a native transaction of one step
  (`Atomic.tx_single`), so every exit the protocol has, the native runtime
  has.

**The transactions are the ones the code has.** In the standalone native
runtime every transaction is one checked batch on the session's row
(`aos-hub-native/src/direct_upload/native.rs` and `native/completion.rs`,
through `replace_native_direct_upload`), and no provider request is made
inside one. Most write one thing and are single steps of the protocol. Five
write two things the hybrid runtime writes separately:

* freezing Complete records the frozen request and moves the row in one
  write (`freezeComplete`);
* before the first write to the final key, the marker of the intent and the
  authority fences are written together (`beginFinal`: the permission and
  the guard's intent);
* the commit moves the row and settles the target, with no later
  acknowledgement (`commitAck`);
* starting an abort records the abort and moves the row (`abortStart`);
* finishing an abort moves the row to `aborted` and releases the target in
  the same write (`abortFinish`).

Every lifecycle step (create marker, create result, part grant, part report,
close, removal) is its own transaction there, so the lifecycle's native
instance has single steps only. The theorems do not depend on the list: any
sequence of allowed steps would do, provided the single steps remain
available.

**Three things the native code does that are not sequences of allowed
steps.** They are findings, not instances.

* The reaper's finalize moves any non-terminal row to `aborted` and releases
  its target in one transaction, with no provider request and no evidence,
  including a row whose copy to the final key is in progress or unknown.
  `native_reap_refused` replays it against a session whose promotion is
  pending: each of its steps is refused.
* A write whose outcome is unknown after a crash is never settled. The row
  is marked blocked and nothing but the reaper moves it again. The protocol
  settles it by observing the provider after the wait, and then commits or
  rolls back.
* The native runtime has no `promoting` state and no token. The row stays
  `verified` while the final key is written. What stops an abort there is
  that a client abort is refused once Complete is frozen; the reaper is not
  stopped.

**The restore in the native runtime.** The standalone native runtime keeps
the record of the final-key write in the session's own row, so a restore
moves both back together and the restore of `Hub.Upload.Restore` cannot
arise from that database alone; what a restore loses there is the record of
a write the provider has already performed. The hybrid runtime's guard is in
separate storage, and that is the case `Hub.Upload.Restore` models. Its
native instance lists the transactions that share a database when the two
are together.

## Theorems

* `Atomic.runAll_star`, `Atomic.tx_refines`, `Atomic.tx_reach`: a transaction is
  a run of the protocol, and so is a run of transactions.
* `Atomic.tx_single`, `Atomic.tx_star`, `Atomic.tx_canReach`: every step is a
  transaction, so every run and every exit is kept.
* `Token.runtime_reach`, `Token.runtime_base`: both runtimes reach only states
  of the token protocol, and so of `Hub.Upload.Complete`.
* `Token.runtime_landing_needs_token`: in either runtime, a request that can
  still take effect at the final key belongs to a promotion with a recorded
  token for the admitted bytes.
* `Token.runtime_session_can_finish`: in either runtime, every admitted session can end.
* `Token.native_reap_refused`: the native reaper's finalize, replayed against a
  pending promotion, is refused at every step.
* `Restore.runtime_reach`, `Restore.runtime_inv`, `Restore.runtime_reconcile`:
  in either runtime, the row never contradicts the guard after a restore, and
  the reconciler reaches rest.
* `Lifecycle.runtime_reach`, `Lifecycle.runtime_inv`,
  `Lifecycle.runtime_can_end`, `Lifecycle.runtime_leak_reclaimable`: in either
  runtime, the staging upload is accounted for, can be wound down, and a leak
  can be reclaimed.
-/

namespace Hub.Upload

/-! ## Transactions over any protocol -/

namespace Atomic

variable {σ ε τ : Type} {allowed : σ → ε → Prop} {apply : σ → ε → σ}

/-- Whether each step of a sequence is allowed in the state the previous
ones produced. -/
def AllowedAll (allowed : σ → ε → Prop) (apply : σ → ε → σ) : σ → List ε → Prop
  | _, [] => True
  | s, e :: rest => allowed s e ∧ AllowedAll allowed apply (apply s e) rest

/-- The state after a sequence of steps. -/
def applyAll (apply : σ → ε → σ) : σ → List ε → σ
  | s, [] => s
  | s, e :: rest => applyAll apply (apply s e) rest

/-- One step of a protocol given by its guard and its effect. -/
def Step (allowed : σ → ε → Prop) (apply : σ → ε → σ) (s t : σ) : Prop :=
  ∃ e, allowed s e ∧ t = apply s e

/-- One transaction: the steps of some transaction of the list, all allowed,
performed with nothing in between. -/
def Tx (allowed : σ → ε → Prop) (apply : σ → ε → σ) (steps : τ → List ε) (s t : σ) : Prop :=
  ∃ tx, AllowedAll allowed apply s (steps tx) ∧ t = applyAll apply s (steps tx)

/-- A sequence of allowed steps is a run of the protocol. -/
theorem runAll_star {s : σ} {events : List ε} (all : AllowedAll allowed apply s events) :
    Star (Step allowed apply) s (applyAll apply s events) := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih => exact .head ⟨e, all.1, rfl⟩ (ih all.2)

/-- Every transaction is a run of the protocol. -/
theorem tx_refines {steps : τ → List ε} {s t : σ} (h : Tx allowed apply steps s t) :
    Star (Step allowed apply) s t := by
  obtain ⟨tx, all, rfl⟩ := h
  exact runAll_star all

/-- A run of transactions is a run of the protocol. -/
theorem tx_reach {steps : τ → List ε} {s t : σ} (run : Star (Tx allowed apply steps) s t) :
    Star (Step allowed apply) s t := by
  induction run with
  | refl => exact .refl s
  | tail _ h ih => exact ih.trans (tx_refines h)

/-- If every single step is a transaction of the list, every step of the
protocol is a transaction. -/
theorem tx_single {steps : τ → List ε} (covers : ∀ e, ∃ tx, steps tx = [e]) {s t : σ}
    (h : Step allowed apply s t) : Tx allowed apply steps s t := by
  obtain ⟨e, ok, rfl⟩ := h
  obtain ⟨tx, one⟩ := covers e
  exact ⟨tx, by rw [one]; exact ⟨ok, trivial⟩, by rw [one]; rfl⟩

/-- If every single step is a transaction, every run of the protocol is a
run of transactions. -/
theorem tx_star {steps : τ → List ε} (covers : ∀ e, ∃ tx, steps tx = [e]) {s t : σ}
    (run : Star (Step allowed apply) s t) : Star (Tx allowed apply steps) s t := by
  induction run with
  | refl => exact .refl s
  | tail _ h ih => exact .tail ih (tx_single covers h)

/-- Whatever the protocol can reach, its transactions can reach. -/
theorem tx_canReach {steps : τ → List ε} (covers : ∀ e, ∃ tx, steps tx = [e]) {good : σ → Prop}
    {s : σ} (can : CanReach (Step allowed apply) good s) :
    CanReach (Tx allowed apply steps) good s :=
  let ⟨t, run, found⟩ := can
  ⟨t, tx_star covers run, found⟩

end Atomic

/-! ## The token protocol -/

namespace Token

/-- One transaction of the standalone native runtime. -/
inductive Native where
  /-- Any single step of the protocol. -/
  | single (e : Event)
  /-- Freeze Complete: the row and the journal's frozen request. -/
  | freezeComplete (i : SessId) (expected current now : Nat)
  /-- Before the first write to the final key: the permission, its token, and
  the guard's intent. -/
  | beginFinal (i : SessId) (expected current now : Nat) (body : Hub.Store.Body)
  /-- Commit the row and close the session's book at the guard. -/
  | commitAck (i : SessId) (expected incarnation upload : Nat)
  /-- Start an abort: the row and the journal's abort marker. -/
  | abortStart (i : SessId) (expected : Nat)
  /-- Finish an abort: close the session's book and move the row. -/
  | abortFinish (i : SessId) (expected : Nat)

/-- The steps a native transaction performs, in order. -/
def Native.steps (su : Setup) : Native → List Event
  | .single e => [e]
  | .freezeComplete i expected current now =>
    [.step (.sql i (.freeze expected current now)), .step (.freezeJ i)]
  | .beginFinal i expected current now body =>
    [.step (.sql i (.permit expected current now)),
     .promote ⟨i, expected + 1, su.key, body, now + su.cfg.tm.permitLifetime⟩]
  | .commitAck i expected incarnation upload =>
    [.step (.sql i (.commit expected incarnation upload)), .step (.ack i)]
  | .abortStart i expected => [.step (.sql i (.abort expected)), .step (.retainAbortJ i)]
  | .abortFinish i expected => [.step (.release i), .step (.sql i (.abortSettled expected))]

/-- The step relation of a runtime. -/
def runtimeStep (rt : Runtime) (su : Setup) : State → State → Prop :=
  match rt with
  | .hybrid => Step su
  | .native => Atomic.Tx (Allowed su) (apply su) (Native.steps su)

variable {su : Setup} {s : State}

/-- A run of either runtime is a run of the token protocol. -/
theorem runtime_reach (rt : Runtime) {a : State} (run : Star (runtimeStep rt su) a s) :
    Star (Step su) a s := by
  cases rt with
  | hybrid => exact run
  | native => exact Atomic.tx_reach run

/-- Both runtimes reach only states of `Hub.Upload.Complete`. -/
theorem runtime_base (rt : Runtime) (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (run : Star (runtimeStep rt su) .init s) : Star (Hub.Upload.Step su.cfg) .init s.base :=
  reach_base valid sound (runtime_reach rt run)

/-- In either runtime, a request that can still take effect at the final key
belongs to the guard's pending intent, and if that is a session's promotion
the guard holds a recorded token naming the row's version and admitted
bytes. -/
theorem runtime_landing_needs_token (rt : Runtime) (valid : su.cfg.Valid)
    (sound : su.unforgeable = true) (run : Star (runtimeStep rt su) .init s) {attempt : Nat}
    (lands : Effect.Allowed su.cfg.guard s.base.guard (.land attempt)) :
    ∃ p, s.base.guard.pending = some p ∧ p.attempt = attempt ∧
      ∀ i : Nat, p.id = promoteOp i →
        ∃ tok r, s.recorded i = some tok ∧ (s.base.sess i).row = some r ∧
          r.phase = .promoting ∧ tok.version = r.version ∧ tok.body = r.declared ∧
          p.kind = .put tok.body :=
  landing_needs_token (Bound.reach valid sound (runtime_reach rt run)) lands

/-- In either runtime, every admitted session can reach a terminal row with
its journal deleted. -/
theorem runtime_session_can_finish (rt : Runtime) (valid : su.cfg.Valid)
    (sound : su.unforgeable = true) (run : Star (runtimeStep rt su) .init s) {i : Nat} {r : Row}
    (row : (s.base.sess i).row = some r) :
    CanReach (runtimeStep rt su) (fun t => (t.base.sess i).deletedJ = true) s := by
  have can := session_can_finish valid sound (runtime_reach rt run) row
  cases rt with
  | hybrid => exact can
  | native => exact Atomic.tx_canReach (fun e => ⟨.single e, rfl⟩) can

/-- A session is verified, holds the reservation, has its permission, and
its promotion is pending at the guard. Then the native reaper's finalize is
offered as the steps it would have to be: the reaper's claim, the release of
the reservation, and the terminal abort. -/
def nativeReap : List Event :=
  [.step (.admit 1 ⟨7, 100⟩ 1 1000 0), .step (.upload 1 ⟨7, 100⟩),
   .step (.sql 1 (.freeze 1 1 10)), .step (.freezeJ 1), .step (.closeBegin 1),
   .step (.closeLand 1), .step (.closeFinish 1), .step (.verify 1),
   .step (.sql 1 (.stageVerified 2 1 10)), .step (.reserve 1),
   .step (.sql 1 (.permit 3 1 20)), .promote ⟨1, 4, 0, ⟨7, 100⟩, 50⟩,
   .step (.sql 1 (.reapClaim 4 5000)), .step (.release 1), .step (.sql 1 (.abortSettled 4))]

/-- The native reaper's finalize is not a sequence of allowed steps: against
a pending promotion every one of its steps is refused, and the row stays
`promoting` with the reservation held. -/
theorem native_reap_refused :
    ((refusals (run Setup.standard .init nativeReap).1).take 12).all Option.isNone = true ∧
      ((refusals (run Setup.standard .init nativeReap).1).drop 12).all Option.isSome = true ∧
      (refusals (run Setup.standard .init nativeReap).1).length = 15 ∧
      ((run Setup.standard .init nativeReap).2.base.sess 1).row.map (·.phase) =
        some .promoting ∧
      (run Setup.standard .init nativeReap).2.base.owner = some 1 := by
  decide

end Token

/-! ## The restore protocol -/

namespace Restore

/-- One transaction of a runtime whose guard rows share the session row's
database. -/
inductive Native where
  /-- Any single step of the protocol. -/
  | single (e : Event)
  /-- Before the first write to the final key: the permission and the
  guard's intent. -/
  | beginFinal (body : Nat)
  /-- Commit on the book's record and close the book. -/
  | commitAck
  /-- Finish an abort: release the reservation and move the row. -/
  | abortFinish

/-- The steps a native transaction performs, in order. -/
def Native.steps : Native → List Event
  | .single e => [e]
  | .beginFinal body => [.permit, .promote body]
  | .commitAck => [.commit, .ack]
  | .abortFinish => [.release, .abortSettled]

/-- The step relation of a runtime. -/
def runtimeStep (rt : Runtime) : State → State → Prop :=
  match rt with
  | .hybrid => Step
  | .native => Atomic.Tx Allowed apply Native.steps

variable {s : State}

/-- A run of either runtime is a run of the restore protocol. -/
theorem runtime_reach (rt : Runtime) {a : State} (run : Star (runtimeStep rt) a s) :
    Star Step a s := by
  cases rt with
  | hybrid => exact run
  | native => exact Atomic.tx_reach run

/-- In either runtime, with any number of restores, the row never
contradicts the guard: the invariant holds. -/
theorem runtime_inv (rt : Runtime) (run : Star (runtimeStep rt) .init s) : Inv s :=
  Inv.reach (runtime_reach rt run)

/-- In either runtime the reconciler reaches rest from every reachable
state. -/
theorem runtime_reconcile (rt : Runtime) (run : Star (runtimeStep rt) .init s) :
    CanReach (runtimeStep rt) Rest s := by
  have can := reconcile_converges (runtime_reach rt run)
  cases rt with
  | hybrid => exact can
  | native => exact Atomic.tx_canReach (fun e => ⟨.single e, rfl⟩) can

end Restore

/-! ## The staging lifecycle -/

namespace Lifecycle

/-- One transaction of the standalone native runtime. Every lifecycle step
is its own write there: the marker before a provider request, the result
after it, each part grant, and each part report. -/
inductive Native where
  /-- Any single step of the protocol. -/
  | single (e : Event)

/-- The steps a native transaction performs. -/
def Native.steps : Native → List Event
  | .single e => [e]

/-- The step relation of a runtime. -/
def runtimeStep (rt : Runtime) (su : Setup) : State → State → Prop :=
  match rt with
  | .hybrid => Step su
  | .native => Atomic.Tx (Allowed su) (apply su) Native.steps

variable {su : Setup} {s : State}

/-- A run of either runtime is a run of the lifecycle protocol. -/
theorem runtime_reach (rt : Runtime) {a : State} (run : Star (runtimeStep rt su) a s) :
    Star (Step su) a s := by
  cases rt with
  | hybrid => exact run
  | native => exact Atomic.tx_reach run

/-- In either runtime the invariant holds: the create is settled before the
end, the staging upload is accounted for, and what was verified is what is
staged. -/
theorem runtime_inv (rt : Runtime) (safe : su.Safe) (run : Star (runtimeStep rt su) .init s) :
    Inv su s :=
  Inv.reach safe (runtime_reach rt run)

/-- In either runtime every session's staging upload can be wound down, and
ends gone or recorded as a leak. -/
theorem runtime_can_end (rt : Runtime) (safe : su.Safe) (run : Star (runtimeStep rt su) .init s) :
    CanReach (runtimeStep rt su)
      (fun t => t.phase = .ended ∧ (gone t.stage = true ∨ t.leak.isSome = true)) s := by
  have can := can_end safe (runtime_reach rt run)
  cases rt with
  | hybrid => exact can
  | native => exact Atomic.tx_canReach (fun e => ⟨.single e, rfl⟩) can

/-- In either runtime every recorded leak of an ended session can be
reclaimed. -/
theorem runtime_leak_reclaimable (rt : Runtime) (over : s.phase = .ended)
    (leaked : s.leak.isSome = true) : CanReach (runtimeStep rt su) Reclaimed s := by
  have can := leak_reclaimable (su := su) over leaked
  cases rt with
  | hybrid => exact can
  | native => exact Atomic.tx_canReach (fun e => ⟨.single e, rfl⟩) can

end Lifecycle

end Hub.Upload
