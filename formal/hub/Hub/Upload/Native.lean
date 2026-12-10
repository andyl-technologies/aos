import Hub.Upload.Liveness

/-!
# One protocol, two runtimes

The Hub runs direct uploads in two arrangements.

* **Hybrid.** A Worker broker performs provider effects. The journal is a
  Durable Object per upload, the final key's guard is a Durable Object per
  key, and the native process holds the SQL row. Every step of
  `Hub.Upload.Complete` is a separate write to a separate store.
* **Standalone native.** The native process performs provider effects
  itself. The journal is a row beside the session row, and the final key's
  guard is a journal row in the same database (`Hub.Effect` names this
  arrangement). Steps that touch only SQL and those rows can share one
  transaction.

They are the same protocol. `Runtime.Step` is the step relation of each:
the hybrid runtime takes the steps of `Hub.Upload.Complete` one at a time;
the native runtime may also take one of the `Native.Event` transactions,
each of which is a fixed sequence of those steps performed atomically. Every
native transaction is a run of the protocol (`Native.refines`), so every
state either runtime reaches is a state of the one protocol
(`Runtime.refines`), and every theorem about reachable states holds for
both (`Runtime.inv`).

**What the native runtime must not do.** It has no separate guard process,
which makes it tempting to copy the verified staging object to the real
final path and commit SQL afterwards. Between the copy and the commit the
final path would hold bytes the database does not know, with nothing
excluding another writer or a reaper (`Hub.Upload.Today.reap_strands_bytes`
is that run). The specification gives the native runtime the same guard as
the hybrid one, backed by its journal row: the copy is the guard's PUT, begun
only for the session that holds the reservation while its row is
`promoting`. `Runtime.landing_reserved` states it for both runtimes: any
request that can still take effect at the final path belongs to the guard's
pending intent, and if that is a session's promotion, the session holds the
reservation, is `promoting`, and the request carries its admitted bytes.

The native transactions shorten the windows a crash can fall into; they add
no behaviour. Whatever the protocol proves about a crash between two steps
holds a fortiori when the two steps cannot be separated.

## Theorems

* `runAll_star`: a sequence of allowed steps is a run of the protocol.
* `Native.refines`: every native transaction is a run of the protocol.
* `Native.single`: every step of the protocol is a native transaction.
* `Runtime.refines`, `Runtime.reach`: both runtimes reach only states of the one protocol.
* `Runtime.inv`: the invariant holds in every state either runtime reaches.
* `Runtime.landing_reserved`: in either runtime, the final path is written only
  by the guard for the reserved, promoting session.
* `Runtime.session_can_finish`: in either runtime, every admitted session can
  end with nothing left behind.
-/

namespace Hub.Upload

/-- Whether each step of a sequence is allowed in the state the previous
ones produced. -/
def AllowedAll (cfg : Config) (s : State) : List Event → Prop
  | [] => True
  | e :: rest => Allowed cfg s e ∧ AllowedAll cfg (apply cfg s e) rest

/-- The state after a sequence of steps. -/
def applyAll (cfg : Config) (s : State) : List Event → State
  | [] => s
  | e :: rest => applyAll cfg (apply cfg s e) rest

/-- A sequence of allowed steps is a run of the protocol. -/
theorem runAll_star {cfg : Config} {s : State} {events : List Event}
    (allowed : AllowedAll cfg s events) : Star (Step cfg) s (applyAll cfg s events) := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih => exact .head ⟨e, allowed.1, rfl⟩ (ih allowed.2)

namespace Native

/-- One transaction of the standalone native runtime. -/
inductive Event where
  /-- Any single step of the protocol. -/
  | single (e : Hub.Upload.Event)
  /-- Freeze the Complete request in the row and in the journal. -/
  | freeze (i : SessId) (expected current now : Nat)
  /-- Record a client abort in the row and in the journal. -/
  | abort (i : SessId) (expected : Nat)
  /-- Record the reaper's claim in the row and in the journal. -/
  | reap (i : SessId) (expected now : Nat)
  /-- Commit the row and close the session's book at the guard. -/
  | commit (i : SessId) (expected incarnation upload : Nat)
  /-- Close the session's book at the guard and finish the abort. -/
  | finishAbort (i : SessId) (expected : Nat)

/-- The steps a native transaction performs, in order. -/
def Event.steps : Event → List Hub.Upload.Event
  | .single e => [e]
  | .freeze i expected current now => [.sql i (.freeze expected current now), .freezeJ i]
  | .abort i expected => [.sql i (.abort expected), .retainAbortJ i]
  | .reap i expected now => [.sql i (.reapClaim expected now), .retainAbortJ i]
  | .commit i expected incarnation upload => [.sql i (.commit expected incarnation upload), .ack i]
  | .finishAbort i expected => [.release i, .sql i (.abortSettled expected)]

/-- One transaction of the native runtime: its steps, all allowed, performed
atomically. -/
def Step (cfg : Config) (s t : State) : Prop :=
  ∃ e : Event, AllowedAll cfg s e.steps ∧ t = applyAll cfg s e.steps

/-- Every native transaction is a run of the protocol. -/
theorem refines {cfg : Config} {s t : State} (h : Step cfg s t) :
    Star (Hub.Upload.Step cfg) s t := by
  obtain ⟨e, allowed, rfl⟩ := h
  exact runAll_star allowed

/-- Every step of the protocol is a native transaction. -/
theorem single {cfg : Config} {s t : State} (h : Hub.Upload.Step cfg s t) : Step cfg s t := by
  obtain ⟨e, allowed, rfl⟩ := h
  exact ⟨.single e, ⟨allowed, trivial⟩, rfl⟩

end Native

/-- The two arrangements the Hub runs direct uploads in. -/
inductive Runtime where
  /-- Worker broker, Durable Object journal and guard, native SQL. -/
  | hybrid
  /-- The native process alone, with journal and guard rows. -/
  | native
  deriving DecidableEq, Repr

/-- The step relation of a runtime. -/
def Runtime.Step (rt : Runtime) (cfg : Config) : State → State → Prop :=
  match rt with
  | .hybrid => Hub.Upload.Step cfg
  | .native => Native.Step cfg

variable {cfg : Config} {s t : State}

/-- A step of either runtime is a run of the one protocol. -/
theorem Runtime.refines (rt : Runtime) (h : rt.Step cfg s t) : Star (Hub.Upload.Step cfg) s t := by
  cases rt with
  | hybrid => exact .single h
  | native => exact Native.refines h

/-- A run of either runtime is a run of the one protocol. -/
theorem Runtime.reach (rt : Runtime) (run : Star (rt.Step cfg) s t) :
    Star (Hub.Upload.Step cfg) s t := by
  induction run with
  | refl => exact .refl s
  | tail _ h ih => exact ih.trans (rt.refines h)

/-- The invariant holds in every state either runtime reaches. -/
theorem Runtime.inv (rt : Runtime) (valid : cfg.Valid) (run : Star (rt.Step cfg) .init s) :
    Inv cfg s :=
  Inv.reach valid (rt.reach run)

/-- In either runtime, a request that can still take effect at the final
path belongs to the guard's pending intent, and if that intent is a session's
promotion, the session holds the reservation, its row is `promoting`, and the
request carries exactly its admitted bytes. The final path is never written
before the row is `promoting` or by anything but the guard. -/
theorem Runtime.landing_reserved (rt : Runtime) (valid : cfg.Valid)
    (run : Star (rt.Step cfg) .init s) {attempt : Nat}
    (lands : Effect.Allowed cfg.guard s.guard (.land attempt)) :
    ∃ p, s.guard.pending = some p ∧ p.attempt = attempt ∧
      ∀ i : Nat, p.id = promoteOp i →
        ∃ r, (s.sess i).row = some r ∧ r.phase = .promoting ∧ s.owner = some i ∧
          p.kind = .put r.declared :=
  landing_is_reserved_promotion (rt.inv valid run) lands

/-- In either runtime, every admitted session can reach a terminal row with
its journal deleted. -/
theorem Runtime.session_can_finish (rt : Runtime) (valid : cfg.Valid)
    (run : Star (rt.Step cfg) .init s) {i : Nat} {r : Row} (row : (s.sess i).row = some r) :
    CanReach (rt.Step cfg) (fun u => (u.sess i).deletedJ = true) s := by
  obtain ⟨u, more, deleted⟩ := Hub.Upload.session_can_finish valid (rt.inv valid run) row
  refine ⟨u, ?_, deleted⟩
  clear run deleted row
  induction more with
  | refl => exact .refl _
  | tail _ h ih =>
    refine .tail ih ?_
    cases rt with
    | hybrid => exact h
    | native => exact Native.single h

end Hub.Upload
