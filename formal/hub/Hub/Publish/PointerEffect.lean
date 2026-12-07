import Hub.Effect
import Hub.Publish.Invariant
import Hub.Publish.Refine

/-!
# A pointer write in transit is a guarded effect

`Hub.Publish.Publication` keeps, for each placement, at most one pointer
write in transit (`op`), and sends the next only after the last was settled
as landed or lost. It says this is the per-key guard of `Hub.Effect`. This
module proves it: for any one placement, the pointer writes of the
publication machine are steps of the guard that owns that placement's pointer
key.

## The mapping

Fix a placement `p`. The guard's key is the placement's pointer set, written
as one object. The body of a write encodes which publication's pointers it
installs (`encode`); "no pointers" is a body too, so removing the pointers is
a write and not a deletion.

```text
publication step at p                 guard steps
------------------------------------  ------------------------------------
dispatch, restoreDispatch             begin (a new operation), dispatch
land                                  land (the pending attempt)
lose                                  drop (the pending attempt)
settle of a landed write              acknowledge
settle of a lost write                advance past the settlement wait, settle
every other step, or another          none
placement
```

`GuardRelated p` says how to read the guard off the rows. The physical pointer is
what the guard's object decodes to. With no write in transit the guard has no
pending intent. A write in transit is the guard's pending intent: `flying`
while its request is in flight, `landed` once the reply reached the live
continuation, `lost` once the request was dropped and the intent is waiting
to be settled.

## What the guard gives the rows

* The guard that goes with any reachable registry satisfies the guard's
  invariant (`pointer_guard_invariant`): at most one request can still take
  effect, the object is what the guard recorded, and every visible change is
  counted.
* A new pointer write is sent only when the guard has no pending intent
  (`dispatch_begins_operation`, `restore_begins_operation`), and while the
  guard has one, no pointer write to the placement is allowed
  (`unsettled_write_blocks_next`). An unknown pointer write is settled before
  the next.
* The pointers physically on the placement are the guard's object
  (`pointer_is_guarded_object`).
* Settling a lost write is sound: when the guard settles it after the wait,
  it observes that the object does not carry the attempt and records that
  nothing was performed (`lost_write_not_performed`).

## Where the rows differ from the pattern

The publication machine abstracts the guard. Its `lose` is the fact that the
request will never take effect, and its `settle` is the guard's whole
settlement: for a landed write the acknowledgement, for a lost one the wait
and the observation. The publication machine does not carry the guard's
clock, receipts, or retries; the simulation supplies them (it never crashes
the continuation, never replays, and never retires a receipt).

Two things the rows need follow directly from the publication guards, without
the pattern: a write that was lost can no longer land, and a write still in
flight cannot be settled (`fate_before_settlement`). So the watermark is
never finalized or restored over a write whose fate is open.

## What is assumed

The guard's one platform assumption: a request dispatched at guard time `t`
takes effect by `t + providerTimeout + continuation` or never
(`Hub.Effect.Timing.landBy`, the guard of `Hub.Effect.Event.land`), with a
settlement wait that covers it (`Hub.Effect.Timing.Valid.covers`). It is what
entitles an implementation to take the publication step `lose` and then
`settle`: once the wait has passed, a request that has not landed never will.
The simulation itself needs no timing hypothesis; the invariant and
`lost_write_not_performed` need `Timing.Valid`.

## Theorems

* `decode_encode`: an encoded pointer set decodes to itself.
* `GuardRelated.initial`: a registry with no publication is related to a key
  nobody has written.
* `GuardRelated.same`: a step that leaves the placement's write and pointer
  alone keeps the relation.
* `GuardRelated.send`: sending a write is the guard's `begin` then `dispatch`.
* `pointer_simulates_guard`: for every placement, the relation is a
  simulation of the publication machine by the guard.
* `pointer_guard_invariant`: the guard of every reachable registry satisfies
  the guard's invariant.
* `pointer_is_guarded_object`: the physical pointer is the guard's object.
* `dispatch_begins_operation`, `restore_begins_operation`: an allowed pointer
  write is a new operation the guard accepts.
* `unsettled_write_blocks_next`: while the guard has a pending intent, no
  pointer write to the placement is allowed.
* `lost_write_not_performed`: a lost write, when the guard reads the
  provider, shows as not performed.
* `fate_before_settlement`: a lost write cannot land and a flying write
  cannot be settled.
-/

namespace Hub.Publish.Publication

open Hub
open Hub.Store (Body Object)

variable {tm : Timing} {cfg : Effect.Timing}

/-! ## Pointer sets as object bodies -/

/-- The body of a pointer write: digest zero for "no pointers", the
publication id plus one otherwise. -/
def encode : Option Nat → Body
  | none => ⟨0, 0⟩
  | some id => ⟨id + 1, 0⟩

/-- The publication whose pointers a body installs. -/
def decodeDigest (digest : Nat) : Option Nat :=
  if digest = 0 then none else some (digest - 1)

/-- The publication whose pointers the stored object holds; none when there
is no object. -/
def decode : Option Object → Option Nat
  | none => none
  | some o => decodeDigest o.digest

/-- An object written from an encoded pointer set decodes to that set. -/
theorem decode_encode (value : Option Nat) (stamp upload : Nat) (now : Time) :
    decode (some (Object.ofUpload (encode value) stamp upload now)) = value := by
  cases value <;> simp [decode, decodeDigest, encode, Object.ofUpload]

/-! ## The relation -/

/-- What the guard's state must be for one state of a placement's pointer
write. -/
def Tracks (g : Effect.State) : Option Op → Prop
  | none => g.pending = none ∧ g.landed = none
  | some ⟨value, .flying⟩ =>
    ∃ i, g.pending = some i ∧ i.dispatched = some g.now ∧
      g.flights i.attempt = some ⟨g.now, .put (encode value)⟩ ∧ g.running = true ∧
      g.landed = none
  | some ⟨_, .landed⟩ =>
    (∃ i, g.pending = some i) ∧ g.running = true ∧ ∃ out, g.landed = some out
  | some ⟨_, .lost⟩ =>
    ∃ i sent, g.pending = some i ∧ i.dispatched = some sent ∧ g.landed = none

/-- How the guard of placement `p`'s pointer key is read off the publication
rows. -/
structure GuardRelated (p : Nat) (s : State) (g : Effect.State) : Prop where
  /-- The pointers physically on the placement are the guard's object. -/
  pointer : s.pointer p = decode g.object
  /-- The guard's intent is the placement's write in transit. -/
  tracks : Tracks g (s.op p)
  /-- No caller record is terminal: the simulation never finishes an
  operation, so no operation identifier is barred. -/
  unfinished : ∀ id, g.done id = false
  /-- Operation identifiers at or past the attempt counter are unused. -/
  fresh : ∀ id, g.attempts ≤ id → g.receipts id = none
  /-- The pending intent's operation identifier is below the counter. -/
  issued : ∀ i, g.pending = some i → i.id < g.attempts

/-- A registry with no publication is related to a key nobody has written. -/
theorem GuardRelated.initial (p : Nat) (placements : List Nat) :
    GuardRelated p (State.initial placements) Effect.State.init :=
  { pointer := rfl
    tracks := ⟨rfl, rfl⟩
    unfinished := fun _ => rfl
    fresh := fun _ _ => rfl
    issued := fun _ h => nomatch h }

/-- A step that leaves the placement's write and pointer alone keeps the
relation with the same guard state. -/
theorem GuardRelated.same {p : Nat} {s t : State} {g : Effect.State} (related : GuardRelated p s g)
    (op : t.op p = s.op p) (pointer : t.pointer p = s.pointer p) : GuardRelated p t g :=
  { related with pointer := pointer ▸ related.pointer, tracks := op ▸ related.tracks }

/-! ## The guard's steps -/

/-- Sending a new write: with no intent pending, the guard begins a new
operation and dispatches it, and then tracks a flying write. -/
theorem GuardRelated.send {p : Nat} {s t : State} {g : Effect.State} (related : GuardRelated p s g)
    (idle : s.op p = none) (value : Option Nat)
    (op : t.op p = some ⟨value, .flying⟩) (pointer : t.pointer p = s.pointer p) :
    ∃ h, Star (Effect.Step cfg) g h ∧ GuardRelated p t h := by
  have quiet := related.tracks
  rw [idle] at quiet
  obtain ⟨noIntent, noReply⟩ := quiet
  let kind : Effect.Kind := .put (encode value)
  let begun := Effect.apply g (.begin g.attempts kind)
  have beginAllowed : Effect.Allowed cfg g (.begin g.attempts kind) :=
    ⟨noIntent, related.fresh _ (Nat.le_refl _), related.unfinished _, trivial⟩
  have pendingBegun : begun.pending = some ⟨g.attempts, kind, g.attempts, none⟩ := rfl
  have dispatchAllowed : Effect.Allowed cfg begun .dispatch := ⟨_, pendingBegun, rfl, rfl⟩
  let sent := Effect.apply begun .dispatch
  have shape : sent =
      { begun with
        pending := some ⟨g.attempts, kind, g.attempts, some g.now⟩
        flights := begun.flights.set g.attempts ⟨g.now, kind⟩
        runs := fun id => if id = g.attempts then begun.runs id + 1 else begun.runs id } := rfl
  refine ⟨sent, .tail (.single ⟨_, beginAllowed, rfl⟩) ⟨_, dispatchAllowed, rfl⟩, ?_⟩
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · rw [pointer, related.pointer]; rfl
  · rw [op, shape]
    exact ⟨_, rfl, rfl, Map.set_same _ _ _, rfl, noReply⟩
  · exact related.unfinished
  · intro id past
    rw [shape]
    exact related.fresh id (Nat.le_of_succ_le past)
  · intro i pending
    rw [shape] at pending
    cases pending
    exact Nat.lt_succ_self _

/-- Every publication step is matched, at any one placement, by steps of that
placement's guard. -/
theorem pointer_simulates_guard (p : Nat) :
    Simulates (Step tm) (Effect.Step cfg) (GuardRelated p) := by
  intro s t g related step
  obtain ⟨e, allowed, rfl⟩ := step
  have same : (apply tm s e).op p = s.op p → (apply tm s e).pointer p = s.pointer p →
      ∃ h, Star (Effect.Step cfg) g h ∧ GuardRelated p (apply tm s e) h :=
    fun op pointer => ⟨g, .refl g, related.same op pointer⟩
  cases e with
  | dispatch id token q =>
    by_cases here : q = p
    · subst here
      simp only [Allowed] at allowed
      exact related.send allowed.2.2 (some id) (by simp [apply, setOp]) rfl
    · exact same (by simp [apply, setOp, Ne.symm here]) rfl
  | restoreDispatch id q =>
    by_cases here : q = p
    · subst here
      simp only [Allowed] at allowed
      exact related.send allowed.2.2 (s.wm q).restore (by simp [apply, setOp]) rfl
    · exact same (by simp [apply, setOp, Ne.symm here]) rfl
  | land q =>
    by_cases here : q = p
    · subst here
      obtain ⟨value, flying⟩ := allowed
      have tracked := related.tracks
      rw [flying] at tracked
      obtain ⟨i, pending, _, flight, running, _⟩ := tracked
      have landAllowed : Effect.Allowed cfg g (.land i.attempt) :=
        ⟨_, flight, Nat.le_trans (Nat.le_add_right _ _) (Nat.le_add_right _ _)⟩
      refine ⟨Effect.apply g (.land i.attempt), .single ⟨_, landAllowed, rfl⟩, ?_⟩
      have shape : Effect.apply g (.land i.attempt) =
          { g with
            object := some (Object.ofUpload (encode value) i.attempt g.nextUpload g.now)
            nextUpload := g.nextUpload + 1
            flights := g.flights.erase i.attempt
            landings := g.landings + 1
            landed := some (.stored g.nextUpload) } := by
        simp [Effect.apply, flight, Effect.State.land, pending, Effect.Flight.outcome]
      rw [shape]
      refine ⟨?_, ?_, related.unfinished, related.fresh, related.issued⟩
      · simp [apply, flying, decode_encode]
      · simp only [apply, flying, setOp, ↓reduceIte]
        exact ⟨⟨i, pending⟩, running, _, rfl⟩
    · refine same ?_ ?_ <;> simp only [apply] <;> split <;> simp [setOp, Ne.symm here]
  | lose q =>
    by_cases here : q = p
    · subst here
      obtain ⟨value, flying⟩ := allowed
      have tracked := related.tracks
      rw [flying] at tracked
      obtain ⟨i, pending, sent, flight, _, noReply⟩ := tracked
      have dropAllowed : Effect.Allowed cfg g (.drop i.attempt) := ⟨_, flight⟩
      refine ⟨Effect.apply g (.drop i.attempt), .single ⟨_, dropAllowed, rfl⟩, ?_⟩
      refine ⟨?_, ?_, related.unfinished, related.fresh, related.issued⟩
      · have kept : (apply tm s (.lose q)).pointer q = s.pointer q := by simp [apply, flying]
        rw [kept]
        exact related.pointer
      · simp only [apply, flying, setOp, ↓reduceIte]
        exact ⟨i, g.now, pending, sent, noReply⟩
    · refine same ?_ ?_ <;> simp only [apply] <;> split <;> simp [setOp, Ne.symm here]
  | settle q =>
    by_cases here : q = p
    · subst here
      have cleared : (apply tm s (.settle q)).op q = none := by simp [apply, setOp]
      have recorded : ∀ (h : Effect.State) (i : Effect.Intent) (out : Option Effect.Outcome),
          i.id < g.attempts → h.object = g.object → h.done = g.done →
          h.attempts = g.attempts → h.receipts = g.receipts →
          GuardRelated q (apply tm s (.settle q)) (h.record i out) := by
        intro h i out below object done attempts receipts
        refine ⟨?_, ?_, ?_, ?_, ?_⟩
        · have kept : (h.record i out).object = g.object := by
            cases out <;> simpa [Effect.State.record] using object
          rw [kept]
          exact related.pointer
        · rw [cleared]
          cases out <;> exact ⟨rfl, rfl⟩
        · intro id
          have kept : (h.record i out).done = g.done := by
            cases out <;> simpa [Effect.State.record] using done
          rw [kept]
          exact related.unfinished id
        · intro id past
          have keptAttempts : (h.record i out).attempts = g.attempts := by
            cases out <;> simpa [Effect.State.record] using attempts
          have past' : g.attempts ≤ id := Nat.le_trans (Nat.le_of_eq keptAttempts.symm) past
          have other : id ≠ i.id := fun same =>
            Nat.lt_irrefl _ (Nat.lt_of_lt_of_le below (same ▸ past'))
          have unused := related.fresh id past'
          cases out <;> simp [Effect.State.record, Map.set, other, receipts, unused]
        · intro j pendingJ
          cases out <;> simp [Effect.State.record] at pendingJ
      obtain ⟨value, landed | lost⟩ := allowed
      · have tracked := related.tracks
        rw [landed] at tracked
        obtain ⟨⟨i, pending⟩, running, out, reply⟩ := tracked
        have ackAllowed : Effect.Allowed cfg g .acknowledge := ⟨⟨i, pending⟩, running, out, reply⟩
        refine ⟨Effect.apply g .acknowledge, .single ⟨_, ackAllowed, rfl⟩, ?_⟩
        have shape : Effect.apply g .acknowledge = g.record i (some out) := by
          simp [Effect.apply, pending, reply]
        rw [shape]
        exact recorded g i (some out) (related.issued i pending) rfl rfl rfl rfl
      · have tracked := related.tracks
        rw [lost] at tracked
        obtain ⟨i, sent, pending, dispatched, _⟩ := tracked
        let waited := Effect.apply g (.advance (sent + cfg.dispatchLag + 1))
        have pendingWaited : waited.pending = some i := pending
        have settleAllowed : Effect.Allowed cfg waited .settle := by
          refine ⟨i, pendingWaited, ?_⟩
          simp only [Effect.Intent.Settleable, dispatched]
          show sent + cfg.dispatchLag < g.now + (sent + cfg.dispatchLag + 1)
          exact Nat.lt_of_lt_of_le (Nat.lt_succ_self _) (Nat.le_add_left _ _)
        have waitStep : Effect.Step cfg g waited :=
          ⟨.advance (sent + cfg.dispatchLag + 1), trivial, rfl⟩
        refine ⟨Effect.apply waited .settle, .tail (.single waitStep) ⟨_, settleAllowed, rfl⟩, ?_⟩
        have shape : Effect.apply waited .settle =
            waited.record i (Effect.observe i waited.object) := by
          simp [Effect.apply, pendingWaited]
        rw [shape]
        exact recorded waited i _ (related.issued i pending) rfl rfl rfl rfl
    · exact same (by simp [apply, setOp, Ne.symm here]) rfl
  | create => exact same rfl rfl
  | declare => exact same rfl rfl
  | present => exact same rfl rfl
  | openPointers => exact same rfl rfl
  | renew => exact same rfl rfl
  | beginAdvance => exact same rfl rfl
  | finalize => exact same rfl rfl
  | commit => refine same ?_ ?_ <;> simp only [apply] <;> split <;> rfl
  | abort => exact same rfl rfl
  | expire => exact same rfl rfl
  | restoreFinish => exact same rfl rfl
  | release => exact same rfl rfl
  | retire => exact same rfl rfl

/-! ## What the guard says about the rows -/

/-- For every placement, every reachable registry has a guard state, reached
by steps of the guard, that is related to it and satisfies the guard's
invariant. -/
theorem pointer_guard_invariant (valid : cfg.Valid) (p : Nat) {placements : List Nat} {s : State}
    (run : Star (Step tm) (State.initial placements) s) :
    ∃ g, Star (Effect.Step cfg) Effect.State.init g ∧ GuardRelated p s g ∧ Effect.Inv cfg g :=
  (pointer_simulates_guard p).transport (fun _ _ inv step => inv.step valid step) run
    (GuardRelated.initial p placements) Effect.Inv.init

/-- The pointers physically on a placement are what the guard's object
holds. -/
theorem pointer_is_guarded_object {p : Nat} {s : State} {g : Effect.State}
    (related : GuardRelated p s g) : s.pointer p = decode g.object :=
  related.pointer

/-- A publisher's pointer write, when allowed, is a new operation the guard
accepts: no intent is pending at the placement's key. -/
theorem dispatch_begins_operation {p : Nat} {s : State} {g : Effect.State}
    (related : GuardRelated p s g) {id token : Nat} (allowed : Allowed s (.dispatch id token p)) :
    g.pending = none ∧
      Effect.Allowed cfg g (.begin g.attempts (.put (encode (some id)))) := by
  simp only [Allowed] at allowed
  have quiet := related.tracks
  rw [allowed.2.2] at quiet
  exact ⟨quiet.1, quiet.1, related.fresh _ (Nat.le_refl _), related.unfinished _, trivial⟩

/-- A recovery write of the previous pointers, when allowed, is a new
operation the guard accepts. -/
theorem restore_begins_operation {p : Nat} {s : State} {g : Effect.State}
    (related : GuardRelated p s g) {id : Nat} (allowed : Allowed s (.restoreDispatch id p)) :
    g.pending = none ∧
      Effect.Allowed cfg g (.begin g.attempts (.put (encode (s.wm p).restore))) := by
  simp only [Allowed] at allowed
  have quiet := related.tracks
  rw [allowed.2.2] at quiet
  exact ⟨quiet.1, quiet.1, related.fresh _ (Nat.le_refl _), related.unfinished _, trivial⟩

/-- While the guard has a pending intent at a placement's key, neither a
publisher nor recovery may send that placement another pointer write: an
unknown pointer write is settled before the next. -/
theorem unsettled_write_blocks_next {p : Nat} {s : State} {g : Effect.State}
    (related : GuardRelated p s g) {i : Effect.Intent} (pending : g.pending = some i)
    (id token : Nat) :
    ¬ Allowed s (.dispatch id token p) ∧ ¬ Allowed s (.restoreDispatch id p) := by
  have busy : s.op p ≠ none := by
    intro idle
    have quiet := related.tracks
    rw [idle] at quiet
    rw [quiet.1] at pending
    cases pending
  simp only [Allowed]
  exact ⟨fun h => busy h.2.2, fun h => busy h.2.2⟩

/-- A lost pointer write is recorded as not performed. When the placement's
write is lost and the guard satisfies its invariant, reading the provider for
the pending intent shows no outcome, so the guard's settlement records that
nothing happened and the pointers are what they were. -/
theorem lost_write_not_performed {p : Nat} {s : State} {g : Effect.State}
    (related : GuardRelated p s g) (inv : Effect.Inv cfg g) {value : Option Nat}
    (lost : s.op p = some ⟨value, .lost⟩) :
    ∃ i, g.pending = some i ∧ Effect.observe i g.object = none := by
  have tracked := related.tracks
  rw [lost] at tracked
  obtain ⟨i, _, pending, _, noReply⟩ := tracked
  exact ⟨i, pending, inv.observe_none pending noReply⟩

/-- The fate of a write is established before it is settled: a write that was
lost can no longer land, and a write still in flight cannot be settled. -/
theorem fate_before_settlement {s : State} {p : Nat} {value : Option Nat} :
    (s.op p = some ⟨value, .lost⟩ → ¬ Allowed s (.land p)) ∧
      (s.op p = some ⟨value, .flying⟩ → ¬ Allowed s (.settle p)) := by
  constructor <;> intro status <;> simp [Allowed, status]

end Hub.Publish.Publication
