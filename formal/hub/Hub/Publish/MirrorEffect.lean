import Hub.Effect
import Hub.Publish.Mirror
import Hub.Publish.Refine

/-!
# A mirror import's store writes are guarded effects

`Hub.Publish.Mirror` writes two objects for an import: the staged bytes under
a private key and the final bytes under the public key. When the reply to one
of these writes is lost, the row is fenced until the store is read back
(`lose`, `settle`). The row says this is the per-key guard of `Hub.Effect`.
This module proves it: for each of the two keys, the row's store writes are
steps of the guard that owns that key.

## The mapping

Fix a key `k`, the stage key or the final key. The guard's object is the
object under that key; the row's `stage_object` or `final_object` flag says
whether it exists.

```text
row step, where it writes key k         guard steps
--------------------------------------  ------------------------------------
stage, publish                          begin a PUT, dispatch, land,
                                          acknowledge
retire, cleanup, with an object         begin a DELETE of the current
                                          incarnation, dispatch, land,
                                          acknowledge
retire, cleanup, with no object         none
lose, the write took place              begin a PUT, dispatch, land, crash
lose, the write did not take place      begin a PUT, dispatch, drop, crash
settle                                  advance past the settlement wait,
                                          settle
every other step, or the other key      none
```

`lose` at an `admitted` row is a write of the stage key, and at a
`staged_verified` row a write of the final key (`Key.phase`). A key is
*fenced* while the row's unknown outcome is that key's (`Fenced`).

`MirrorGuardRelated k` says how to read the guard off the row. The flag is
whether the guard's object exists. While the key is not fenced the guard has
no pending intent and its record of the object is exact. While it is fenced
the guard has a dispatched intent whose continuation is gone, and reading the
provider for that intent tells whether the write took place.

## What the guard gives the row

* The guard that goes with any reachable row satisfies the guard's invariant
  (`mirror_guard_invariant`).
* An unknown outcome fences the key: the guard has a pending intent and
  begins no other operation (`unknown_fences_key`).
* It is settled before the next write: while the guard has a pending intent
  the row writes neither key, and `settle` is the only way on
  (`pending_blocks_writes`); settling clears the intent and leaves the object
  as it was (`settle_clears_fence`).
* A lost write is recorded as not performed, and a write whose reply alone
  was lost is recorded as performed: the guard's observation tells the two
  apart (`lost_write_not_performed`, `lost_reply_performed`).
* The flag is the guard's object (`store_is_guarded_object`).

## Where the row differs from the pattern

* **The row's `lose` is several guard steps.** It stands for the intent, the
  dispatch, the request taking effect or being lost, and the death of the
  continuation that would have read the reply. The row does not carry the
  guard's clock, attempt numbers, or receipts; the simulation supplies them.
* **The fence covers the whole row.** The guard fences one key. The row,
  while either key's outcome is unknown, refuses every scheduler transition,
  including ones that would write the other key, whose guard is idle
  (`fence_is_row_wide`). This is the row being stricter.
* **The row's `settle` has no wait.** The guard settles only after the
  settlement wait since the dispatch; the row's `settle` is allowed at once
  and stands for the wait and the observation together
  (`row_settles_without_wait`). An implementation takes the row's `settle`
  when the guard's settlement has run.
* **A delete of nothing is no operation.** The guard deletes only an object
  it reviewed. `cleanup` and `retire` on a key with no object are matched by
  no guard step.

## What is assumed

The guard's platform assumption: a request dispatched at guard time `t` takes
effect by `t + providerTimeout + continuation` or never, with a settlement
wait that covers it (`Hub.Effect.Timing.Valid.covers`). The simulation needs
no timing hypothesis; the invariant needs `Timing.Valid`.

## Theorems

* `sent_star`: beginning and dispatching an operation on an idle guard are
  steps of the guard.
* `put_known`, `erase_known`: a write and a removal whose reply arrives leave
  the guard idle with the object present and absent.
* `put_lost`: a write whose reply is lost leaves the guard with an unknown
  intent whose observation tells whether it took place.
* `settle_unknown`: an unknown intent can be settled, which leaves the guard
  idle and the object as it was.
* `MirrorGuardRelated.initial`: a mirror with no import is related to a key
  nobody has written.
* `lose_matches`: the guard steps matched to a lost reply.
* `mirror_simulates_guard`: for each key, the relation is a simulation of the
  import row by the guard.
* `mirror_guard_invariant`: the guard of every reachable row satisfies the
  guard's invariant.
* `store_is_guarded_object`: the row's flag is whether the guard's object
  exists.
* `unknown_fences_key`: while a key is fenced its guard has a pending intent
  and begins no operation.
* `pending_blocks_writes`: while a guard has a pending intent the row writes
  neither key and can settle.
* `settle_clears_fence`: settling a fenced key clears the guard's intent and
  keeps the object.
* `lost_write_not_performed`: a write that did not take place is observed as
  not performed, and the object is unchanged.
* `lost_reply_performed`: a write that took place is observed as performed.
* `fence_is_row_wide`: while one key is fenced, the other key's guard is idle
  and the row still refuses every scheduler.
* `row_settles_without_wait`: the row's `settle` is allowed while the guard's
  is still waiting.
-/

namespace Hub.Publish.MirrorEffect

open Hub
open Hub.Store (Body Object)
open Hub.Publish.Mirror (State Event Phase Timing acts)

variable {tm : Timing} {cfg : Effect.Timing}

/-! ## Keys -/

/-- The two store keys of one import. -/
inductive Key where
  /-- The private key the bytes are staged under. -/
  | stage
  /-- The public key the bytes are served from. -/
  | final
  deriving DecidableEq, Repr

/-- Whether the row says the key's object exists. -/
def Key.present : Key → State → Bool
  | .stage, s => s.staged
  | .final, s => s.final

/-- The row state from which the next store write is a write of this key. -/
def Key.phase : Key → Phase
  | .stage => .admitted
  | .final => .stagedVerified

/-- The key's outcome is the row's unknown outcome. -/
def Fenced (k : Key) (s : State) : Prop :=
  s.unknown = true ∧ s.row = some k.phase

/-- A row with no unknown outcome fences neither key. -/
theorem open_of_known {k : Key} {s : State} (known : s.unknown = false) : ¬ Fenced k s :=
  fun fenced => Bool.false_ne_true (known.symm.trans fenced.1)

/-- The bytes of the object being imported. Both keys receive the same
bytes. -/
def bytes : Body := ⟨1, 0⟩

/-! ## The guard's side -/

/-- What the simulation keeps true of the guard's bookkeeping. -/
structure Books (g : Effect.State) : Prop where
  /-- No caller record is terminal: the simulation never finishes an
  operation, so no operation identifier is barred. -/
  unfinished : ∀ id, g.done id = false
  /-- Operation identifiers at or past the attempt counter are unused. -/
  fresh : ∀ id, g.attempts ≤ id → g.receipts id = none
  /-- The object carries an attempt number below the counter. -/
  stamped : ∀ o, g.object = some o → o.stamp < g.attempts

/-- The guard has no pending intent, and its record of whether the object
exists is exact. -/
def Idle (g : Effect.State) : Prop :=
  g.pending = none ∧ g.landed = none ∧ g.live = g.object.isSome

/-- Reading the provider for an intent tells its fate: either nothing was
performed and the guard's record is still exact, or the object shows the
intent's outcome. -/
def Settles (g : Effect.State) (i : Effect.Intent) : Prop :=
  (g.live = g.object.isSome ∧ Effect.observe i g.object = none) ∨
    ∃ out, Effect.observe i g.object = some out

/-- The guard has a dispatched intent whose outcome nobody received. -/
def Unknown (g : Effect.State) : Prop :=
  ∃ i sent, g.pending = some i ∧ i.dispatched = some sent ∧ i.id < g.attempts ∧ Settles g i

/-- The guard after it begins and dispatches a new operation of `kind`. -/
def sentOf (g : Effect.State) (kind : Effect.Kind) : Effect.State :=
  Effect.apply (Effect.apply g (.begin g.attempts kind)) .dispatch

/-- The intent of the operation `sentOf` dispatches. -/
def intentOf (g : Effect.State) (kind : Effect.Kind) : Effect.Intent :=
  ⟨g.attempts, kind, g.attempts, some g.now⟩

/-- Beginning and dispatching a new operation on an idle guard are steps of
the guard. -/
theorem sent_star {g : Effect.State} (books : Books g) (idle : g.pending = none)
    {kind : Effect.Kind} (current : kind.Current g) :
    Star (Effect.Step cfg) g (sentOf g kind) :=
  .tail
    (.single ⟨.begin g.attempts kind,
      ⟨idle, books.fresh _ (Nat.le_refl _), books.unfinished _, current⟩, rfl⟩)
    ⟨.dispatch, ⟨_, rfl, rfl, rfl⟩, rfl⟩

/-- The request `sentOf` dispatches is in flight under the new attempt. -/
theorem sent_flight (g : Effect.State) (kind : Effect.Kind) :
    (sentOf g kind).flights g.attempts = some ⟨g.now, kind⟩ :=
  Map.set_same _ _ _

/-- The dispatched request may still take effect at the moment it is sent. -/
theorem sent_lands (g : Effect.State) (kind : Effect.Kind) :
    Effect.Allowed cfg (sentOf g kind) (.land g.attempts) :=
  ⟨_, sent_flight g kind, Nat.le_trans (Nat.le_add_right _ _) (Nat.le_add_right _ _)⟩

/-- The intent `sentOf` leaves pending. -/
theorem sent_pending (g : Effect.State) (kind : Effect.Kind) :
    (sentOf g kind).pending = some (intentOf g kind) :=
  rfl

/-- The guard after the PUT dispatched by `sentOf` takes effect. -/
def putLanded (g : Effect.State) (body : Body) : Effect.State :=
  { sentOf g (.put body) with
    object := some (Object.ofUpload body g.attempts g.nextUpload g.now)
    nextUpload := g.nextUpload + 1
    flights := (sentOf g (.put body)).flights.erase g.attempts
    landings := g.landings + 1
    landed := some (.stored g.nextUpload) }

/-- The guard after the DELETE dispatched by `sentOf` takes effect. -/
def deleteLanded (g : Effect.State) (reviewed : Nat) : Effect.State :=
  { sentOf g (.delete reviewed) with
    object := none
    flights := (sentOf g (.delete reviewed)).flights.erase g.attempts
    landings := g.landings + (if g.object.isSome then 1 else 0)
    landed := some .deleted }

/-- A dispatched PUT that takes effect leaves `putLanded`. -/
theorem put_landed (g : Effect.State) (body : Body) :
    putLanded g body = Effect.apply (sentOf g (.put body)) (.land g.attempts) := by
  simp only [Effect.apply, sent_flight, Effect.State.land, Effect.Flight.outcome, sent_pending,
    intentOf, ↓reduceIte]
  rfl

/-- A dispatched DELETE that takes effect leaves `deleteLanded`. -/
theorem delete_landed (g : Effect.State) (reviewed : Nat) :
    deleteLanded g reviewed = Effect.apply (sentOf g (.delete reviewed)) (.land g.attempts) := by
  simp only [Effect.apply, sent_flight, Effect.State.land, Effect.Flight.outcome, sent_pending,
    intentOf, ↓reduceIte]
  rfl

/-- Recording an outcome for the new operation keeps the bookkeeping, given
that the object afterwards carries an issued attempt number. -/
theorem Books.record {g h : Effect.State} (books : Books g) {i : Effect.Intent}
    (out : Option Effect.Outcome) (below : i.id < h.attempts) (done : h.done = g.done)
    (receipts : ∀ id, h.attempts ≤ id → h.receipts id = none)
    (stamped : ∀ o, h.object = some o → o.stamp < h.attempts) : Books (h.record i out) := by
  refine ⟨?_, ?_, ?_⟩
  · intro id
    have kept : (h.record i out).done = g.done := by
      cases out <;> simpa [Effect.State.record] using done
    rw [kept]
    exact books.unfinished id
  · intro id past
    have keptAttempts : (h.record i out).attempts = h.attempts := by cases out <;> rfl
    have past' : h.attempts ≤ id := keptAttempts ▸ past
    have other : id ≠ i.id := fun same => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le below (same ▸ past'))
    have unused := receipts id past'
    cases out <;> simp [Effect.State.record, Map.set, other, unused]
  · intro o present
    have keptObject : (h.record i out).object = h.object := by cases out <;> rfl
    have keptAttempts : (h.record i out).attempts = h.attempts := by cases out <;> rfl
    rw [keptAttempts]
    exact stamped o (keptObject ▸ present)

/-- A write whose reply arrives: the guard begins a PUT, dispatches it, sees
it land, and acknowledges. It ends idle with the object present. -/
theorem put_known {g : Effect.State} (books : Books g) (idle : Idle g) :
    ∃ h, Star (Effect.Step cfg) g h ∧ Books h ∧ Idle h ∧ h.object.isSome = true := by
  let i := intentOf g (.put bytes)
  have begun : Star (Effect.Step cfg) g (sentOf g (.put bytes)) :=
    sent_star books idle.1 (show Effect.Kind.Current g (.put bytes) from trivial)
  have ackAllowed : Effect.Allowed cfg (putLanded g bytes) .acknowledge :=
    ⟨⟨i, rfl⟩, rfl, _, rfl⟩
  refine ⟨(putLanded g bytes).record i (some (.stored g.nextUpload)),
    (begun.tail ⟨_, sent_lands g _, put_landed g bytes⟩).tail ⟨.acknowledge, ackAllowed, rfl⟩,
    ?_, ⟨rfl, rfl, rfl⟩, rfl⟩
  refine books.record _ (Nat.lt_succ_self _) rfl ?_ ?_
  · intro id past
    exact books.fresh id (Nat.le_of_succ_le past)
  · intro o present
    cases present
    exact Nat.lt_succ_self _

/-- A removal whose reply arrives: with no object there is nothing to do;
with one, the guard begins a DELETE of the incarnation it holds, dispatches
it, sees it land, and acknowledges. It ends idle with the object absent. -/
theorem erase_known {g : Effect.State} (books : Books g) (idle : Idle g) :
    ∃ h, Star (Effect.Step cfg) g h ∧ Books h ∧ Idle h ∧ h.object.isSome = false := by
  cases present : g.object with
  | none => exact ⟨g, .refl g, books, idle, by simp [present]⟩
  | some o =>
    have live : g.live = true := by rw [idle.2.2, present]; rfl
    let i := intentOf g (.delete g.incarnation)
    have begun : Star (Effect.Step cfg) g (sentOf g (.delete g.incarnation)) :=
      sent_star books idle.1
        (show Effect.Kind.Current g (.delete g.incarnation) from ⟨live, rfl⟩)
    have ackAllowed : Effect.Allowed cfg (deleteLanded g g.incarnation) .acknowledge :=
      ⟨⟨i, rfl⟩, rfl, _, rfl⟩
    refine ⟨(deleteLanded g g.incarnation).record i (some .deleted),
      (begun.tail ⟨_, sent_lands g _, delete_landed g _⟩).tail ⟨.acknowledge, ackAllowed, rfl⟩,
      ?_, ⟨rfl, rfl, rfl⟩, rfl⟩
    refine books.record _ (Nat.lt_succ_self _) rfl ?_ ?_
    · intro id past
      exact books.fresh id (Nat.le_of_succ_le past)
    · intro o' gone
      cases gone

/-- A write whose reply is lost: the guard begins a PUT and dispatches it,
the request takes effect or is lost, and the continuation dies. The guard is
left with an unknown intent. If the write did not take place the object is
unchanged and the provider shows no outcome; if it did, the provider shows
it. -/
theorem put_lost {g : Effect.State} (books : Books g) (idle : Idle g) (took : Bool) :
    ∃ h, Star (Effect.Step cfg) g h ∧ Books h ∧ Unknown h ∧
      h.object.isSome = (g.object.isSome || took) ∧
      (took = false →
        h.object = g.object ∧ ∃ i, h.pending = some i ∧ Effect.observe i h.object = none) ∧
      (took = true → ∃ i out, h.pending = some i ∧ Effect.observe i h.object = some out) := by
  let i := intentOf g (.put bytes)
  have begun : Star (Effect.Step cfg) g (sentOf g (.put bytes)) :=
    sent_star books idle.1 (show Effect.Kind.Current g (.put bytes) from trivial)
  cases took with
  | true =>
    let crashed := Effect.apply (putLanded g bytes) .crash
    have seen : Effect.observe i crashed.object = some (.stored g.nextUpload) := by
      simp [crashed, Effect.apply, putLanded, Effect.observe, i, intentOf, Object.ofUpload]
    have pending : crashed.pending = some i := rfl
    refine ⟨crashed,
      (begun.tail ⟨_, sent_lands g _, put_landed g bytes⟩).tail ⟨.crash, trivial, rfl⟩,
      ?_, ?_, ?_, ?_, ?_⟩
    · refine ⟨fun id => books.unfinished id, ?_, ?_⟩
      · intro id past
        exact books.fresh id (Nat.le_of_succ_le past)
      · intro o present
        cases present
        exact Nat.lt_succ_self _
    · exact ⟨i, g.now, pending, rfl, Nat.lt_succ_self _, .inr ⟨_, seen⟩⟩
    · simp [crashed, Effect.apply, putLanded]
    · intro h
      cases h
    · intro _
      exact ⟨i, _, pending, seen⟩
  | false =>
    let dropped := Effect.apply (Effect.apply (sentOf g (.put bytes)) (.drop g.attempts)) .crash
    have unseen : Effect.observe i g.object = none := by
      cases present : g.object with
      | none => simp [Effect.observe, i, intentOf]
      | some o =>
        have below := books.stamped o present
        have other : o.stamp ≠ g.attempts := Nat.ne_of_lt below
        simp [Effect.observe, i, intentOf, other]
    refine ⟨dropped,
      (begun.tail ⟨.drop g.attempts, ⟨_, sent_flight g _⟩, rfl⟩).tail ⟨.crash, trivial, rfl⟩,
      ?_, ?_, ?_, ?_, ?_⟩
    · refine ⟨fun id => books.unfinished id, ?_, ?_⟩
      · intro id past
        exact books.fresh id (Nat.le_of_succ_le past)
      · intro o present
        exact Nat.lt_succ_of_lt (books.stamped o present)
    · exact ⟨i, g.now, rfl, rfl, Nat.lt_succ_self _, .inl ⟨idle.2.2, unseen⟩⟩
    · show g.object.isSome = _
      simp
    · intro _
      exact ⟨rfl, i, rfl, unseen⟩
    · intro h
      cases h

/-- An unknown intent can be settled: the guard waits out the settlement
wait and reads the provider. It ends idle, and the object is what it was. -/
theorem settle_unknown {g : Effect.State} (books : Books g) (unknown : Unknown g) :
    ∃ h, Star (Effect.Step cfg) g h ∧ Books h ∧ Idle h ∧ h.object = g.object := by
  obtain ⟨i, sent, pending, dispatched, below, settles⟩ := unknown
  let waited := Effect.apply g (.advance (sent + cfg.dispatchLag + 1))
  have pendingWaited : waited.pending = some i := pending
  have settleAllowed : Effect.Allowed cfg waited .settle := by
    refine ⟨i, pendingWaited, ?_⟩
    simp only [Effect.Intent.Settleable, dispatched]
    show sent + cfg.dispatchLag < g.now + (sent + cfg.dispatchLag + 1)
    exact Nat.lt_of_lt_of_le (Nat.lt_succ_self _) (Nat.le_add_left _ _)
  have shape : Effect.apply waited .settle = waited.record i (Effect.observe i g.object) := by
    simp [Effect.apply, pendingWaited]
    rfl
  refine ⟨waited.record i (Effect.observe i g.object),
    .tail (.single ⟨.advance _, trivial, rfl⟩) ⟨.settle, settleAllowed, shape.symm⟩, ?_, ?_, ?_⟩
  · exact books.record _ below rfl books.fresh books.stamped
  · rcases settles with ⟨exact, unseen⟩ | ⟨out, seen⟩
    · rw [unseen]
      exact ⟨rfl, rfl, exact⟩
    · rw [seen]
      exact ⟨rfl, rfl, (Effect.Inv.observe_some seen).symm⟩
  · cases Effect.observe i g.object <;> rfl

/-! ## The relation -/

/-- How the guard of one of the import's keys is read off the row. -/
structure MirrorGuardRelated (k : Key) (s : State) (g : Effect.State) : Prop where
  /-- The row's flag is whether the guard's object exists. -/
  holds : k.present s = g.object.isSome
  /-- The guard's bookkeeping is in order. -/
  books : Books g
  /-- While the key is not fenced, the guard is idle. -/
  idle : ¬ Fenced k s → Idle g
  /-- While the key is fenced, the guard has an unknown intent. -/
  unknown : Fenced k s → Unknown g

/-- A mirror with no import is related to a key nobody has written. -/
theorem MirrorGuardRelated.initial (k : Key) :
    MirrorGuardRelated k State.initial Effect.State.init :=
  { holds := by cases k <;> rfl
    books := ⟨fun _ => rfl, fun _ _ => rfl, fun _ h => nomatch h⟩
    idle := fun _ => ⟨rfl, rfl, rfl⟩
    unknown := fun fenced => absurd fenced (open_of_known rfl) }

/-- A row state whose key is not fenced is related to an idle guard that
agrees on the object. -/
theorem MirrorGuardRelated.settled {k : Key} {t : State} {h : Effect.State} (books : Books h)
    (idle : Idle h) (holds : k.present t = h.object.isSome) (open_ : ¬ Fenced k t) :
    MirrorGuardRelated k t h :=
  { holds := holds, books := books, idle := fun _ => idle, unknown := fun f => absurd f open_ }

/-- The guard steps matched to a lost reply on the key the row is writing.
The relation is kept, and the guard's observation tells whether the write
took place. -/
theorem lose_matches {k : Key} {s : State} {g : Effect.State}
    (related : MirrorGuardRelated k s g) (took : Bool)
    (allowed : Mirror.Allowed s (.lose took)) (mine : s.row = some k.phase) :
    ∃ h, Star (Effect.Step cfg) g h ∧ MirrorGuardRelated k (Mirror.apply tm s (.lose took)) h ∧
      (took = false →
        h.object = g.object ∧ ∃ i, h.pending = some i ∧ Effect.observe i h.object = none) ∧
      (took = true → ∃ i out, h.pending = some i ∧ Effect.observe i h.object = some out) := by
  have known : s.unknown = false := allowed.1
  have idle := related.idle (open_of_known known)
  obtain ⟨h, run, books, unknown, present, not, did⟩ :=
    put_lost (cfg := cfg) related.books idle took
  refine ⟨h, run, ⟨?_, books, ?_, fun _ => unknown⟩, not, did⟩
  · rw [present, ← related.holds]
    cases k <;> simp [Key.phase] at mine <;> simp [Mirror.apply, mine, Key.present]
  · intro open_
    exfalso
    apply open_
    cases k <;> simp [Key.phase] at mine <;> simp [Mirror.apply, mine, Fenced, Key.phase]

/-- Every step of an import row is matched, at either key, by steps of that
key's guard. -/
theorem mirror_simulates_guard (k : Key) :
    Simulates (Mirror.Step tm) (Effect.Step cfg) (MirrorGuardRelated k) := by
  intro s t g related step
  obtain ⟨e, allowed, rfl⟩ := step
  -- A step that changes neither the key's flag nor its fence keeps the guard.
  have same : k.present (Mirror.apply tm s e) = k.present s →
      (Fenced k (Mirror.apply tm s e) ↔ Fenced k s) →
      ∃ h, Star (Effect.Step cfg) g h ∧ MirrorGuardRelated k (Mirror.apply tm s e) h :=
    fun present fence =>
      ⟨g, .refl g, present ▸ related.holds, related.books,
        fun open_ => related.idle (fun f => open_ (fence.mpr f)),
        fun f => related.unknown (fence.mp f)⟩
  -- A scheduler's step finds the key unfenced and leaves it so.
  have acting : ∀ token, acts s token → Idle g ∧ s.unknown = false :=
    fun token held =>
      ⟨related.idle (open_of_known held.2.2), held.2.2⟩
  have wrote : ∀ {t : State}, t.unknown = false → k.present t = true → Idle g →
      ∃ h, Star (Effect.Step cfg) g h ∧ MirrorGuardRelated k t h := by
    intro t known present idle
    obtain ⟨h, run, books, idle', exists_⟩ := put_known (cfg := cfg) related.books idle
    exact ⟨h, run, .settled books idle' (present.trans exists_.symm)
      (open_of_known known)⟩
  have erased : ∀ {t : State}, t.unknown = false → k.present t = false → Idle g →
      ∃ h, Star (Effect.Step cfg) g h ∧ MirrorGuardRelated k t h := by
    intro t known absent idle
    obtain ⟨h, run, books, idle', gone⟩ := erase_known (cfg := cfg) related.books idle
    exact ⟨h, run, .settled books idle' (absent.trans gone.symm)
      (open_of_known known)⟩
  have kept : ∀ {t : State}, t.unknown = false → k.present t = k.present s → Idle g →
      ∃ h, Star (Effect.Step cfg) g h ∧ MirrorGuardRelated k t h :=
    fun known present idle =>
      ⟨g, .refl g, .settled related.books idle (present ▸ related.holds)
        (open_of_known known)⟩
  cases e with
  | acquire now => exact same (by cases k <;> rfl) Iff.rfl
  | bumpAuthority => exact same (by cases k <;> rfl) Iff.rfl
  | repin => exact same (by cases k <;> rfl) Iff.rfl
  | deleteRegistry => exact same (by cases k <;> rfl) Iff.rfl
  | admit token =>
    obtain ⟨idle, known⟩ := acting token allowed.1
    exact kept known (by cases k <;> rfl) idle
  | commit token =>
    obtain ⟨idle, known⟩ := acting token allowed.1
    exact kept known (by cases k <;> rfl) idle
  | abort token =>
    obtain ⟨idle, known⟩ := acting token allowed.1
    exact kept known (by cases k <;> rfl) idle
  | finishAbort token =>
    obtain ⟨idle, known⟩ := acting token allowed.1
    exact kept known (by cases k <;> rfl) idle
  | stage token =>
    obtain ⟨idle, known⟩ := acting token allowed.1
    cases k with
    | stage => exact wrote known rfl idle
    | final => exact kept known rfl idle
  | publish token =>
    obtain ⟨idle, known⟩ := acting token allowed.1
    cases k with
    | stage => exact kept known rfl idle
    | final => exact wrote known rfl idle
  | retire token =>
    obtain ⟨idle, known⟩ := acting token allowed.1
    cases k with
    | stage => exact erased known rfl idle
    | final => exact kept known rfl idle
  | cleanup token =>
    obtain ⟨idle, known⟩ := acting token allowed.1
    cases k <;> exact erased known rfl idle
  | lose took =>
    by_cases mine : s.row = some k.phase
    · obtain ⟨h, run, related', _⟩ := lose_matches (tm := tm) (cfg := cfg) related took allowed mine
      exact ⟨h, run, related'⟩
    · have known : s.unknown = false := allowed.1
      have idle := related.idle (open_of_known known)
      have row : (Mirror.apply tm s (.lose took)).row = s.row := by
        simp only [Mirror.apply]
        split <;> rfl
      refine ⟨g, .refl g, .settled related.books idle ?_ (fun fenced => mine (row ▸ fenced.2))⟩
      rw [← related.holds]
      rcases allowed.2 with row | row <;> cases k <;> simp [Key.phase, row] at mine <;>
        simp [Mirror.apply, row, Key.present]
  | settle =>
    have after : ¬ Fenced k (Mirror.apply tm s .settle) := open_of_known rfl
    by_cases fenced : Fenced k s
    · obtain ⟨h, run, books, idle, object⟩ :=
        settle_unknown (cfg := cfg) related.books (related.unknown fenced)
      refine ⟨h, run, .settled books idle ?_ after⟩
      rw [object, ← related.holds]
      cases k <;> rfl
    · exact ⟨g, .refl g, .settled related.books (related.idle fenced)
        (by rw [← related.holds]; cases k <;> rfl) after⟩

/-! ## What the guard says about the row -/

/-- For each key, every reachable import row has a guard state, reached by
steps of the guard, that is related to it and satisfies the guard's
invariant. -/
theorem mirror_guard_invariant (valid : cfg.Valid) (k : Key) {s : State}
    (run : Star (Mirror.Step tm) State.initial s) :
    ∃ g, Star (Effect.Step cfg) Effect.State.init g ∧ MirrorGuardRelated k s g ∧
      Effect.Inv cfg g :=
  (mirror_simulates_guard k).transport (fun _ _ inv step => inv.step valid step) run
    (MirrorGuardRelated.initial k) Effect.Inv.init

/-- The row's flag for a key is whether the guard's object exists. -/
theorem store_is_guarded_object {k : Key} {s : State} {g : Effect.State}
    (related : MirrorGuardRelated k s g) : k.present s = g.object.isSome :=
  related.holds

/-- An unknown outcome fences the key: its guard has a pending intent and
begins no other operation, whatever the operation. -/
theorem unknown_fences_key {k : Key} {s : State} {g : Effect.State}
    (related : MirrorGuardRelated k s g) (fenced : Fenced k s) :
    (∃ i, g.pending = some i) ∧
      ∀ id kind, ¬ Effect.Allowed cfg g (.begin id kind) := by
  obtain ⟨i, _, pending, _⟩ := related.unknown fenced
  exact ⟨⟨i, pending⟩, fun _ _ begins => by rw [begins.1] at pending; cases pending⟩

/-- An unknown outcome is settled before the next write. While a key's guard
has a pending intent, the row accepts no step that writes either key, from
any scheduler, and it accepts `settle`. -/
theorem pending_blocks_writes {k : Key} {s : State} {g : Effect.State}
    (related : MirrorGuardRelated k s g) {i : Effect.Intent} (pending : g.pending = some i)
    (token : Nat) :
    ¬ Mirror.Allowed s (.stage token) ∧ ¬ Mirror.Allowed s (.publish token) ∧
      ¬ Mirror.Allowed s (.cleanup token) ∧ ¬ Mirror.Allowed s (.retire token) ∧
      (∀ took, ¬ Mirror.Allowed s (.lose took)) ∧ Mirror.Allowed s .settle := by
  have unknown : s.unknown = true := by
    cases known : s.unknown with
    | true => rfl
    | false =>
      have idle := related.idle (open_of_known known)
      rw [idle.1] at pending
      cases pending
  simp [Mirror.Allowed, acts, unknown]

/-- Settling a fenced key is the guard's wait and settlement: afterwards the
guard has no pending intent, and the object is what it was. -/
theorem settle_clears_fence {k : Key} {s : State} {g : Effect.State}
    (related : MirrorGuardRelated k s g) (fenced : Fenced k s) :
    ∃ h, Star (Effect.Step cfg) g h ∧ MirrorGuardRelated k (Mirror.apply tm s .settle) h ∧
      h.pending = none ∧ h.object = g.object := by
  obtain ⟨h, run, books, idle, object⟩ :=
    settle_unknown (cfg := cfg) related.books (related.unknown fenced)
  refine ⟨h, run, .settled books idle ?_ (open_of_known rfl), idle.1, object⟩
  rw [object, ← related.holds]
  cases k <;> rfl

/-- A lost write is recorded as not performed. When the row's write did not
take place, the matched guard leaves the object unchanged, and reading the
provider for the pending intent shows no outcome, so the guard's settlement
records that nothing happened. -/
theorem lost_write_not_performed {k : Key} {s : State} {g : Effect.State}
    (related : MirrorGuardRelated k s g) (allowed : Mirror.Allowed s (.lose false))
    (mine : s.row = some k.phase) :
    ∃ h, Star (Effect.Step cfg) g h ∧ MirrorGuardRelated k (Mirror.apply tm s (.lose false)) h ∧
      h.object = g.object ∧ ∃ i, h.pending = some i ∧ Effect.observe i h.object = none := by
  obtain ⟨h, run, related', not, _⟩ :=
    lose_matches (tm := tm) (cfg := cfg) related false allowed mine
  exact ⟨h, run, related', not rfl⟩

/-- A write whose reply alone was lost is recorded as performed: reading the
provider for the pending intent shows its outcome. -/
theorem lost_reply_performed {k : Key} {s : State} {g : Effect.State}
    (related : MirrorGuardRelated k s g) (allowed : Mirror.Allowed s (.lose true))
    (mine : s.row = some k.phase) :
    ∃ h, Star (Effect.Step cfg) g h ∧ MirrorGuardRelated k (Mirror.apply tm s (.lose true)) h ∧
      ∃ i out, h.pending = some i ∧ Effect.observe i h.object = some out := by
  obtain ⟨h, run, related', _, did⟩ :=
    lose_matches (tm := tm) (cfg := cfg) related true allowed mine
  exact ⟨h, run, related', did rfl⟩

/-! ## Where the row differs from the pattern -/

/-- The row's fence is wider than the guard's. While one key's outcome is
unknown, the other key's guard is idle, and the row still refuses every
scheduler. -/
theorem fence_is_row_wide {k other : Key} {s : State} {g : Effect.State}
    (fenced : Fenced k s) (differs : other ≠ k) (related : MirrorGuardRelated other s g) :
    Idle g ∧ ∀ token, ¬ acts s token := by
  refine ⟨related.idle ?_, fun token held => open_of_known held.2.2 fenced⟩
  intro also
  have same : other.phase = k.phase := Option.some.inj (also.2.symm.trans fenced.2)
  cases k <;> cases other <;> simp [Key.phase] at same <;> exact differs rfl

/-- The row's `settle` has no wait of its own. While the guard is still
inside the settlement wait and refuses to settle, the row's `settle` is
already allowed; it stands for the wait and the observation together. -/
theorem row_settles_without_wait {k : Key} {s : State} {g : Effect.State} (fenced : Fenced k s)
    {i : Effect.Intent} {sent : Nat} (pending : g.pending = some i)
    (dispatched : i.dispatched = some sent) (early : g.now ≤ sent + cfg.dispatchLag) :
    Mirror.Allowed s .settle ∧ ¬ Effect.Allowed cfg g .settle := by
  refine ⟨fenced.1, ?_⟩
  rintro ⟨j, pendingJ, due⟩
  rw [pending] at pendingJ
  cases pendingJ
  simp only [Effect.Intent.Settleable, dispatched] at due
  exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le due early)

end Hub.Publish.MirrorEffect
