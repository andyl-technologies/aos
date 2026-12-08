import Hub.Authority.Verifier
import Hub.Effect.Invariant

/-!
# A lease at a key: the verifier floor composed with the key's guard

Every physical object key has one guard. It keeps two durable things: the
verifier floor of `Hub.Authority.Verifier`, which decides whether an
execution lease may admit work, and the mutation state of `Hub.Effect`, which
decides whether an operation may begin and what happened to it. This module
is the two as one machine over one key, so that what a lease can and cannot
do at a key is a theorem about every run, not a remark.

**The steps.**

* `begin`: the guard validates a lease for the operation's purpose
  (`Verifier.validate`), persists the raised floor, and persists the intent
  (`Hub.Effect.Event.begin`), in one write. The intent records the lease's
  generation as its epoch. Both checks must pass; neither implies the other.
* `guard e`: any other step of the key's guard: dispatch, a request landing
  or being lost, acknowledgement, replay, crash, settlement, the clock, and
  receipt retirement. These are exactly the steps of `Hub.Effect` and take
  no lease.
* `observeDenial`: the guard raises its floor to a denied head.
* `forget`: a guard without a durable floor restarts with a fresh one. The
  specification forbids it; it exists for the counterexample.

**What a lease can do.** Exactly one thing: together with the guard's own
rule, begin an operation (`intent_needs_lease`). Every request that can still
take effect at the key belongs to an intent begun under a validated lease
(`flight_under_validated_lease`).

**What a lease cannot do.**

* It cannot clear an unknown outcome. A pending intent ends only by the
  guard's own acknowledgement or settlement (`settle_only_by_guard`), and
  while one is pending no lease begins anything (`pending_blocks_every_lease`).
* It cannot permit a deletion by itself. A deletion begins only when the key
  holds the incarnation that was reviewed (`delete_needs_reviewed_incarnation`).

**Epochs do not interleave at a key.** `mutations` is the epoch of every
request that took effect, in order. In every reachable state it never
decreases (`mutations_never_interleave`): once a request of generation three
has taken effect at a key, no request of generation one or two ever does. The
proof uses no clock: the floor orders the intents, and the guard lets only
the pending intent's request take effect. `floorless_mutations_interleave`
shows a guard that forgets its floor letting generation one write after
generation three.

**What backs each step.** The floor and the intent live in the same guard
storage and are written together by one actor at a time
(`Verifier.guards`).

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `step_sound`: an accepted step is a step at the key.
* `effect_step`, `verifier_step`: every step is a step of the key's guard, of
  the floor, of both, or of neither.
* `pending_kept`: no guard step but a begin creates a pending intent.
* `pending_cleared_only`: only acknowledgement and settlement clear a pending intent.
* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `intent_needs_lease`: an intent appears at a key only by a begin that validated a lease.
* `flight_under_validated_lease`: a request that can still take effect belongs
  to an intent begun under a validated lease.
* `settle_only_by_guard`: a pending intent is cleared only by the guard's
  acknowledgement or settlement.
* `pending_blocks_every_lease`: no lease begins work at a key with a pending intent.
* `delete_needs_reviewed_incarnation`: a deletion begins only against the
  reviewed, current incarnation.
* `mutations_never_interleave`: the epochs of the requests that take effect at a key never decrease.
* `mutation_under_validated_epoch`: every request that took effect did so under
  an epoch the floor validated.
* `floorless_mutations_interleave`: a guard that forgets its floor lets an older
  epoch write after a newer one.
* `durable_floor_refuses_interleaving`: the same requests against a durable floor.
* `record_clears`, `land_keeps_pending`: recording an outcome clears the pending
  intent; a landing request leaves it.
-/

namespace Hub.Authority.KeyGuard

open Hub.Authority.Verifier (Cohort NonIncreasing purposeOf)

/-! ## State -/

/-- One key's guard: its verifier floor and its mutation state. -/
structure State where
  /-- The verifier floor and the epochs it admitted. -/
  verifier : Verifier.State
  /-- The key's mutation guard, the provider's side, and requests in flight. -/
  effect : Hub.Effect.State
  /-- The epoch of the pending intent: the generation of the lease it was
  begun under. Stored with the intent. -/
  epoch : Option Nat
  /-- Bookkeeping: the epoch of every request that took effect at the key,
  newest first. -/
  mutations : List Nat

/-- A key nobody has written, with a newly qualified guard. -/
def State.init : State :=
  ⟨Verifier.State.init, Hub.Effect.State.init, none, []⟩

/-! ## Steps -/

/-- One step at the key. -/
inductive Event where
  /-- Guard: validate a lease and persist the floor and the intent. -/
  | begin (expected : Cohort) (l : Lease) (r : Reading) (id : Hub.Effect.OpId)
      (kind : Hub.Effect.Kind)
  /-- Any other step of the key's mutation guard or its environment. -/
  | guard (e : Hub.Effect.Event)
  /-- Guard: persist an observed denial. -/
  | observeDenial (m : Mark) (r : Reading)
  /-- A guard without a durable floor restarts with a fresh one. -/
  | forget

/-- Whether a mutation-guard event is a begin. A begin takes a lease and is
its own step here. -/
def isBegin : Hub.Effect.Event → Bool
  | .begin _ _ => true
  | _ => false

/-- When a step may happen. `durable` says whether the floor survives a
restart; the specification requires it. -/
def Allowed (cfg : Hub.Effect.Timing) (tm : Timing) (durable : Bool) (s : State) : Event → Prop
  | .begin expected l r id kind => Verifier.Admits cfg tm s.verifier.floor expected l r s.effect id kind
  | .guard e => isBegin e = false ∧ Hub.Effect.Allowed cfg s.effect e
  | .observeDenial m r => Verifier.Allowed tm durable s.verifier (.observeDenial m r)
  | .forget => durable = false

/-- The bookkeeping after a mutation-guard step: a landing request records
the pending intent's epoch. -/
def landed (s : State) : Hub.Effect.Event → List Nat
  | .land _ => s.epoch.getD 0 :: s.mutations
  | _ => s.mutations

/-- What a step does. -/
def apply (s : State) : Event → State
  | .begin expected l r id kind =>
    { s with verifier := Verifier.apply s.verifier (.admit expected l (purposeOf kind) r),
             effect := Hub.Effect.apply s.effect (.begin id kind), epoch := some l.generation }
  | .guard e =>
    let next := Hub.Effect.apply s.effect e
    { s with effect := next, epoch := if next.pending.isSome then s.epoch else none,
             mutations := landed s e }
  | .observeDenial m r => { s with verifier := Verifier.apply s.verifier (.observeDenial m r) }
  | .forget => { s with verifier := Verifier.apply s.verifier .forget }

/-- One step at the key. -/
def Step (cfg : Hub.Effect.Timing) (tm : Timing) (durable : Bool) (s t : State) : Prop :=
  ∃ e, Allowed cfg tm durable s e ∧ t = apply s e

/-! ## The executable check -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The verifier floor refused the lease or the denial. -/
  | lease (why : Verifier.Refusal)
  /-- The key's mutation guard refused the step. -/
  | guard (why : Hub.Effect.Refusal)
  /-- A begin was sent without a lease. -/
  | needsLease
  /-- The floor is durable and cannot be forgotten. -/
  | durable
  deriving DecidableEq, Repr

/-- Decides whether a step may happen, and says why not. The lease is checked
first. -/
def check (cfg : Hub.Effect.Timing) (tm : Timing) (durable : Bool) (s : State) :
    Event → Except Refusal Unit
  | .begin expected l r id kind =>
    match Verifier.validRefusal tm s.verifier.floor expected l (purposeOf kind) r with
    | some why => .error (.lease why)
    | none =>
      match Hub.Effect.check cfg s.effect (.begin id kind) with
      | .error why => .error (.guard why)
      | .ok () => .ok ()
  | .guard e =>
    if isBegin e then .error .needsLease
    else
      match Hub.Effect.check cfg s.effect e with
      | .error why => .error (.guard why)
      | .ok () => .ok ()
  | .observeDenial m r =>
    match Verifier.denialRefusal tm s.verifier.floor m r with
    | some why => .error (.lease why)
    | none => .ok ()
  | .forget => if durable then .error .durable else .ok ()

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (cfg : Hub.Effect.Timing) (tm : Timing) (durable : Bool) (s : State)
    (e : Event) : check cfg tm durable s e = .ok () ↔ Allowed cfg tm durable s e := by
  cases e with
  | «begin» expected l r id kind =>
    simp only [check, Allowed, Verifier.Admits, ← Hub.Effect.check_iff]
    cases Verifier.validRefusal tm s.verifier.floor expected l (purposeOf kind) r <;>
      cases Hub.Effect.check cfg s.effect (.begin id kind) <;> simp
  | guard e =>
    simp only [check, Allowed, ← Hub.Effect.check_iff]
    cases isBegin e <;> cases Hub.Effect.check cfg s.effect e <;> simp
  | observeDenial m r =>
    simp only [check, Allowed, Verifier.Allowed]
    cases Verifier.denialRefusal tm s.verifier.floor m r <;> simp
  | forget =>
    simp only [check, Allowed]
    cases durable <;> simp

/-- The reason a step is refused, if it is. -/
def refusal (cfg : Hub.Effect.Timing) (tm : Timing) (durable : Bool) (s : State) (e : Event) :
    Option Refusal :=
  match check cfg tm durable s e with
  | .ok () => none
  | .error why => some why

/-- Runs one step: the state after it, or the refusal. -/
def step (cfg : Hub.Effect.Timing) (tm : Timing) (durable : Bool) (s : State) (e : Event) :
    Except Refusal State :=
  match check cfg tm durable s e with
  | .ok () => .ok (apply s e)
  | .error why => .error why

/-- An accepted step is a step at the key. -/
theorem step_sound (cfg : Hub.Effect.Timing) (tm : Timing) (durable : Bool) (s : State)
    (e : Event) (t : State) (accepted : step cfg tm durable s e = .ok t) :
    Step cfg tm durable s t := by
  simp only [step] at accepted
  split at accepted
  · next ok =>
    simp only [Except.ok.injEq] at accepted
    exact ⟨e, (check_iff cfg tm durable s e).mp ok, accepted.symm⟩
  · cases accepted

/-! ## Projections -/

/-- Every step at the key leaves the mutation guard alone or is one step of
`Hub.Effect`. -/
theorem effect_step {cfg : Hub.Effect.Timing} {tm : Timing} {durable : Bool} {s t : State}
    (h : Step cfg tm durable s t) :
    t.effect = s.effect ∨ Hub.Effect.Step cfg s.effect t.effect := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | «begin» expected l r id kind => exact .inr ⟨.begin id kind, allowed.2, rfl⟩
  | guard e => exact .inr ⟨e, allowed.2, rfl⟩
  | observeDenial m r => exact .inl rfl
  | forget => exact .inl rfl

/-- Every step at the key leaves the floor alone or is one step of
`Hub.Authority.Verifier`. -/
theorem verifier_step {cfg : Hub.Effect.Timing} {tm : Timing} {durable : Bool} {s t : State}
    (h : Step cfg tm durable s t) :
    t.verifier = s.verifier ∨ Verifier.Step tm durable s.verifier t.verifier := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | «begin» expected l r id kind => exact .inr ⟨.admit expected l (purposeOf kind) r, allowed.1, rfl⟩
  | guard e => exact .inl rfl
  | observeDenial m r => exact .inr ⟨.observeDenial m r, allowed, rfl⟩
  | forget => exact .inr ⟨.forget, allowed, rfl⟩

/-! ## What the mutation guard's steps do to a pending intent -/

/-- Recording an outcome clears the pending intent. -/
theorem record_clears (s : Hub.Effect.State) (i : Hub.Effect.Intent)
    (out : Option Hub.Effect.Outcome) : (s.record i out).pending = none := by
  cases out <;> rfl

/-- A landing request leaves the pending intent as it is. -/
theorem land_keeps_pending (s : Hub.Effect.State) (attempt : Nat) (f : Hub.Effect.Flight) :
    (s.land attempt f).pending = s.pending := by
  simp only [Hub.Effect.State.land]
  split <;> rfl

/-- No step of the mutation guard but a begin creates a pending intent. -/
theorem pending_kept {s : Hub.Effect.State} {e : Hub.Effect.Event} (notBegin : isBegin e = false)
    (idle : s.pending = none) : (Hub.Effect.apply s e).pending = none := by
  cases e with
  | «begin» id kind => cases notBegin
  | dispatch => simp [Hub.Effect.apply, idle]
  | land attempt =>
    simp only [Hub.Effect.apply]
    split
    · rw [land_keeps_pending]; exact idle
    · exact idle
  | acknowledge => simp [Hub.Effect.apply, idle]
  | settle => simp [Hub.Effect.apply, idle]
  | release id =>
    simp only [Hub.Effect.apply]
    split <;> exact idle
  | _ => exact idle

/-- Only acknowledgement and settlement clear a pending intent. -/
theorem pending_cleared_only {s : Hub.Effect.State} {e : Hub.Effect.Event}
    {i : Hub.Effect.Intent} (pending : s.pending = some i)
    (cleared : (Hub.Effect.apply s e).pending = none) : e = .acknowledge ∨ e = .settle := by
  cases e with
  | acknowledge => exact .inl rfl
  | settle => exact .inr rfl
  | «begin» id kind => simp [Hub.Effect.apply] at cleared
  | dispatch => simp [Hub.Effect.apply, pending] at cleared
  | land attempt =>
    simp only [Hub.Effect.apply] at cleared
    split at cleared
    · rw [land_keeps_pending, pending] at cleared; cases cleared
    · rw [pending] at cleared; cases cleared
  | release id =>
    simp only [Hub.Effect.apply] at cleared
    split at cleared <;> (rw [pending] at cleared; cases cleared)
  | _ =>
    simp only [Hub.Effect.apply] at cleared
    rw [pending] at cleared
    cases cleared

/-! ## Invariant -/

/-- What holds of a key with a durable floor. -/
structure Inv (cfg : Hub.Effect.Timing) (s : State) : Prop where
  /-- The mutation guard's own invariant. -/
  effect : Hub.Effect.Inv cfg s.effect
  /-- Every request that took effect did so under an epoch at or below the
  floor. -/
  below : ∀ g ∈ s.mutations, g ≤ s.verifier.floor.generation
  /-- The epochs of the requests that took effect never decrease over time. -/
  ordered : NonIncreasing s.mutations
  /-- Every request that took effect did so under an epoch the floor
  validated. -/
  validated : ∀ g ∈ s.mutations, g ∈ s.verifier.history
  /-- A pending intent carries an epoch the floor validated, at or below the
  floor and at or above every request that has taken effect. -/
  tagged : ∀ i, s.effect.pending = some i →
    ∃ g, s.epoch = some g ∧ g ≤ s.verifier.floor.generation ∧ g ∈ s.verifier.history ∧
      ∀ h ∈ s.mutations, h ≤ g

/-- The invariant holds of a key nobody has written. -/
theorem Inv.init (cfg : Hub.Effect.Timing) : Inv cfg State.init :=
  { effect := Hub.Effect.Inv.init
    below := fun _ m => nomatch m
    ordered := trivial
    validated := fun _ m => nomatch m
    tagged := fun _ h => nomatch h }

/-- Every step of a guard with a durable floor preserves the invariant. -/
theorem Inv.step {cfg : Hub.Effect.Timing} (valid : cfg.Valid) {tm : Timing} {s t : State}
    (inv : Inv cfg s) (h : Step cfg tm true s t) : Inv cfg t := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | «begin» expected l r id kind =>
    have above := (Verifier.validRefusal_none_iff.mp allowed.1).2.2.2.1
    exact
      { effect := inv.effect.step valid ⟨.begin id kind, allowed.2, rfl⟩
        below := fun g m => Nat.le_trans (inv.below g m) above
        ordered := inv.ordered
        validated := fun g m => List.mem_cons_of_mem _ (inv.validated g m)
        tagged := fun _ _ =>
          ⟨l.generation, rfl, Nat.le_refl _, List.mem_cons_self ..,
            fun h m => Nat.le_trans (inv.below h m) above⟩ }
  | guard e =>
    obtain ⟨notBegin, guardAllowed⟩ := allowed
    have effect := inv.effect.step valid ⟨e, guardAllowed, rfl⟩
    have tagged : ∀ i, (Hub.Effect.apply s.effect e).pending = some i →
        ∃ g, s.epoch = some g ∧ g ≤ s.verifier.floor.generation ∧ g ∈ s.verifier.history ∧
          ∀ h ∈ s.mutations, h ≤ g := by
      intro i after
      cases before : s.effect.pending with
      | none => rw [pending_kept notBegin before] at after; cases after
      | some j => exact inv.tagged j before
    have epoch : ∀ i, (Hub.Effect.apply s.effect e).pending = some i →
        (if (Hub.Effect.apply s.effect e).pending.isSome then s.epoch else none) = s.epoch := by
      intro i after
      simp [after]
    by_cases landing : ∃ attempt, e = .land attempt
    · obtain ⟨attempt, rfl⟩ := landing
      obtain ⟨f, flying, alive⟩ := guardAllowed
      obtain ⟨i, pending, _⟩ := inv.effect.liveFlight attempt f flying alive
      obtain ⟨g, tag, within, known, newest⟩ := inv.tagged i pending
      have recorded : landed s (.land attempt) = g :: s.mutations := by simp [landed, tag]
      refine ⟨effect, ?_, ?_, ?_, ?_⟩
      · intro h m
        show h ≤ s.verifier.floor.generation
        simp only [apply, recorded, List.mem_cons] at m
        rcases m with rfl | old
        · exact within
        · exact inv.below h old
      · show NonIncreasing (landed s (.land attempt))
        rw [recorded]
        exact ⟨newest, inv.ordered⟩
      · intro h m
        show h ∈ s.verifier.history
        simp only [apply, recorded, List.mem_cons] at m
        rcases m with rfl | old
        · exact known
        · exact inv.validated h old
      · intro i' after
        obtain ⟨g', tag', within', known', newest'⟩ := tagged i' after
        rw [tag] at tag'
        cases tag'
        refine ⟨g, ?_, within, known, fun h m => ?_⟩
        · show (if (Hub.Effect.apply s.effect (.land attempt)).pending.isSome then s.epoch else none) = _
          rw [epoch i' after, tag]
        · simp only [apply, recorded, List.mem_cons] at m
          rcases m with rfl | old
          · exact Nat.le_refl _
          · exact newest h old
    · have same : landed s e = s.mutations := by
        cases e with
        | land attempt => exact absurd ⟨attempt, rfl⟩ landing
        | _ => rfl
      refine ⟨effect, ?_, ?_, ?_, ?_⟩
      · intro h m
        simp only [apply, same] at m
        exact inv.below h m
      · show NonIncreasing (landed s e)
        rw [same]
        exact inv.ordered
      · intro h m
        simp only [apply, same] at m
        exact inv.validated h m
      · intro i' after
        obtain ⟨g, tag, within, known, newest⟩ := tagged i' after
        refine ⟨g, ?_, within, known, fun h m => ?_⟩
        · show (if (Hub.Effect.apply s.effect e).pending.isSome then s.epoch else none) = _
          rw [epoch i' after, tag]
        · simp only [apply, same] at m
          exact newest h m
  | observeDenial m r =>
    have above := (Verifier.denialRefusal_none_iff.mp allowed).2.2.1
    exact
      { effect := inv.effect
        below := fun g inG => Nat.le_trans (inv.below g inG) above
        ordered := inv.ordered
        validated := inv.validated
        tagged := fun i pending =>
          have ⟨g, tag, within, known, newest⟩ := inv.tagged i pending
          ⟨g, tag, Nat.le_trans within above, known, newest⟩ }
  | forget => cases allowed

/-- The invariant holds in every state a guard with a durable floor can
reach. -/
theorem Inv.reach {cfg : Hub.Effect.Timing} (valid : cfg.Valid) {tm : Timing} {s : State}
    (run : Star (Step cfg tm true) State.init s) : Inv cfg s :=
  Star.invariant (inv := Inv cfg) (fun _ _ kept h => Inv.step valid kept h) run (Inv.init cfg)

/-! ## What a lease can do -/

/-- An intent appears at a key only through the guard validating a lease: a
step that takes the key from idle to pending is a begin whose lease the floor
accepted for the operation's purpose and whose operation the mutation guard
allowed. -/
theorem intent_needs_lease {cfg : Hub.Effect.Timing} {tm : Timing} {durable : Bool} {s t : State}
    (h : Step cfg tm durable s t) (idle : s.effect.pending = none)
    (pending : t.effect.pending ≠ none) :
    ∃ expected l r id kind, Verifier.Admits cfg tm s.verifier.floor expected l r s.effect id kind ∧
      t.epoch = some l.generation := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | «begin» expected l r id kind => exact ⟨expected, l, r, id, kind, allowed, rfl⟩
  | guard e => exact absurd (pending_kept allowed.1 idle) pending
  | observeDenial m r => exact absurd idle pending
  | forget => exact absurd idle pending

/-- An execution lease admits a dispatch at a key only through the guard:
every request that can still take effect belongs to the pending intent, and
that intent was begun under a lease whose generation the floor validated. -/
theorem flight_under_validated_lease {cfg : Hub.Effect.Timing} (valid : cfg.Valid) {tm : Timing}
    {s : State} (run : Star (Step cfg tm true) State.init s) {attempt : Nat}
    (alive : Hub.Effect.Allowed cfg s.effect (.land attempt)) :
    ∃ i g, s.effect.pending = some i ∧ i.attempt = attempt ∧ s.epoch = some g ∧
      g ∈ s.verifier.history ∧ g ≤ s.verifier.floor.generation := by
  have inv := Inv.reach valid run
  obtain ⟨f, flying, within⟩ := alive
  obtain ⟨i, pending, mine, _⟩ := inv.effect.liveFlight attempt f flying within
  obtain ⟨g, tag, below, known, _⟩ := inv.tagged i pending
  exact ⟨i, g, pending, mine, tag, known, below⟩

/-! ## What a lease cannot do -/

/-- A lease never settles an unknown intent: a step that clears a pending
intent is the mutation guard's own acknowledgement or settlement, which take
no lease. -/
theorem settle_only_by_guard {cfg : Hub.Effect.Timing} {tm : Timing} {durable : Bool} {s t : State}
    (h : Step cfg tm durable s t) {i : Hub.Effect.Intent} (pending : s.effect.pending = some i)
    (cleared : t.effect.pending = none) :
    ∃ e, (e = .acknowledge ∨ e = .settle) ∧ Hub.Effect.Allowed cfg s.effect e ∧
      t.effect = Hub.Effect.apply s.effect e ∧ t.verifier = s.verifier := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | «begin» expected l r id kind =>
    have idle := allowed.2.1
    rw [pending] at idle
    cases idle
  | guard e => exact ⟨e, pending_cleared_only pending cleared, allowed.2, rfl, rfl⟩
  | observeDenial m r =>
    have : s.effect.pending = none := cleared
    rw [pending] at this
    cases this
  | forget =>
    have : s.effect.pending = none := cleared
    rw [pending] at this
    cases this

/-- No lease begins work at a key whose outcome is unknown. -/
theorem pending_blocks_every_lease {cfg : Hub.Effect.Timing} {tm : Timing} {durable : Bool}
    {s : State} {i : Hub.Effect.Intent} (pending : s.effect.pending = some i) (expected : Cohort)
    (l : Lease) (r : Reading) (id : Hub.Effect.OpId) (kind : Hub.Effect.Kind) :
    ¬ Allowed cfg tm durable s (.begin expected l r id kind) :=
  Verifier.pending_blocks_every_lease pending

/-- A lease never permits a deletion by itself: a deletion begins only when
the lease lists the delete purpose and, independently, the key holds an
object, the deletion names the key's current incarnation, and nothing is
pending. -/
theorem delete_needs_reviewed_incarnation {cfg : Hub.Effect.Timing} {tm : Timing} {durable : Bool}
    {s : State} {expected : Cohort} {l : Lease} {r : Reading} {id : Hub.Effect.OpId}
    {reviewed : Nat} (allowed : Allowed cfg tm durable s (.begin expected l r id (.delete reviewed))) :
    Purpose.delete ∈ l.purposes ∧ s.effect.live = true ∧ reviewed = s.effect.incarnation ∧
      s.effect.pending = none :=
  Verifier.lease_alone_never_deletes allowed

/-! ## Epochs do not interleave at a key -/

/-- Two epochs' visible mutations never interleave at a key: the epochs of
the requests that take effect never decrease. No clock is assumed. -/
theorem mutations_never_interleave {cfg : Hub.Effect.Timing} (valid : cfg.Valid) {tm : Timing}
    {s : State} (run : Star (Step cfg tm true) State.init s) : NonIncreasing s.mutations :=
  (Inv.reach valid run).ordered

/-- Every request that took effect at a key did so under an epoch the floor
validated a lease for. -/
theorem mutation_under_validated_epoch {cfg : Hub.Effect.Timing} (valid : cfg.Valid) {tm : Timing}
    {s : State} (run : Star (Step cfg tm true) State.init s) {g : Nat} (member : g ∈ s.mutations) :
    g ∈ s.verifier.history :=
  (Inv.reach valid run).validated g member

/-! ## Counterexample: a floor that does not survive a restart -/

/-- Generation three writes the key and the write is acknowledged; the guard
restarts and forgets its floor; a lease of generation one, which a slow clock
still finds timely, then writes the key. -/
def restartScenario : List Event :=
  [ .begin (Verifier.cohortOf Verifier.newerLease) Verifier.newerLease ⟨20, 0⟩ 1 (.put ⟨7, 1⟩),
    .guard .dispatch,
    .guard (.land 0),
    .guard .acknowledge,
    .forget,
    .begin (Verifier.cohortOf Verifier.olderLease) Verifier.olderLease ⟨20, 0⟩ 2 (.put ⟨8, 1⟩),
    .guard .dispatch,
    .guard (.land 1) ]

/-- A guard that forgets its floor lets an older epoch write after a newer
one: generation one takes effect at the key after generation three. -/
theorem floorless_mutations_interleave :
    ∃ t, Star (Step .standard .standard false) State.init t ∧ t.mutations = [1, 3] :=
  ⟨runWith (step .standard .standard false) State.init restartScenario,
    runWith_reaches (step_sound _ _ _) _ _, by decide⟩

/-- Against a durable floor the same requests leave one mutation, of
generation three: the restart keeps the floor and the older lease is
refused. -/
theorem durable_floor_refuses_interleaving :
    (runWith (step .standard .standard true) State.init restartScenario).mutations = [3] := by
  decide

end Hub.Authority.KeyGuard
