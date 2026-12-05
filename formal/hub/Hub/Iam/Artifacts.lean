import Hub.Iam.Replay
import Hub.Iam.Timing

/-!
# Single-use artifacts and nonces

A magic link, an invitation, the state of an OIDC sign-in, and a WebAuthn
challenge are each a secret the Hub issues, stores, and honors once. A nonce
is the mirror image: the caller chooses it, and the Hub remembers it so that
the signed request carrying it is honored once. This module specifies both
and proves the property they share: **each is consumed at most once under any
interleaving of replicas, and never after its expiry by the clock of the
replica that consumes it.**

## Issued artifacts

An artifact row holds its kind, the browser or session it is bound to, its
expiry, and a status: pending, consumed, or cancelled.

**Consumption is one step that also performs the effect.** `consume` checks
that the row is pending, that the presenter's binding matches, and that the
consuming replica's clock is before the expiry; it marks the row consumed and
performs what the artifact stands for (creates the membership of an
invitation, the session of a magic link, completes the sign-in). In SQL this
is one statement batch whose first statement is
`UPDATE ... SET status = consumed WHERE key = ? AND status = pending AND
binding = ? AND expires > ?` expecting one row, followed by the effect's
writes. That update is the backing for every guard: two replicas presenting
the same artifact race on one row and exactly one update matches. Marking the
row consumed in one transaction and performing the effect in another strands
the artifact if the process stops in between: it is spent and nothing came of
it (`split_consumption_strands`).

**Expiry is checked in the consuming step.** A consumer that deletes the row
first and compares the expiry afterwards reaches the same outcome only if it
then refuses; the specification makes the comparison part of the guard so
there is nothing to get wrong.

**A wrong binding leaves the artifact alone.** A request that presents the
right key from the wrong browser is refused and the row stays pending, so
someone who learns only the key cannot burn it.

**Keys are never reissued.** Keys are drawn from a counter here; in the
implementation they are 256-bit random values and the unique key on the
column is the guard. A key that has been pruned therefore never names a later
artifact.

**Pruning.** A row may be deleted once it is no longer pending, or once it
is expired by more than the skew bound on the pruning replica's clock. A
pruned row cannot be consumed (there is no row) and its key is never issued
again, so pruning re-enables nothing. Pruning a pending row earlier would
remove an artifact that another replica still considers valid.

## Nonces

A signed request names a nonce and an expiry, both under the signature. A
replica accepts it if its own clock is before the expiry, the expiry is no
further ahead than the nonce window, and no row holds the nonce; accepting
inserts the row. The unique key on the nonce is the backing.

Forgetting nonces is where clocks matter. A row may be deleted only once it
is expired by **more than the skew bound** on the pruning replica's clock.
Then every replica's clock is already past the expiry and none would accept
the request again. Deleting rows as soon as they are expired on the pruning
replica's own clock lets a replica with a slower clock accept a replay
(`eager_prune_admits_replay`).

The nonce protocol is the one place a clock assumption carries safety. It is
stated in the model, not assumed silently: the state has a reference time
`now`, the reading of the slowest replica, and a step is allowed only with a
clock reading between `now` and `now + skew`.

## Theorems

Issued artifacts:

* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `consumed_at_most_once`: no artifact's effect is performed twice.
* `consume_before_expiry`: a consumption happens before the expiry on the
  consuming replica's clock, on a pending row, with the right binding.
* `spent_refused`: an artifact whose effect was performed is never consumed
  again.
* `consumed_iff_effect`: a row is marked consumed exactly when its effect was
  performed.
* `absent_stays_absent`: a key that was issued and has no row never has one
  again, so a pruned artifact cannot be consumed.
* `prune_only_dead`: a pruned row is not pending, or no replica within the
  skew bound could still consume it.
* `artifact_can_be_removed`: every row can be pruned eventually.
* `issued_usable`: under the standard lifetimes a fresh artifact can be
  consumed by a replica whose clock is ahead by the whole skew bound.
* `split_consumption_strands`: marking consumed and performing the effect in
  two steps leaves a spent artifact with no effect.

Nonces:

* `Nonce.check_iff`: the executable check accepts exactly the allowed steps.
* `Nonce.run_reaches`: a replay takes only steps of the protocol.
* `Nonce.Inv.initial`, `Nonce.Inv.step`, `Nonce.Inv.reach`: the invariant
  holds in every reachable state.
* `Nonce.accepted_once`: no signed request is accepted twice.
* `Nonce.replay_refused`: an accepted request is refused whenever it is
  presented again.
* `Nonce.rows_bounded`: no remembered nonce expires further ahead than the
  skew bound plus the nonce window, so the table does not grow without bound.
* `Nonce.can_forget_all`: every remembered nonce can be pruned eventually.
* `Nonce.eager_prune_admits_replay`: deleting a nonce as soon as it expires
  on the pruning replica's clock lets a slower replica accept the request
  again; the specified rule keeps the row and refuses the replay.
-/

namespace Hub.Iam.Artifacts

/-! ## Issued artifacts -/

/-- The kinds of artifact the Hub issues for one use. -/
inductive Kind where
  /-- An emailed sign-in and recovery link. -/
  | magicLink
  /-- An invitation to join an organization. -/
  | invitation
  /-- The state, nonce, and proof key of one OIDC sign-in. -/
  | oidcFlow
  /-- A WebAuthn registration or assertion challenge. -/
  | webauthnChallenge
  deriving DecidableEq, Repr

/-- How long an artifact of each kind lasts. -/
def Kind.lifetime (tm : Timing) : Kind → Nat
  | .magicLink => tm.magicLink
  | .invitation => tm.invitation
  | .oidcFlow => tm.oidcFlow
  | .webauthnChallenge => tm.webauthnChallenge

/-- Where an artifact is in its life. -/
inductive Status where
  /-- Issued and not yet used. -/
  | pending
  /-- Used; its effect was performed. -/
  | consumed
  /-- Withdrawn by its issuer before use. -/
  | cancelled
  deriving DecidableEq, Repr

/-- One artifact row. -/
structure Artifact where
  /-- What the artifact is. -/
  kind : Kind
  /-- The browser, session, or mailbox the artifact is bound to. -/
  binding : Nat
  /-- When it expires. -/
  expires : Nat
  /-- Where it is in its life. -/
  status : Status
  deriving DecidableEq, Repr

/-- The artifact table and the record of effects performed. -/
structure State where
  /-- The rows, by key. -/
  rows : Map Nat Artifact
  /-- The last key issued. -/
  issued : Nat
  /-- The keys whose effect has been performed, newest first. The effect is
  the membership, session, or sign-in the artifact stands for. -/
  effects : List Nat

/-- The state with no artifacts. -/
def State.initial : State := { rows := Map.empty, issued := 0, effects := [] }

/-- One step of one replica. -/
inductive Event where
  /-- Issue an artifact, by the issuing replica's clock. Its key is the next
  unused one. -/
  | issue (kind : Kind) (binding : Nat) (clock : Nat)
  /-- Consume an artifact and perform its effect, by the consuming replica's
  clock. -/
  | consume (key binding : Nat) (clock : Nat)
  /-- Withdraw a pending artifact. -/
  | cancel (key : Nat)
  /-- Delete a row, by the pruning replica's clock. -/
  | prune (key : Nat) (clock : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .issue _ _ _ => True
  | .consume key binding clock =>
    match s.rows key with
    | some row => row.status = .pending ∧ row.binding = binding ∧ clock < row.expires
    | none => False
  | .cancel key =>
    match s.rows key with
    | some row => row.status = .pending
    | none => False
  | .prune key clock =>
    match s.rows key with
    | some row => row.status ≠ .pending ∨ row.expires + tm.skew < clock
    | none => False

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .issue kind binding clock =>
    { s with
      rows := s.rows.set (s.issued + 1) ⟨kind, binding, clock + kind.lifetime tm, .pending⟩
      issued := s.issued + 1 }
  | .consume key _ _ =>
    match s.rows key with
    | some row =>
      { s with rows := s.rows.set key { row with status := .consumed }, effects := key :: s.effects }
    | none => s
  | .cancel key =>
    match s.rows key with
    | some row => { s with rows := s.rows.set key { row with status := .cancelled } }
    | none => s
  | .prune key _ => { s with rows := s.rows.erase key }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- No row has this key: it was never issued, or it was pruned. -/
  | unknown
  /-- The artifact was already consumed. -/
  | alreadyConsumed
  /-- The artifact was cancelled. -/
  | cancelled
  /-- The presenter's binding is not the artifact's. -/
  | wrongBinding
  /-- The artifact has expired by this replica's clock. -/
  | expired
  /-- Prune: the artifact is pending and not yet expired by more than the
  skew bound. -/
  | stillLive
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> simp only [Allowed] <;> first | infer_instance | (split <;> infer_instance)

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .issue _ _ _ => .unknown
  | .consume key binding _ =>
    match s.rows key with
    | none => .unknown
    | some row =>
      firstFailure .expired
        [(decide (row.status ≠ .consumed), .alreadyConsumed),
         (decide (row.status ≠ .cancelled), .cancelled),
         (decide (row.binding = binding), .wrongBinding)]
  | .cancel key =>
    match s.rows key with
    | none => .unknown
    | some row => firstFailure .cancelled [(decide (row.status ≠ .consumed), .alreadyConsumed)]
  | .prune key _ =>
    match s.rows key with
    | none => .unknown
    | some _ => .stillLive

/-- Decides a step, naming a reason when it refuses. -/
def check (tm : Timing) (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {tm : Timing} {s : State} {e : Event} :
    check tm s e = .ok () ↔ Allowed tm s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (tm : Timing) (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay (check tm) (apply tm) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (tm : Timing) (s : State) (events : List Event) :
    Star (Step tm) s (run tm s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

variable {tm : Timing}

/-- What every reachable state satisfies. -/
structure Inv (s : State) : Prop where
  /-- Every row's key has been issued. -/
  rowsIssued : ∀ key row, s.rows key = some row → key ≤ s.issued
  /-- Every performed effect's key has been issued. -/
  effectsIssued : ∀ key ∈ s.effects, key ≤ s.issued
  /-- No effect was performed twice. -/
  once : s.effects.Nodup
  /-- An artifact whose effect was performed is marked consumed. -/
  spent : ∀ key ∈ s.effects, ∀ row, s.rows key = some row → row.status = .consumed
  /-- An artifact marked consumed had its effect performed. -/
  performed : ∀ key row, s.rows key = some row → row.status = .consumed → key ∈ s.effects

/-- The empty state satisfies the invariant. -/
theorem Inv.initial : Inv State.initial :=
  ⟨by simp [State.initial], by simp [State.initial], by simp [State.initial],
    by simp [State.initial], by simp [State.initial]⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | issue kind binding clock =>
    refine ⟨fun key row held => ?_, fun key mem => Nat.le_succ_of_le (inv.effectsIssued key mem),
      inv.once, fun key mem row held => ?_, fun key row held consumed => ?_⟩
    · by_cases same : key = s.issued + 1
      · exact Nat.le_of_eq same
      · simp only [apply, Map.set_other _ _ same] at held
        exact Nat.le_succ_of_le (inv.rowsIssued key row held)
    · have old : key ≠ s.issued + 1 := by
        have := inv.effectsIssued key mem
        omega
      simp only [apply, Map.set_other _ _ old] at held
      exact inv.spent key mem row held
    · by_cases same : key = s.issued + 1
      · simp only [apply, same, Map.set_same, Option.some.injEq] at held
        rw [← held] at consumed
        contradiction
      · simp only [apply, Map.set_other _ _ same] at held
        exact inv.performed key row held consumed
  | consume target binding clock =>
    cases found : s.rows target with
    | none => simp [Allowed, found] at allowed
    | some old =>
      simp only [Allowed, found] at allowed
      simp only [apply, found]
      refine ⟨fun key row held => ?_, fun key mem => ?_, ?_, fun key mem row held => ?_,
        fun key row held consumed => ?_⟩
      · by_cases same : key = target
        · rw [same]
          exact inv.rowsIssued target old found
        · simp only [Map.set_other _ _ same] at held
          exact inv.rowsIssued key row held
      · rcases List.mem_cons.mp mem with rfl | earlier
        · exact inv.rowsIssued _ old found
        · exact inv.effectsIssued key earlier
      · refine List.nodup_cons.mpr ⟨fun used => ?_, inv.once⟩
        have := inv.spent target used old found
        rw [allowed.1] at this
        contradiction
      · by_cases same : key = target
        · simp only [same, Map.set_same, Option.some.injEq] at held
          rw [← held]
        · simp only [Map.set_other _ _ same] at held
          rcases List.mem_cons.mp mem with now | earlier
          · exact absurd now same
          · exact inv.spent key earlier row held
      · by_cases same : key = target
        · rw [same]
          exact List.mem_cons_self
        · simp only [Map.set_other _ _ same] at held
          exact List.mem_cons_of_mem _ (inv.performed key row held consumed)
  | cancel target =>
    cases found : s.rows target with
    | none => simp [Allowed, found] at allowed
    | some old =>
      simp only [Allowed, found] at allowed
      simp only [apply, found]
      refine ⟨fun key row held => ?_, inv.effectsIssued, inv.once, fun key mem row held => ?_,
        fun key row held consumed => ?_⟩
      · by_cases same : key = target
        · rw [same]
          exact inv.rowsIssued target old found
        · simp only [Map.set_other _ _ same] at held
          exact inv.rowsIssued key row held
      · by_cases same : key = target
        · have := inv.spent target (same ▸ mem) old found
          rw [allowed] at this
          contradiction
        · simp only [Map.set_other _ _ same] at held
          exact inv.spent key mem row held
      · by_cases same : key = target
        · simp only [same, Map.set_same, Option.some.injEq] at held
          rw [← held] at consumed
          contradiction
        · simp only [Map.set_other _ _ same] at held
          exact inv.performed key row held consumed
  | prune target clock =>
    refine ⟨fun key row held => ?_, inv.effectsIssued, inv.once, fun key mem row held => ?_,
      fun key row held consumed => ?_⟩
    · by_cases same : key = target
      · simp [apply, same] at held
      · simp only [apply, Map.erase_other _ same] at held
        exact inv.rowsIssued key row held
    · by_cases same : key = target
      · simp [apply, same] at held
      · simp only [apply, Map.erase_other _ same] at held
        exact inv.spent key mem row held
    · by_cases same : key = target
      · simp [apply, same] at held
      · simp only [apply, Map.erase_other _ same] at held
        exact inv.performed key row held consumed

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv s) (run : Star (Step tm) s t) : Inv t :=
  Star.invariant (inv := Inv) (step := Step tm) (fun _ _ held step => Inv.step held step) run inv

/-- No artifact's effect is performed twice, whatever replicas do and in
whatever order. -/
theorem consumed_at_most_once {s : State} (run : Star (Step tm) State.initial s) :
    s.effects.Nodup :=
  (Inv.initial.reach run).once

/-- A consumption is of a pending row, by the presenter it is bound to,
before its expiry on the consuming replica's clock. -/
theorem consume_before_expiry {s : State} {key binding clock : Nat}
    (allowed : Allowed tm s (.consume key binding clock)) :
    ∃ row, s.rows key = some row ∧ row.status = .pending ∧ row.binding = binding ∧
      clock < row.expires := by
  cases found : s.rows key with
  | none => simp [Allowed, found] at allowed
  | some row => exact ⟨row, rfl, by simpa [Allowed, found] using allowed⟩

/-- An artifact whose effect was performed is never consumed again. -/
theorem spent_refused {s : State} (inv : Inv s) {key : Nat} (used : key ∈ s.effects)
    (binding clock : Nat) : ¬ Allowed tm s (.consume key binding clock) := by
  intro allowed
  obtain ⟨row, found, pending, _⟩ := consume_before_expiry allowed
  have := inv.spent key used row found
  rw [pending] at this
  contradiction

/-- A row is marked consumed exactly when its effect was performed: there is
no consumed artifact without its membership, session, or sign-in, and no
effect without a consumed artifact. -/
theorem consumed_iff_effect {s : State} (inv : Inv s) {key : Nat} {row : Artifact}
    (found : s.rows key = some row) : row.status = .consumed ↔ key ∈ s.effects :=
  ⟨inv.performed key row found, fun used => inv.spent key used row found⟩

/-- A key that was issued and has no row never has one again. -/
theorem absent_stays_absent {s t : State} (run : Star (Step tm) s t) {key : Nat}
    (issued : key ≤ s.issued) (absent : s.rows key = none) :
    key ≤ t.issued ∧ t.rows key = none := by
  induction run with
  | refl => exact ⟨issued, absent⟩
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    obtain ⟨bound, gone⟩ := ih
    cases e with
    | issue kind binding clock =>
      refine ⟨Nat.le_succ_of_le bound, ?_⟩
      have other : key ≠ _ + 1 := Nat.ne_of_lt (Nat.lt_succ_of_le bound)
      simp only [apply, Map.set_other _ _ other]
      exact gone
    | consume target binding clock =>
      simp only [apply]
      split
      · next row found =>
        refine ⟨bound, ?_⟩
        have other : key ≠ target := fun same => by rw [same, found] at gone; contradiction
        simp only [Map.set_other _ _ other]
        exact gone
      · exact ⟨bound, gone⟩
    | cancel target =>
      simp only [apply]
      split
      · next row found =>
        refine ⟨bound, ?_⟩
        have other : key ≠ target := fun same => by rw [same, found] at gone; contradiction
        simp only [Map.set_other _ _ other]
        exact gone
      · exact ⟨bound, gone⟩
    | prune target clock =>
      refine ⟨bound, ?_⟩
      by_cases same : key = target
      · simp [apply, same]
      · simp only [apply, Map.erase_other _ same]
        exact gone

/-- A pruned row is not pending, or it is expired on every clock within the
skew bound of the pruning replica's: no replica could still consume it. -/
theorem prune_only_dead {s : State} {key clock : Nat} (allowed : Allowed tm s (.prune key clock)) :
    ∃ row, s.rows key = some row ∧
      (row.status ≠ .pending ∨ ∀ other, clock ≤ other + tm.skew → ¬ other < row.expires) := by
  cases found : s.rows key with
  | none => simp [Allowed, found] at allowed
  | some row =>
    simp only [Allowed, found] at allowed
    refine ⟨row, rfl, allowed.imp id fun passed other near => ?_⟩
    have := Timing.dead_everywhere passed near
    omega

/-- Every row can be pruned: some clock reading is past its expiry by more
than the skew bound. -/
theorem artifact_can_be_removed {s : State} {key : Nat} {row : Artifact}
    (found : s.rows key = some row) : CanReach (Step tm) (fun t => t.rows key = none) s :=
  .after ⟨.prune key (row.expires + tm.skew + 1), by simp [Allowed, found], rfl⟩
    (.now (by simp [apply]))

/-- Under the standard lifetimes, an artifact issued by one replica can be
consumed by a replica whose clock is ahead by the whole skew bound. -/
theorem issued_usable (s : State) (kind : Kind) (binding clock : Nat) :
    Allowed Timing.standard (apply Timing.standard s (.issue kind binding clock))
      (.consume (s.issued + 1) binding (clock + Timing.standard.skew)) := by
  have margin : Timing.standard.skew < kind.lifetime Timing.standard := by
    cases kind <;> decide
  simp only [Allowed, apply, Map.set_same]
  exact ⟨trivial, trivial, by omega⟩

/-- The first half of a two-step consumption: the row is marked consumed and
the effect has not been performed. -/
def markConsumed (s : State) (key : Nat) : State :=
  match s.rows key with
  | some row => { s with rows := s.rows.set key { row with status := .consumed } }
  | none => s

/-- An invitation has been issued to mailbox 9 at time 0. Its key is 1. -/
def invited : State := apply Timing.standard State.initial (.issue .invitation 9 0)

/-- If acceptance marks the invitation consumed in one transaction and
creates the membership in another, a process that stops between them leaves
the invitation spent with no membership, and the invitee cannot retry. -/
theorem split_consumption_strands :
    (markConsumed invited 1).effects = [] ∧
      ¬ Allowed Timing.standard (markConsumed invited 1) (.consume 1 9 1) ∧
      Allowed Timing.standard invited (.consume 1 9 1) ∧
      (apply Timing.standard invited (.consume 1 9 1)).effects = [1] := by
  decide

end Hub.Iam.Artifacts

/-! ## Nonces -/

namespace Hub.Iam.Nonce

/-- The nonce table and the record of accepted requests. A signed request is
identified by its nonce and its expiry, both of which are under the
signature. -/
structure State where
  /-- The reference time: the reading of the slowest replica's clock. Every
  replica's clock reads between `now` and `now + skew`. -/
  now : Nat
  /-- The remembered nonces with their expiries. -/
  rows : List (Nat × Nat)
  /-- Every request accepted so far, newest first. -/
  accepted : List (Nat × Nat)
  deriving Repr

/-- The state with no nonces. -/
def State.initial : State := { now := 0, rows := [], accepted := [] }

/-- One step. -/
inductive Event where
  /-- A replica accepts a signed request, by its own clock. -/
  | accept (nonce expires : Nat) (clock : Nat)
  /-- A replica deletes the rows expired by more than the skew bound on its
  own clock. -/
  | prune (clock : Nat)
  /-- Time passes. -/
  | tick (elapsed : Nat)
  deriving DecidableEq, Repr

/-- A clock reading some replica can have: no earlier than the slowest clock
and no more than the skew bound ahead of it. -/
def Reading (tm : Timing) (s : State) (clock : Nat) : Prop :=
  s.now ≤ clock ∧ clock ≤ s.now + tm.skew

/-- Whether a reading is within the bound can be computed. -/
instance (tm : Timing) (s : State) (clock : Nat) : Decidable (Reading tm s clock) := by
  unfold Reading; infer_instance

/-- When a step may happen. The absence of a row for the nonce is backed by
the unique key on the nonce: the accepting statement is an insert that
changes one row or none. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .accept nonce expires clock =>
    Reading tm s clock ∧ clock < expires ∧ expires ≤ clock + tm.nonceWindow ∧
      ∀ row ∈ s.rows, row.1 ≠ nonce
  | .prune clock => Reading tm s clock
  | .tick _ => True

/-- Whether a row is expired by more than the skew bound on a clock. -/
def forgettable (tm : Timing) (clock : Nat) (row : Nat × Nat) : Bool :=
  decide (row.2 + tm.skew < clock)

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .accept nonce expires _ =>
    { s with rows := (nonce, expires) :: s.rows, accepted := (nonce, expires) :: s.accepted }
  | .prune clock => { s with rows := s.rows.filter fun row => !forgettable tm clock row }
  | .tick elapsed => { s with now := s.now + elapsed }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- The clock reading is outside the assumed skew bound. This is not a
  refusal by the Hub: the run is outside what the model covers. -/
  | clockOutOfBounds
  /-- The request has expired by this replica's clock. -/
  | expired
  /-- The request's expiry is further ahead than the nonce window. -/
  | tooFarAhead
  /-- The nonce is remembered: the request is a replay. -/
  | replayed
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> simp only [Allowed, Reading] <;> infer_instance

/-- The reason reported when a step is refused. -/
def reason (tm : Timing) (s : State) : Event → Refusal
  | .accept _ expires clock =>
    firstFailure .replayed
      [(decide (s.now ≤ clock ∧ clock ≤ s.now + tm.skew), .clockOutOfBounds),
       (decide (clock < expires), .expired),
       (decide (expires ≤ clock + tm.nonceWindow), .tooFarAhead)]
  | .prune _ => .clockOutOfBounds
  | .tick _ => .clockOutOfBounds

/-- Decides a step, naming a reason when it refuses. -/
def check (tm : Timing) (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason tm s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {tm : Timing} {s : State} {e : Event} :
    check tm s e = .ok () ↔ Allowed tm s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (tm : Timing) (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay (check tm) (apply tm) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (tm : Timing) (s : State) (events : List Event) :
    Star (Step tm) s (run tm s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

variable {tm : Timing}

/-- What every reachable state satisfies. -/
structure Inv (tm : Timing) (s : State) : Prop where
  /-- No request was accepted twice. -/
  once : s.accepted.Nodup
  /-- Every accepted request is still remembered, or has expired on every
  replica's clock. -/
  remembered : ∀ request ∈ s.accepted, request ∈ s.rows ∨ request.2 ≤ s.now
  /-- No remembered nonce expires further ahead than the skew bound plus the
  nonce window. -/
  bounded : ∀ row ∈ s.rows, row.2 ≤ s.now + tm.skew + tm.nonceWindow

/-- The empty state satisfies the invariant. -/
theorem Inv.initial : Inv tm State.initial :=
  ⟨by simp [State.initial], by simp [State.initial], by simp [State.initial]⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv tm s) (step : Step tm s t) : Inv tm t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | accept nonce expires clock =>
    obtain ⟨⟨slow, fast⟩, unexpired, near, unseen⟩ := allowed
    refine ⟨List.nodup_cons.mpr ⟨fun again => ?_, inv.once⟩, fun request mem => ?_,
      fun row mem => ?_⟩
    · rcases inv.remembered _ again with held | passed
      · exact unseen _ held rfl
      · simp only at passed
        omega
    · rcases List.mem_cons.mp mem with rfl | earlier
      · exact .inl List.mem_cons_self
      · exact (inv.remembered request earlier).imp (List.mem_cons_of_mem _) id
    · rcases List.mem_cons.mp mem with rfl | earlier
      · simp only [apply]
        omega
      · exact inv.bounded row earlier
  | prune clock =>
    obtain ⟨slow, fast⟩ := allowed
    refine ⟨inv.once, fun request mem => ?_, fun row mem => inv.bounded row (List.mem_filter.mp mem).1⟩
    rcases inv.remembered request mem with held | passed
    · by_cases old : request.2 + tm.skew < clock
      · exact .inr (by simp only [apply]; omega)
      · exact .inl (List.mem_filter.mpr ⟨held, by simp [forgettable, old]⟩)
    · exact .inr passed
  | tick elapsed =>
    refine ⟨inv.once, fun request mem => ?_, fun row mem => ?_⟩
    · exact (inv.remembered request mem).imp id fun passed => Nat.le_add_right_of_le passed
    · have := inv.bounded row mem
      simp only [apply]
      omega

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv tm s) (run : Star (Step tm) s t) : Inv tm t :=
  Star.invariant (inv := Inv tm) (step := Step tm) (fun _ _ held step => Inv.step held step) run inv

/-- No signed request is accepted twice, by any replica, in any order, with
pruning running at any time, provided replica clocks stay within the skew
bound of each other. -/
theorem accepted_once {s : State} (run : Star (Step tm) State.initial s) : s.accepted.Nodup :=
  (Inv.initial.reach run).once

/-- An accepted request is refused whenever it is presented again. -/
theorem replay_refused {s : State} (inv : Inv tm s) {nonce expires : Nat}
    (was : (nonce, expires) ∈ s.accepted) (clock : Nat) :
    ¬ Allowed tm s (.accept nonce expires clock) := by
  intro ⟨⟨slow, _⟩, unexpired, _, unseen⟩
  rcases inv.remembered _ was with held | passed
  · exact unseen _ held rfl
  · simp only at passed
    omega

/-- The nonce table is bounded in time: no row expires further ahead than the
skew bound plus the nonce window. -/
theorem rows_bounded {s : State} (run : Star (Step tm) State.initial s) :
    ∀ row ∈ s.rows, row.2 ≤ s.now + tm.skew + tm.nonceWindow :=
  (Inv.initial.reach run).bounded

/-- Every remembered nonce can be forgotten: after enough time, one prune
empties the table. -/
theorem can_forget_all {s : State} (inv : Inv tm s) :
    CanReach (Step tm) (fun t => t.rows = []) s := by
  refine .after ⟨.tick (2 * tm.skew + tm.nonceWindow + 1), trivial, rfl⟩ ?_
  refine .after ⟨.prune (s.now + (2 * tm.skew + tm.nonceWindow + 1)),
    ⟨Nat.le_refl _, Nat.le_add_right _ _⟩, rfl⟩ (.now ?_)
  simp only [apply, List.filter_eq_nil_iff, forgettable, Bool.not_eq_true', decide_eq_false_iff_not,
    Decidable.not_not]
  intro row mem
  have := inv.bounded row mem
  omega

/-- The pruning rule that deletes a row as soon as it is expired on the
pruning replica's own clock. -/
def eagerPrune (s : State) (clock : Nat) : State :=
  { s with rows := s.rows.filter fun row => !decide (row.2 ≤ clock) }

/-- The slowest clock reads 100. A replica reading 100 has accepted the
request with nonce 1 that expires at 120. -/
def accepted : State :=
  apply Timing.standard { now := 100, rows := [], accepted := [] } (.accept 1 120 100)

/-- A replica whose clock reads 125, within the 30-second bound, deletes the
row eagerly because 120 has passed for it. The replica reading 100 then
accepts the same request a second time. Under the specified rule the row is
kept, because 120 is not yet 30 seconds in the past at 125, and the replay is
refused. -/
theorem eager_prune_admits_replay :
    Reading Timing.standard accepted 125 ∧
      Allowed Timing.standard (eagerPrune accepted 125) (.accept 1 120 100) ∧
      (1, 120) ∈ (eagerPrune accepted 125).accepted ∧
      ¬ Allowed Timing.standard (apply Timing.standard accepted (.prune 125)) (.accept 1 120 100) := by
  decide

end Hub.Iam.Nonce
