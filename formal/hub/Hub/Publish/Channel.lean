import Hub.Sql.Guard
import Hub.Publish.Run

/-!
# Channels and rollback floors

A channel (`stable`, `beta`) names the release its consumers should run: the
channel's **frontier**. Consumers never move to an older release than one they
accepted, so a registry cannot undo a rollout by pointing a channel back; it
fixes forward. The Hub keeps the same rule for what it serves: per channel it
stores a **rollback floor**, and it never serves a frontier below it.

Releases are written as natural numbers that stand for their position in
SemVer precedence (`Hub.Retention.Semver`): a larger number is a later
release.

## Rows

* `channels`: one row per channel, with the frontier (null when the channel
  is not currently listed by the registry) and a `resource_version`.
* `channel_floors`: the floor of the channel. The model keeps it on the same
  row, which is the point of the design below.

## One linearization point

The channel row has **one** transition that moves the frontier, `advance`,
and both producers of channel state go through it:

* the indexer, projecting the channel state it read from signed registry
  content, and
* the release chain, applying a channel advance from its ledger.

`advance` is a compare-and-swap on the row's `resource_version`. In the same
statement it requires the target to be at or above the floor and to be a
release the verified index attests for this channel, and it sets the floor to
the target. There is no second write path, so there is no interleaving of the
two producers in which one of them checks the floor and the other moves the
frontier.

`deactivate` clears the frontier when the registry no longer lists the
channel. It keeps the floor, so a channel that is removed and listed again
cannot come back below where it was.

The floor is never lowered and never deleted while the registry exists: it is
the record that gates the check.

## What backs each guard

`guards` lists every guard. The version and floor checks are predicates on
the channel row the statement updates. "The index attests the target" reads
the `releases` row of the target, which is immutable once indexed.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard is backed.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `frontier_at_floor`: a channel's frontier is never below its floor.
* `frontier_attested`: a channel's frontier is a release the verified index
  attests.
* `floor_monotone`, `floor_never_lowered`: the floor never decreases, over a
  step and over a run.
* `frontier_never_regresses`: over any run, through any deactivation, a
  later frontier is not older than an earlier one.
* `below_floor_refused`, `unattested_refused`: an advance below the floor, or
  to a release the index does not attest, is refused.
* `advance_one_winner`: of two advances that read the same row version, the
  second is refused, whichever producer each came from.
* `can_advance`: an attested release at or above the floor can always be made
  the frontier.
* `unsynchronized_ledger_goes_below_floor`: with a second writer that sets the
  frontier without the floor check, the frontier ends below the floor.
-/

namespace Hub.Publish.Channel

open Hub.Sql

/-- Which producer asked for an advance. Recorded for the audit trail; the
guard does not depend on it. -/
inductive Source where
  /-- The indexer, projecting signed registry content. -/
  | projection
  /-- The release chain, applying a ledger advance. -/
  | ledger
  deriving DecidableEq, Repr

/-- The channel row, its floor, and what the verified index attests. -/
structure State where
  /-- `channels.frontier`; none when the channel is not listed. -/
  frontier : Option Nat
  /-- `channel_floors.floor`; zero before the first advance. -/
  floor : Nat
  /-- `resource_version`. -/
  version : Nat
  /-- The releases the verified index attests for this channel. -/
  attested : List Nat
  deriving DecidableEq, Repr

/-- One step of one actor. -/
inductive Event where
  /-- The index, after verification, attests a release for the channel. -/
  | attest (release : Nat)
  /-- A producer moves the frontier, naming the row version it read. -/
  | advance (source : Source) (expected target : Nat)
  /-- The registry no longer lists the channel. -/
  | deactivate (expected : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .attest _ => True
  | .advance _ expected target =>
    s.version = expected ∧ target ∈ s.attested ∧ s.floor ≤ target
  | .deactivate expected => s.version = expected

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. An advance sets the frontier and the floor together. -/
def apply (s : State) : Event → State
  | .attest r => { s with attested := r :: s.attested }
  | .advance _ _ target =>
    { s with frontier := some target, floor := target, version := s.version + 1 }
  | .deactivate _ => { s with frontier := none, version := s.version + 1 }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- A channel that was never advanced. -/
def State.initial : State := { frontier := none, floor := 0, version := 0, attested := [] }

/-- Why a step is refused. -/
inductive Refusal where
  /-- The row version named is not the row's: another writer went first. -/
  | staleVersion
  /-- The verified index does not attest the target for this channel. -/
  | notAttested
  /-- The target is older than the rollback floor. -/
  | belowFloor
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .attest _ => .notAttested
  | .advance _ expected target =>
    if s.version ≠ expected then .staleVersion
    else if target ∉ s.attested then .notAttested else .belowFloor
  | .deactivate _ => .staleVersion

/-- Decides whether a step is allowed, and says why not. -/
def check : State → Event → Except Refusal Unit :=
  checkWith Allowed reason

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = .ok () ↔ Allowed s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace : State → List Event → List (Except Refusal Unit) × State :=
  traceWith check apply

/-- Every guard of every transaction on the channel row. -/
def guards : List GuardDecl :=
  [ ⟨"advance", "the row version is the one the producer read", .compareAndSwap,
      "channels.resource_version"⟩,
    ⟨"advance", "the target is at or above the floor", .compareAndSwap,
      "channels.floor, in the row the statement updates"⟩,
    ⟨"advance", "the verified index attests the target", .stableFact,
      "releases(registry_id, semver) is immutable once indexed"⟩,
    ⟨"deactivate", "the row version is the one the producer read", .compareAndSwap,
      "channels.resource_version"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- A listed channel's frontier is its floor: the floor is the newest
  release ever accepted. -/
  frontier_floor : ∀ f, s.frontier = some f → f = s.floor
  /-- A listed channel's frontier is attested by the verified index. -/
  frontier_signed : ∀ f, s.frontier = some f → f ∈ s.attested

/-- A channel that was never advanced satisfies the invariant. -/
theorem Inv.initial : Inv State.initial := by
  constructor <;> simp [State.initial]

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨i1, i2⟩ := inv
  cases e <;> simp only [Allowed] at allowed <;> constructor <;> simp only [apply] <;> grind

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star Step s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## Safety -/

/-- A channel's frontier is never below its rollback floor. -/
theorem frontier_at_floor {s : State} (inv : Inv s) {f : Nat} (listed : s.frontier = some f) :
    s.floor ≤ f :=
  Nat.le_of_eq (inv.frontier_floor f listed).symm

/-- A channel's frontier is a release the verified index attests: every
discovery change is justified by signed registry content. -/
theorem frontier_attested {s : State} (inv : Inv s) {f : Nat} (listed : s.frontier = some f) :
    f ∈ s.attested :=
  inv.frontier_signed f listed

/-- The floor never decreases in a step. -/
theorem floor_monotone {s t : State} (step : Step s t) : s.floor ≤ t.floor := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply] <;> grind

/-- The floor never decreases over a run. -/
theorem floor_never_lowered {s t : State} (run : Star Step s t) : s.floor ≤ t.floor := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih => exact Nat.le_trans ih (floor_monotone step)

/-- Over any run, whatever the interleaving of the indexer and the release
chain and through any deactivation, a later frontier is not older than an
earlier one. -/
theorem frontier_never_regresses {s t : State} (run : Star Step s t) (inv : Inv s) {a b : Nat}
    (before : s.frontier = some a) (after : t.frontier = some b) : a ≤ b := by
  have := inv.frontier_floor a before
  have := (inv.reach run).frontier_floor b after
  have := floor_never_lowered run
  omega

/-- An advance to a release older than the floor is refused. -/
theorem below_floor_refused {s : State} {target : Nat} (older : target < s.floor)
    (source : Source) (expected : Nat) : ¬ Allowed s (.advance source expected target) := by
  simp only [Allowed]
  omega

/-- An advance to a release the verified index does not attest is refused. -/
theorem unattested_refused {s : State} {target : Nat} (unsigned : target ∉ s.attested)
    (source : Source) (expected : Nat) : ¬ Allowed s (.advance source expected target) := by
  simp only [Allowed]
  grind

/-- Of two advances that read the same row version, the second is refused,
whichever producer each came from. -/
theorem advance_one_winner {s : State} {a b : Source} {expected target : Nat}
    (first : Allowed s (.advance a expected target)) (other : Nat) :
    ¬ Allowed (apply s (.advance a expected target)) (.advance b expected other) := by
  simp only [Allowed, apply] at *
  omega

/-- An attested release at or above the floor can always be made the
frontier. -/
theorem can_advance {s : State} {target : Nat} (signed : target ∈ s.attested)
    (above : s.floor ≤ target) : CanReach Step (fun t => t.frontier = some target) s :=
  .after ⟨.advance .projection s.version target, ⟨rfl, signed, above⟩, rfl⟩ (.now rfl)

/-! ## Why there is one writer -/

/-- The events of a design with two unsynchronized writers: the sound
transitions, and a ledger advance that sets the frontier with no floor
check. -/
inductive LooseEvent where
  /-- A transition of the specified design. -/
  | sound (event : Event)
  /-- The release chain sets the frontier directly from its ledger. -/
  | ledgerWrite (target : Nat)
  deriving DecidableEq, Repr

/-- The guard of the two-writer design. The ledger write needs evidence that
the release exists and nothing else. -/
def AllowedLoose (s : State) : LooseEvent → Prop
  | .sound e => Allowed s e
  | .ledgerWrite target => target ∈ s.attested

/-- The two-writer guard is decided by evaluating it. -/
instance (s : State) (e : LooseEvent) : Decidable (AllowedLoose s e) := by
  cases e <;> unfold AllowedLoose <;> infer_instance

/-- The effect of the two-writer design. The ledger write touches only the
frontier. -/
def applyLoose (s : State) : LooseEvent → State
  | .sound e => apply s e
  | .ledgerWrite target => { s with frontier := some target }

/-- One step of the two-writer design. -/
def StepLoose (s t : State) : Prop :=
  ∃ e, AllowedLoose s e ∧ t = applyLoose s e

/-- The indexer projects release 5 from signed content. The release chain
then applies a ledger advance to the older release 3. -/
def looseSchedule : List LooseEvent :=
  [ .sound (.attest 3), .sound (.attest 5), .sound (.advance .projection 0 5), .ledgerWrite 3 ]

/-- With a second writer that sets the frontier without the floor check, the
channel serves release 3 while its floor is release 5: a rollback. -/
theorem unsynchronized_ledger_goes_below_floor :
    ∃ s, Star StepLoose State.initial s ∧ s.frontier = some 3 ∧ s.floor = 5 :=
  ⟨run applyLoose State.initial looseSchedule, star_run (allowed := AllowedLoose) (by decide),
    by decide, by decide⟩

end Hub.Publish.Channel
