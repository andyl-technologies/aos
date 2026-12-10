import Hub.Relation

/-!
# Fair runs and eventual exits

`Hub.Relation` states exits as `CanReach`: some run reaches the goal. That
rules out the stuck state and promises no schedule. This module is the theory
that turns such an exit into an *eventually* statement: on every run in which
the actors that are supposed to keep working do keep working, the goal is
reached.

## Vocabulary

* A `Run` of a step relation is an infinite sequence of states in which each
  state follows from the one before by a step, or is the same state (a
  *stutter*: an instant at which nothing in this machine moved). Stutters are
  allowed so that a machine that has nothing left to do still has runs, and so
  that a run of a composed system projects to a run of each part.
* An *action* is a relation between states: one actor's kind of step ("the
  scheduler claims a due job", "the guard settles the pending intent", "time
  passes"). `Enabled action s` says the action can be taken in `s`.
* `WeaklyFair run action` is the scheduling assumption: the action is not
  enabled forever without being taken. Equivalently, from every position there
  is a later position at which the action is either disabled or taken. It is
  the weakest useful fairness: it says a process that is continuously able to
  act does act, and it says nothing about an action that keeps being disabled
  and re-enabled.
* `Eventually run goal n` says some position at or after `n` satisfies
  `goal`.

## The rule

`Ranking` is the record of obligations a protocol proves once to obtain an
eventual exit. It names an invariant, a well-founded measure of how far a
state is from the goal, and, for every state that has not reached the goal,
one *helpful* fair action. The obligations are:

* `preserved`: the invariant is kept by every step;
* `enabled`: in a state short of the goal the helpful action can be taken;
* `progress`: taking the helpful action reaches the goal or lowers the
  measure;
* `stable`: any other step reaches the goal, lowers the measure, or leaves
  both the measure and the choice of helpful action unchanged.

`Ranking.eventually` is the rule: on every run whose fair actions are all
weakly fair, a position that satisfies the invariant is followed by a position
that satisfies the goal. The argument is the standard one. Suppose the goal is
never reached. The measure cannot fall forever, so from some position it is
constant; by `stable` the helpful action is then the same action at every
later position, and by `enabled` it is enabled at every later position;
fairness says it is eventually taken; `progress` says that lowers the measure
or reaches the goal, a contradiction.

`Ranking.canReach` derives the older kind of exit from the same record: when
every fair action is a step of the system, the goal is reachable, so a
`Ranking` is never vacuous for want of a run.

## How a protocol uses it

1. Pick the fair actions: one constructor of an index type per actor whose
   continued operation the exit needs (a scheduler, the workers, the guard's
   own loop, the passage of time), and a function from the index to the
   relation.
2. Pick the measure. For a protocol with a deadline the measure includes the
   time remaining on the clock of the actor that will act, and the helpful
   action before the deadline is the passage of time.
3. Prove the four obligations and apply `Ranking.eventually`. Use
   `Ranking.nat` when the measure is a natural number.

When the goal ends the record's life (it may then be pruned and its identity
reused), the invariant cannot be kept past the goal. Use `Pursuit` instead:
its three obligations ask for the invariant only until the goal, and its
helpful action is a function of the measure. `pairLt` is the measure order
for a retry counter with a deadline inside each retry.

Steps that are not fair actions (crashes, competing actors, late arrivals) are
covered by `stable`: they may happen at any time and any number of times, and
the exit holds anyway. A step that can raise the measure (a heartbeat that
extends a deadline) is an obstacle to the exit; the protocol then either
makes the actor that takes it a fair actor whose own action ends the wait, or
excludes it by the invariant.

## Theorems

* `Run.reaches`, `Run.reaches_le`, `Run.invariant`: every later position of a
  run is reachable from every earlier one, so an invariant that holds at one
  position holds at every later one.
* `Run.fromState`: a state with nothing forced to happen has a run, the one
  that stutters forever.
* `weaklyFair_of_disabled`: an action that is disabled from some position on
  is weakly fair.
* `Eventually.now`, `Eventually.later`, `Eventually.canReach`: a goal that
  holds at a position is eventual there; a goal eventual from a later position
  is eventual from an earlier one; an eventual goal is reachable.
* `Ranking.eventually`: the leads-to rule for weakly fair runs.
* `Ranking.canReach`: the same obligations give the reachability exit.
* `Ranking.nat`: the rule's record for a measure in the natural numbers.
* `Pursuit.eventually`, `Pursuit.canReach`: the same rule and exit for an
  invariant that is kept only until the goal is reached, with the helpful
  action chosen from the measure.
* `pairLt_wellFounded`: pairs of natural numbers compared first component
  first have no infinite descent.
-/

namespace Hub.Fair

variable {σ : Type} {step : σ → σ → Prop}

/-! ## Runs -/

/-- An infinite run of a step relation: each state follows from the one before
by a step, or is unchanged. -/
structure Run (step : σ → σ → Prop) where
  /-- The state at each position. -/
  state : Nat → σ
  /-- Each position is followed by a step of the system or by a stutter. -/
  next : ∀ n, step (state n) (state (n + 1)) ∨ state (n + 1) = state n

/-- A later position of a run is reachable from an earlier one. -/
theorem Run.reaches (r : Run step) (n : Nat) : ∀ k, Star step (r.state n) (r.state (n + k))
  | 0 => .refl _
  | k + 1 => by
    have earlier := Run.reaches r n k
    cases r.next (n + k) with
    | inl moved => exact .tail earlier moved
    | inr same =>
      have position : n + (k + 1) = n + k + 1 := rfl
      rw [position, same]
      exact earlier

/-- A position of a run is reachable from every position at or before it. -/
theorem Run.reaches_le (r : Run step) {n m : Nat} (le : n ≤ m) :
    Star step (r.state n) (r.state m) := by
  have reach := r.reaches n (m - n)
  rwa [Nat.add_sub_cancel' le] at reach

/-- An invariant that holds at one position of a run holds at every later
position. -/
theorem Run.invariant (r : Run step) {inv : σ → Prop}
    (preserve : ∀ s t, inv s → step s t → inv t) {n m : Nat} (le : n ≤ m)
    (holds : inv (r.state n)) : inv (r.state m) :=
  Star.invariant preserve (r.reaches_le le) holds

/-- The run that stays in one state forever. -/
def Run.fromState (step : σ → σ → Prop) (s : σ) : Run step :=
  { state := fun _ => s, next := fun _ => .inr rfl }

/-! ## Fairness -/

/-- An action can be taken in a state. -/
def Enabled (action : σ → σ → Prop) (s : σ) : Prop :=
  ∃ t, action s t

/-- Weak fairness of an action on a run: from every position there is a later
position at which the action is disabled or is taken. An action that stays
enabled is therefore eventually taken. -/
def WeaklyFair (r : Run step) (action : σ → σ → Prop) : Prop :=
  ∀ n, ∃ m, n ≤ m ∧ (¬ Enabled action (r.state m) ∨ action (r.state m) (r.state (m + 1)))

/-- An action that is disabled at every position from some point on is weakly
fair: fairness asks nothing of an actor that cannot act. -/
theorem weaklyFair_of_disabled (r : Run step) (action : σ → σ → Prop) (from_ : Nat)
    (disabled : ∀ m, from_ ≤ m → ¬ Enabled action (r.state m)) : WeaklyFair r action :=
  fun n => ⟨max n from_, Nat.le_max_left _ _, .inl (disabled _ (Nat.le_max_right _ _))⟩

/-- Some position at or after `n` satisfies the goal. -/
def Eventually (r : Run step) (goal : σ → Prop) (n : Nat) : Prop :=
  ∃ m, n ≤ m ∧ goal (r.state m)

/-- A goal that holds at a position is eventual there. -/
theorem Eventually.now {r : Run step} {goal : σ → Prop} {n : Nat} (holds : goal (r.state n)) :
    Eventually r goal n :=
  ⟨n, Nat.le_refl n, holds⟩

/-- A goal eventual from a later position is eventual from an earlier one. -/
theorem Eventually.later {r : Run step} {goal : σ → Prop} {n m : Nat} (le : n ≤ m)
    (eventual : Eventually r goal m) : Eventually r goal n :=
  let ⟨k, after, holds⟩ := eventual
  ⟨k, Nat.le_trans le after, holds⟩

/-- A goal that is eventual on a run is reachable from the position it is
eventual from. -/
theorem Eventually.canReach {r : Run step} {goal : σ → Prop} {n : Nat}
    (eventual : Eventually r goal n) : CanReach step goal (r.state n) :=
  let ⟨_, le, holds⟩ := eventual
  ⟨_, r.reaches_le le, holds⟩

/-! ## The leads-to rule -/

/-- The obligations that turn a reachability exit into an eventual one.

`ι` indexes the fair actions and `fair` gives each one's relation; `goal` is
where the protocol is to arrive; `inv` is an invariant that the argument may
assume; `lt` orders the measure's values. -/
structure Ranking (step : σ → σ → Prop) {ι : Type} (fair : ι → σ → σ → Prop)
    (goal inv : σ → Prop) {μ : Type} (lt : μ → μ → Prop) where
  /-- The measure has no infinite descent. -/
  wellFounded : WellFounded lt
  /-- How far a state is from the goal. -/
  rank : σ → μ
  /-- The fair action whose turn it is in a state short of the goal. -/
  helpful : σ → ι
  /-- Every step keeps the invariant. -/
  preserved : ∀ s t, inv s → step s t → inv t
  /-- In a state short of the goal the helpful action can be taken. -/
  enabled : ∀ s, inv s → ¬ goal s → Enabled (fair (helpful s)) s
  /-- Taking the helpful action reaches the goal or lowers the measure. -/
  progress : ∀ s t, inv s → ¬ goal s → fair (helpful s) s t → goal t ∨ lt (rank t) (rank s)
  /-- Any step from a state short of the goal reaches the goal, lowers the
  measure, or leaves the measure and the helpful action as they were. -/
  stable : ∀ s t, inv s → ¬ goal s → step s t →
    goal t ∨ lt (rank t) (rank s) ∨ (rank t = rank s ∧ helpful t = helpful s)

/-! ### The argument

The rule is proved once, for obligations stated as plain hypotheses in their
weakest form: the invariant need only be kept until the goal is reached. Both
records below are instances. -/

section Core

variable {ι μ : Type} {fair : ι → σ → σ → Prop} {goal inv : σ → Prop} {lt : μ → μ → Prop}
  {rank : σ → μ} {helpful : σ → ι}

/-- On a run that never reaches the goal after position `n`, the invariant
holds at every later position. -/
private theorem kept (r : Run step)
    (keep : ∀ s t, inv s → ¬ goal s → step s t → goal t ∨ inv t) {n : Nat}
    (holds : inv (r.state n)) (never : ∀ m, n ≤ m → ¬ goal (r.state m)) :
    ∀ k, inv (r.state (n + k))
  | 0 => holds
  | k + 1 => by
    have before := kept r keep holds never k
    have position : n + (k + 1) = n + k + 1 := rfl
    rw [position]
    cases r.next (n + k) with
    | inr same => rw [same]; exact before
    | inl moved =>
      cases keep _ _ before (never _ (Nat.le_add_right n k)) moved with
      | inl arrived => exact absurd arrived (never _ (by omega))
      | inr still => exact still

/-- On a run that never reaches the goal and never lowers the measure after
position `n`, every later position has the measure and the helpful action of
position `n`. -/
private theorem frozen (r : Run step)
    (keep : ∀ s t, inv s → ¬ goal s → step s t → goal t ∨ inv t)
    (stable : ∀ s t, inv s → ¬ goal s → step s t →
      goal t ∨ lt (rank t) (rank s) ∨ (rank t = rank s ∧ helpful t = helpful s))
    {n : Nat} (holds : inv (r.state n)) (never : ∀ m, n ≤ m → ¬ goal (r.state m))
    (level : ∀ m, n ≤ m → ¬ lt (rank (r.state m)) (rank (r.state n))) :
    ∀ k, rank (r.state (n + k)) = rank (r.state n) ∧
      helpful (r.state (n + k)) = helpful (r.state n)
  | 0 => ⟨rfl, rfl⟩
  | k + 1 => by
    have ⟨sameRank, sameHelpful⟩ := frozen r keep stable holds never level k
    have position : n + (k + 1) = n + k + 1 := rfl
    rw [position]
    cases r.next (n + k) with
    | inr same => rw [same]; exact ⟨sameRank, sameHelpful⟩
    | inl moved =>
      have here := kept r keep holds never k
      cases stable _ _ here (never _ (Nat.le_add_right n k)) moved with
      | inl arrived => exact absurd arrived (never _ (by omega))
      | inr rest =>
        cases rest with
        | inl lower =>
          rw [sameRank] at lower
          exact absurd lower (level _ (by omega))
        | inr same => exact ⟨same.1.trans sameRank, same.2.trans sameHelpful⟩

/-- The leads-to argument over plain hypotheses. -/
private theorem core (wellFounded : WellFounded lt) (r : Run step)
    (keep : ∀ s t, inv s → ¬ goal s → step s t → goal t ∨ inv t)
    (enabled : ∀ s, inv s → ¬ goal s → Enabled (fair (helpful s)) s)
    (progress : ∀ s t, inv s → ¬ goal s → fair (helpful s) s t → goal t ∨ lt (rank t) (rank s))
    (stable : ∀ s t, inv s → ¬ goal s → step s t →
      goal t ∨ lt (rank t) (rank s) ∨ (rank t = rank s ∧ helpful t = helpful s))
    (fairness : ∀ i, WeaklyFair r (fair i)) (n : Nat) (holds : inv (r.state n)) :
    Eventually r goal n := by
  -- Induct on the measure of the position, for every position at once.
  suffices descent : ∀ x n, rank (r.state n) = x → inv (r.state n) → Eventually r goal n from
    descent _ n rfl holds
  intro x
  induction x using wellFounded.induction with
  | _ x smaller =>
    intro n at_ holds
    apply Classical.byContradiction
    intro notEventual
    have never : ∀ m, n ≤ m → ¬ goal (r.state m) :=
      fun m le arrived => notEventual ⟨m, le, arrived⟩
    have invAt : ∀ m, n ≤ m → inv (r.state m) := by
      intro m le
      have := kept r keep holds never (m - n)
      rwa [Nat.add_sub_cancel' le] at this
    -- A later position with a lower measure would reach the goal by induction.
    have level : ∀ m, n ≤ m → ¬ lt (rank (r.state m)) (rank (r.state n)) := by
      intro m le lower
      rw [at_] at lower
      exact notEventual (Eventually.later le (smaller _ lower m rfl (invAt m le)))
    -- So the measure is constant and one action stays helpful and enabled.
    obtain ⟨m, le, turn⟩ := fairness (helpful (r.state n)) n
    have ⟨sameRank, sameHelpful⟩ := frozen r keep stable holds never level (m - n)
    rw [Nat.add_sub_cancel' le] at sameRank sameHelpful
    have here := invAt m le
    cases turn with
    | inl disabled =>
      exact disabled (sameHelpful ▸ enabled _ here (never m le))
    | inr taken =>
      rw [← sameHelpful] at taken
      cases progress _ _ here (never m le) taken with
      | inl arrived => exact never (m + 1) (by omega) arrived
      | inr lower =>
        rw [sameRank] at lower
        exact level (m + 1) (by omega) lower

/-- The reachability argument over plain hypotheses: take the helpful action
until the goal arrives. -/
private theorem coreReach (wellFounded : WellFounded lt)
    (keep : ∀ s t, inv s → ¬ goal s → step s t → goal t ∨ inv t)
    (enabled : ∀ s, inv s → ¬ goal s → Enabled (fair (helpful s)) s)
    (progress : ∀ s t, inv s → ¬ goal s → fair (helpful s) s t → goal t ∨ lt (rank t) (rank s))
    (isStep : ∀ i s t, fair i s t → step s t) (s : σ) (holds : inv s) :
    CanReach step goal s := by
  suffices descent : ∀ x s, rank s = x → inv s → CanReach step goal s from
    descent _ s rfl holds
  intro x
  induction x using wellFounded.induction with
  | _ x smaller =>
    intro s at_ holds
    apply Classical.byCases (p := goal s)
    · exact CanReach.now
    · intro short
      obtain ⟨t, taken⟩ := enabled s holds short
      have moved := isStep _ _ _ taken
      cases progress s t holds short taken with
      | inl arrived => exact .after moved (.now arrived)
      | inr lower =>
        rw [at_] at lower
        cases keep s t holds short moved with
        | inl arrived => exact .after moved (.now arrived)
        | inr still => exact .after moved (smaller _ lower t rfl still)

end Core

namespace Ranking

variable {ι μ : Type} {fair : ι → σ → σ → Prop} {goal inv : σ → Prop} {lt : μ → μ → Prop}

/-- The leads-to rule. On a run on which every fair action is weakly fair, a
position that satisfies the invariant is followed by a position that satisfies
the goal. Steps that are not fair actions may be interleaved in any number
and any order. -/
theorem eventually (R : Ranking step fair goal inv lt) (r : Run step)
    (fairness : ∀ i, WeaklyFair r (fair i)) (n : Nat) (holds : inv (r.state n)) :
    Eventually r goal n :=
  core R.wellFounded r (fun s t i _ st => .inr (R.preserved s t i st)) R.enabled R.progress
    R.stable fairness n holds

/-- The same obligations give the reachability exit: when every fair action is
a step of the system, the goal can be reached from every state that satisfies
the invariant, by taking the helpful action until it arrives. -/
theorem canReach (R : Ranking step fair goal inv lt)
    (isStep : ∀ i s t, fair i s t → step s t) (s : σ) (holds : inv s) :
    CanReach step goal s :=
  coreReach R.wellFounded (fun s t i _ st => .inr (R.preserved s t i st)) R.enabled R.progress
    isStep s holds

/-- The record for a measure in the natural numbers, which is what a protocol
with one deadline or one counter needs. -/
def nat {step : σ → σ → Prop} {fair : ι → σ → σ → Prop} {goal inv : σ → Prop}
    (rank : σ → Nat) (helpful : σ → ι)
    (preserved : ∀ s t, inv s → step s t → inv t)
    (enabled : ∀ s, inv s → ¬ goal s → Enabled (fair (helpful s)) s)
    (progress : ∀ s t, inv s → ¬ goal s → fair (helpful s) s t → goal t ∨ rank t < rank s)
    (stable : ∀ s t, inv s → ¬ goal s → step s t →
      goal t ∨ rank t < rank s ∨ (rank t = rank s ∧ helpful t = helpful s)) :
    Ranking step fair goal inv (fun a b : Nat => a < b) :=
  { wellFounded := Nat.lt_wfRel.wf, rank := rank, helpful := helpful, preserved := preserved,
    enabled := enabled, progress := progress, stable := stable }

end Ranking

/-! ## The rule with the invariant kept only until the goal

Many exits end a record's life: after the goal the record may be pruned and
its identity reused, and nothing that was true of it need stay true. `Pursuit`
is the rule for that case. It differs from `Ranking` in two ways that make it
easier to instantiate. The invariant has to be kept only by steps from states
short of the goal, and such a step may instead reach the goal. And the
helpful action is chosen from the measure alone (`turn`), so a step that
leaves the measure unchanged leaves the choice unchanged without a separate
argument. -/

/-- The obligations for an exit whose invariant holds only until the goal is
reached. -/
structure Pursuit (step : σ → σ → Prop) {ι : Type} (fair : ι → σ → σ → Prop)
    (goal inv : σ → Prop) {μ : Type} (lt : μ → μ → Prop) where
  /-- The measure has no infinite descent. -/
  wellFounded : WellFounded lt
  /-- How far a state is from the goal. -/
  rank : σ → μ
  /-- The fair action whose turn it is at each value of the measure. -/
  turn : μ → ι
  /-- A step from a state short of the goal reaches the goal, or keeps the
  invariant and does not raise the measure. -/
  advance : ∀ s t, inv s → ¬ goal s → step s t →
    goal t ∨ (inv t ∧ (lt (rank t) (rank s) ∨ rank t = rank s))
  /-- In a state short of the goal the action whose turn it is can be taken. -/
  enabled : ∀ s, inv s → ¬ goal s → Enabled (fair (turn (rank s))) s
  /-- Taking that action reaches the goal or lowers the measure. -/
  progress : ∀ s t, inv s → ¬ goal s → fair (turn (rank s)) s t → goal t ∨ lt (rank t) (rank s)

namespace Pursuit

variable {ι μ : Type} {fair : ι → σ → σ → Prop} {goal inv : σ → Prop} {lt : μ → μ → Prop}

/-- The leads-to rule for a pursuit: on a run on which every fair action is
weakly fair, a position that satisfies the invariant is followed by a
position that satisfies the goal. -/
theorem eventually (P : Pursuit step fair goal inv lt) (r : Run step)
    (fairness : ∀ i, WeaklyFair r (fair i)) (n : Nat) (holds : inv (r.state n)) :
    Eventually r goal n :=
  core (rank := P.rank) (helpful := fun s => P.turn (P.rank s)) P.wellFounded r
    (fun s t i short st => (P.advance s t i short st).imp id And.left) P.enabled P.progress
    (fun s t i short st =>
      match P.advance s t i short st with
      | .inl arrived => .inl arrived
      | .inr ⟨_, .inl lower⟩ => .inr (.inl lower)
      | .inr ⟨_, .inr same⟩ => .inr (.inr ⟨same, congrArg P.turn same⟩))
    fairness n holds

/-- The reachability exit from the same obligations, when every fair action
is a step of the system. -/
theorem canReach (P : Pursuit step fair goal inv lt)
    (isStep : ∀ i s t, fair i s t → step s t) (s : σ) (holds : inv s) :
    CanReach step goal s :=
  coreReach (rank := P.rank) (helpful := fun s => P.turn (P.rank s)) P.wellFounded
    (fun s t i short st => (P.advance s t i short st).imp id And.left) P.enabled P.progress
    isStep s holds

end Pursuit

/-- The order on pairs of natural numbers that compares the first components
and, when they are equal, the second. A measure of this shape suits a
protocol with a counter that bounds its retries and a deadline within each
retry. -/
def pairLt (x y : Nat × Nat) : Prop :=
  x.1 < y.1 ∨ (x.1 = y.1 ∧ x.2 < y.2)

/-- The order on pairs has no infinite descent. -/
theorem pairLt_wellFounded : WellFounded pairLt := by
  refine ⟨fun ⟨a, b⟩ => ?_⟩
  induction a using Nat.strongRecOn generalizing b with
  | _ a first =>
    induction b using Nat.strongRecOn with
    | _ b second =>
      refine ⟨_, fun ⟨c, d⟩ lower => ?_⟩
      cases lower with
      | inl less => exact first c less d
      | inr same =>
        obtain ⟨equal, less⟩ := same
        cases equal
        exact second d less

end Hub.Fair
