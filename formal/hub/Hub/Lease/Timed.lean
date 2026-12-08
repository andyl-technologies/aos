import Hub.Fair
import Hub.Lease.Invariant

/-!
# The lease on a time axis: when a crashed holder's lease is taken over

`Hub.Lease.Protocol` lets every step carry any clock reading, which is what
makes its safety theorems independent of clocks. Its exits are therefore
statements of possibility: `reacquirable` says some reading is past the
expiry. This module adds the time axis those exits lack. It runs the same
protocol beside the actors' clocks, so that a step's reading *is* its actor's
clock, and it answers two questions about a lease whose holder has crashed.

* **How long until it can be taken over?** No sooner than the lease's
  lifetime minus the skew bound after the holder's last renewal, and no later
  than the lifetime plus the skew bound (`takeover_not_before`,
  `takeover_by`, and their pure forms `lapsed_not_before`, `lapsed_by`).
  Durations are seconds elapsed since the renewal. Time passes at the same
  rate for every actor (`run_elapsed`), so a duration is the same on every
  clock; only the readings differ, by at most the skew bound (`Within`, kept
  by every step: `step_within`).
* **Is it taken over?** On every run in which time keeps passing and some
  replica keeps trying to acquire, yes (`reacquired_eventually`). Nothing is
  assumed about the other replicas: they may crash, restart, or win the lease
  first, which also ends the wait.

## The system

`Sys` is a lease together with one clock per actor. A `Step` is either a step
of the lease protocol whose reading is its actor's clock (`Timely`), or the
passage of some number of seconds for every actor at once
(`Hub.Clock.Event.elapse`). No step moves one clock alone: drift between
clocks is the skew bound, assumed of the first state and kept by every later
one. A deployment keeps it with time synchronization on every replica.

## The fairness assumptions

`Actor.time` is the passage of time (`Passes`): a positive number of seconds
elapses. `Actor.acquirer` is one replica's acquisition loop (`Tries`): it
presents its own clock reading and a token that was never granted. The
eventual takeover assumes both are weakly fair, and that a fresh token is
always available (`Supply`). A lease that numbers its tokens has one by
construction: `Supply.numbers` for the plain supply, and
`Hub.Lease.counted_fresh` for the next generation number.

An orphaned lease (`Orphaned`: no actor's remembered token is the current
one) stays orphaned until it is acquired, because renewal, write, and release
all compare the token. That is what makes the wait end: nothing can extend
the expiry.

## What an implementer must do

Run the acquisition attempt on a timer in every replica that can do the work,
for as long as the replica runs, and never condition it on believing the
holder dead. Keep the replicas' clocks synchronized within the bound
`Hub.Clock` names. Expect a crashed holder's work to resume between
`ttl - skew` and `ttl + skew` seconds after its last renewal, plus the
acquisition timer's period.

## Theorems

* `lapsed_by`: once the holder's own clock reads its last renewal plus the
  lifetime plus the skew bound, every agreeing clock sees the lease expired.
* `lapsed_not_before`: a clock that sees the lease expired agrees with a
  holder's clock that is within the skew bound of the expiry.
* `standard_window`: for the controller lease the window is 295 to 305
  seconds after the last renewal.
* `step_within`, `run_within`: every step keeps the skew bound.
* `step_elapsed`, `run_elapsed`: in any run, every actor's clock advanced by
  the same number of seconds.
* `takeover_by`: in the timed system, `ttl + skew` seconds after a renewal
  that nobody followed, every replica may acquire.
* `takeover_not_before`: fewer than `ttl - skew` seconds after it, no replica
  may.
* `Orphaned.crash`, `orphaned_refuses`: an orphaned lease stays orphaned
  through a crash and refuses every renewal, write, and release.
* `Supply.numbers`: numbered tokens never run out.
* `Waiting.step`, `turn_enabled`, `turn_progress`, `step_stable`: the four
  obligations of the leads-to rule, one theorem each.
* `reacquired_eventually`: an orphaned lease is acquired again on every run
  in which time passes and one replica keeps trying.
* `reacquired_can_reach`: the same exit as plain reachability.
* `stamp_timely`, `trace_reaches`: the timed replay stamps each step with its
  actor's clock and takes only steps of the timed system.
-/

namespace Hub.Lease.Timed

open Hub.Clock Hub.Fair

variable {α τ ρ : Type} {tm : Timing}

/-! ## The window, on readings alone -/

/-- The upper end of the takeover window. The holder last renewed when its
clock read `renewed`. At a later instant its clock reads `mine` and another
replica's reads `other`. Once the holder's clock is `ttl + skew` past the
renewal, the other replica sees the lease expired. -/
theorem lapsed_by {renewed mine other : Nat} (token : τ)
    (agree : Agree tm.bound mine other) (waited : renewed + tm.ttl + tm.skew ≤ mine) :
    lapsed other (some (⟨token, renewed + tm.ttl⟩ : Claim τ)) = true := by
  have ⟨near, _⟩ := agree
  have bound : tm.bound.bound = tm.skew := rfl
  simp only [lapsed, decide_eq_true_eq]
  omega

/-- The lower end of the takeover window. A replica that sees the lease
expired does so no earlier than `ttl - skew` after the renewal, measured on
the holder's clock. -/
theorem lapsed_not_before {renewed mine other : Nat} (token : τ)
    (agree : Agree tm.bound mine other)
    (lapse : lapsed other (some (⟨token, renewed + tm.ttl⟩ : Claim τ)) = true) :
    renewed + tm.ttl ≤ mine + tm.skew := by
  have ⟨_, near⟩ := agree
  have bound : tm.bound.bound = tm.skew := rfl
  simp only [lapsed, decide_eq_true_eq] at lapse
  omega

/-- The controller lease's window: a crashed holder's lease cannot be taken
294 seconds after its last renewal by a clock within the bound, and can be
taken by every such clock at 305 seconds. -/
theorem standard_window :
    Timing.controller.ttl - Timing.controller.skew = 295 ∧
      Timing.controller.ttl + Timing.controller.skew = 305 := by
  decide

/-! ## The timed system -/

/-- A lease and the clock of every actor. -/
structure Sys (α τ ρ : Type) where
  /-- The lease, the resource, and the actors' memories. -/
  lease : State α τ ρ
  /-- Each actor's current clock reading. -/
  clocks : Clocks α

/-- A lease step reads its actor's clock: the reading it carries is that
actor's current reading. Steps that carry no reading are always timely. -/
def Timely (c : Clocks α) : Event α τ ρ → Prop
  | .acquire a now _ => now = c a
  | .renew a now => now = c a
  | .write a now _ => now = c a
  | .release _ => True
  | .crash _ => True

/-- One step of the timed system: a lease step made on its actor's clock, or
some seconds passing for every actor. -/
def Step [DecidableEq α] [DecidableEq τ] (tm : Timing) (s t : Sys α τ ρ) : Prop :=
  (∃ e, Allowed s.lease e ∧ Timely s.clocks e ∧ t = ⟨Lease.apply tm s.lease e, s.clocks⟩) ∨
    ∃ seconds, t = ⟨s.lease, Clock.apply s.clocks (.elapse seconds)⟩

/-- Every step keeps the skew bound: lease steps do not touch the clocks and
time passes equally for all. -/
theorem step_within [DecidableEq α] [DecidableEq τ] {k : Skew} {s t : Sys α τ ρ}
    (step : Step tm s t) (within : Within k s.clocks) : Within k t.clocks := by
  cases step with
  | inl acted =>
    obtain ⟨_, _, _, rfl⟩ := acted
    exact within
  | inr passed =>
    obtain ⟨seconds, rfl⟩ := passed
    exact elapse_keeps_within within seconds

/-- A skew bound that holds at the start of a run holds throughout it. -/
theorem run_within [DecidableEq α] [DecidableEq τ] {k : Skew} {s t : Sys α τ ρ}
    (run : Star (Step tm) s t) (within : Within k s.clocks) : Within k t.clocks :=
  Star.invariant (inv := fun u => Within k u.clocks) (fun _ _ kept step => step_within step kept)
    run within

/-- In one step every actor's clock advances by the same number of seconds. -/
theorem step_elapsed [DecidableEq α] [DecidableEq τ] {s t : Sys α τ ρ} (step : Step tm s t) :
    ∃ seconds, ∀ a, t.clocks a = s.clocks a + seconds := by
  cases step with
  | inl acted =>
    obtain ⟨_, _, _, rfl⟩ := acted
    exact ⟨0, fun _ => rfl⟩
  | inr passed =>
    obtain ⟨seconds, rfl⟩ := passed
    exact ⟨seconds, fun _ => rfl⟩

/-- In a run every actor's clock advances by the same number of seconds: a
duration is the same on every clock. -/
theorem run_elapsed [DecidableEq α] [DecidableEq τ] {s t : Sys α τ ρ}
    (run : Star (Step tm) s t) : ∃ seconds, ∀ a, t.clocks a = s.clocks a + seconds := by
  induction run with
  | refl => exact ⟨0, fun _ => rfl⟩
  | tail _ step ih =>
    obtain ⟨before, sofar⟩ := ih
    obtain ⟨more, last⟩ := step_elapsed step
    exact ⟨before + more, fun a => by rw [last a, sofar a, Nat.add_assoc]⟩

/-- **Takeover is open no later than the lifetime plus the skew bound.** The
holder renewed in state `s`, when its clock read `s.clocks holder`. In a later
state `t` the holder record is unchanged (nobody renewed or acquired) and
`ttl + skew` seconds or more have passed. Then every actor may acquire with
any unused token, by its own clock. -/
theorem takeover_by [DecidableEq α] [DecidableEq τ] {s t : Sys α τ ρ}
    (run : Star (Step tm) s t) (within : Within tm.bound s.clocks) {holder : α} {token : τ}
    (renewed : s.lease.holder = some ⟨token, s.clocks holder + tm.ttl⟩)
    (untouched : t.lease.holder = s.lease.holder)
    (waited : s.clocks holder + tm.ttl + tm.skew ≤ t.clocks holder) (b : α) {fresh : τ}
    (unused_ : unused t.lease.grants fresh = true) :
    Allowed t.lease (.acquire b (t.clocks b) fresh) := by
  refine ⟨?_, unused_⟩
  rw [untouched, renewed]
  exact lapsed_by token (run_within run within holder b) waited

/-- **Takeover is closed before the lifetime minus the skew bound.** With the
same renewal, in a later state where the holder record is unchanged and the
holder's clock has not come within the skew bound of the expiry, no actor may
acquire by its own clock. -/
theorem takeover_not_before [DecidableEq α] [DecidableEq τ] {s t : Sys α τ ρ}
    (run : Star (Step tm) s t) (within : Within tm.bound s.clocks) {holder : α} {token : τ}
    (renewed : s.lease.holder = some ⟨token, s.clocks holder + tm.ttl⟩)
    (untouched : t.lease.holder = s.lease.holder)
    (early : t.clocks holder + tm.skew < s.clocks holder + tm.ttl) (b : α) (fresh : τ) :
    ¬ Allowed t.lease (.acquire b (t.clocks b) fresh) := by
  intro allowed
  have lapse := allowed.1
  rw [untouched, renewed] at lapse
  have := lapsed_not_before token (run_within run within holder b) lapse
  omega

/-! ## An orphaned lease -/

/-- No actor's remembered token is the current one: the holder crashed, or
the lease was never held or was released. -/
def Orphaned [DecidableEq τ] (s : State α τ ρ) : Prop :=
  ∀ a, holds s a = false

/-- A crash keeps a lease orphaned. -/
theorem Orphaned.crash [DecidableEq α] [DecidableEq τ] {s : State α τ ρ}
    (orphaned : Orphaned s) (a : α) : Orphaned (Lease.apply tm s (.crash a)) := by
  intro b
  have before := orphaned b
  by_cases same : b = a
  · simp [holds, Lease.apply, Map.erase, same]
  · simpa [holds, Lease.apply, Map.erase, same] using before

/-- An orphaned lease refuses every renewal, write, and release, and a step
that is allowed on it is an acquisition or a crash. -/
theorem orphaned_refuses [DecidableEq τ] {s : State α τ ρ} (orphaned : Orphaned s)
    {e : Event α τ ρ} (allowed : Allowed s e) :
    (∃ a now token, e = .acquire a now token) ∨ ∃ a, e = .crash a := by
  cases e with
  | acquire a now token => exact .inl ⟨a, now, token, rfl⟩
  | crash a => exact .inr ⟨a, rfl⟩
  | renew a now => exact absurd allowed (by simp [Allowed, orphaned a])
  | write a now v => exact absurd allowed (by simp [Allowed, orphaned a])
  | release a => exact absurd allowed (by simp [Allowed, orphaned a])

/-! ## Fair actors -/

/-- A token that was never granted is always available. -/
def Supply (α τ : Type) [DecidableEq τ] : Prop :=
  ∀ grants : List (Grant α τ), ∃ token, unused grants token = true

/-- Numbered tokens never run out: one more than the sum of all granted
numbers was never granted. -/
theorem Supply.numbers : Supply α Nat := by
  intro grants
  refine ⟨(grants.map fun g => g.token).sum + 1, unused_iff.mpr fun g member same => ?_⟩
  have bounded : ∀ (l : List (Grant α Nat)), g ∈ l → g.token ≤ (l.map fun g => g.token).sum := by
    intro l
    induction l with
    | nil => intro h; cases h
    | cons head rest ih =>
      intro h
      simp only [List.map_cons, List.sum_cons]
      cases h with
      | head => exact Nat.le_add_right _ _
      | tail _ inRest => exact Nat.le_trans (ih inRest) (Nat.le_add_left _ _)
  have := bounded grants member
  omega

/-- The actors whose continued operation the takeover needs. -/
inductive Actor where
  /-- The passage of time. -/
  | time
  /-- The acquisition loop of the replica that keeps trying. -/
  | acquirer
  deriving DecidableEq, Repr

/-- Time passes: a positive number of seconds elapses for every actor. -/
def Passes [DecidableEq α] (s t : Sys α τ ρ) : Prop :=
  ∃ seconds, 0 < seconds ∧ t = ⟨s.lease, Clock.apply s.clocks (.elapse seconds)⟩

/-- The replica `a` acquires, by its own clock, with some unused token. -/
def Tries [DecidableEq α] [DecidableEq τ] (tm : Timing) (a : α) (s t : Sys α τ ρ) : Prop :=
  ∃ token, Allowed s.lease (.acquire a (s.clocks a) token) ∧
    t = ⟨Lease.apply tm s.lease (.acquire a (s.clocks a) token), s.clocks⟩

/-- The relation of each fair actor, for the replica `a` that keeps trying. -/
def fair [DecidableEq α] [DecidableEq τ] (tm : Timing) (a : α) :
    Actor → Sys α τ ρ → Sys α τ ρ → Prop
  | .time => Passes
  | .acquirer => Tries tm a

/-- Seconds until the lease is expired by the clock of the replica `a`; zero
when it is free or already expired. -/
def remaining (a : α) (s : Sys α τ ρ) : Nat :=
  match s.lease.holder with
  | some h => h.expires - s.clocks a
  | none => 0

/-- Whose turn it is: time's until the lease has expired by the acquirer's
clock, then the acquirer's. -/
def turn (a : α) (s : Sys α τ ρ) : Actor :=
  if remaining a s = 0 then .acquirer else .time

/-- A lease with no time remaining is expired by the acquirer's clock. -/
theorem lapsed_of_remaining {a : α} {s : Sys α τ ρ} (none_ : remaining a s = 0) :
    lapsed (s.clocks a) s.lease.holder = true := by
  unfold remaining at none_
  cases held : s.lease.holder with
  | none => rfl
  | some h =>
    simp only [held] at none_
    simp only [lapsed, decide_eq_true_eq]
    omega

/-- The lease has not been acquired since generation `g`, and while it is
still at `g` nobody holds it. This is what the wait for a takeover keeps. -/
def Waiting [DecidableEq τ] (g : Nat) (s : Sys α τ ρ) : Prop :=
  g ≤ s.lease.generation ∧ (s.lease.generation = g → Orphaned s.lease)

/-- Every step keeps the wait: an orphaned lease allows only an acquisition,
which ends the wait, or a crash, which leaves it orphaned. -/
theorem Waiting.step [DecidableEq α] [DecidableEq τ] {g : Nat} {s t : Sys α τ ρ}
    (waiting : Waiting g s) (step : Step tm s t) : Waiting g t := by
  obtain ⟨atLeast, orphaned⟩ := waiting
  cases step with
  | inr passed =>
    obtain ⟨_, rfl⟩ := passed
    exact ⟨atLeast, orphaned⟩
  | inl acted =>
    obtain ⟨e, allowed, _, rfl⟩ := acted
    have grows : s.lease.generation ≤ (Lease.apply tm s.lease e).generation :=
      (step_extends ⟨e, allowed, rfl⟩).1
    refine ⟨Nat.le_trans atLeast grows, fun same => ?_⟩
    have after : (Lease.apply tm s.lease e).generation = g := same
    have before : s.lease.generation = g := by omega
    rcases orphaned_refuses (orphaned before) allowed with ⟨b, now, token, rfl⟩ | ⟨b, rfl⟩
    · have bumped := acquire_bumps (tm := tm) s.lease b now token
      omega
    · exact (orphaned before).crash (tm := tm) b

/-- The actor whose turn it is can act: once no time remains the acquirer's
attempt with a fresh token is allowed, and before that time can pass. -/
theorem turn_enabled [DecidableEq α] [DecidableEq τ] (a : α) (supply : Supply α τ)
    (s : Sys α τ ρ) : Enabled (fair tm a (turn a s)) s := by
  unfold turn
  split
  · next none_ =>
    obtain ⟨token, unused_⟩ := supply s.lease.grants
    exact ⟨_, token, ⟨lapsed_of_remaining none_, unused_⟩, rfl⟩
  · exact ⟨_, 1, Nat.one_pos, rfl⟩

/-- The turn makes progress: the acquirer's attempt acquires, and the passage
of time lowers the seconds remaining. -/
theorem turn_progress [DecidableEq α] [DecidableEq τ] {a : α} {g : Nat} {s t : Sys α τ ρ}
    (atLeast : g ≤ s.lease.generation) (taken : fair tm a (turn a s) s t) :
    g < t.lease.generation ∨ remaining a t < remaining a s := by
  unfold turn at taken
  split at taken
  · obtain ⟨token, _, rfl⟩ := taken
    exact .inl (Nat.lt_succ_of_le atLeast)
  · next some_ =>
    obtain ⟨seconds, positive, rfl⟩ := taken
    refine .inr ?_
    unfold remaining at some_ ⊢
    cases held : s.lease.holder with
    | none => simp only [held] at some_; exact absurd trivial some_
    | some h =>
      simp only [held] at some_
      simp only [Clock.apply]
      omega

/-- Whose turn it is depends on the seconds remaining alone, so a step that
does not raise them lowers them or leaves the turn where it was. -/
theorem turn_of_remaining {a : α} {s t : Sys α τ ρ} (le : remaining a t ≤ remaining a s) :
    remaining a t < remaining a s ∨ (remaining a t = remaining a s ∧ turn a t = turn a s) := by
  cases Nat.lt_or_eq_of_le le with
  | inl lower => exact .inl lower
  | inr equal => exact .inr ⟨equal, by unfold turn; rw [equal]⟩

/-- Any step of a waiting lease acquires it, lowers the seconds remaining, or
leaves them and the turn as they were. -/
theorem step_stable [DecidableEq α] [DecidableEq τ] {a : α} {g : Nat} {s t : Sys α τ ρ}
    (waiting : Waiting g s) (short : ¬ g < s.lease.generation) (step : Step tm s t) :
    g < t.lease.generation ∨ remaining a t < remaining a s ∨
      (remaining a t = remaining a s ∧ turn a t = turn a s) := by
  obtain ⟨atLeast, orphaned⟩ := waiting
  have same : s.lease.generation = g := by omega
  cases step with
  | inr passed =>
    obtain ⟨seconds, rfl⟩ := passed
    refine .inr (turn_of_remaining ?_)
    unfold remaining
    cases held : s.lease.holder with
    | none => exact Nat.le_refl _
    | some h => simp only [Clock.apply]; omega
  | inl acted =>
    obtain ⟨e, allowed, _, rfl⟩ := acted
    rcases orphaned_refuses (orphaned same) allowed with ⟨b, now, token, rfl⟩ | ⟨b, rfl⟩
    · exact .inl (Nat.lt_succ_of_le atLeast)
    · exact .inr (turn_of_remaining (Nat.le_refl _))

/-- The obligations of the leads-to rule for an orphaned lease last acquired
as generation `g`: until it is acquired again it stays orphaned, time lowers
the seconds remaining, and at zero the acquirer's attempt is allowed. -/
def ranking [DecidableEq α] [DecidableEq τ] (tm : Timing) (a : α) (supply : Supply α τ)
    (g : Nat) :
    Ranking (Step (α := α) (τ := τ) (ρ := ρ) tm) (fair tm a) (fun s => g < s.lease.generation)
      (Waiting g) (fun x y : Nat => x < y) :=
  Ranking.nat (remaining a) (turn a)
    (fun _ _ waiting step => waiting.step step)
    (fun s _ _ => turn_enabled a supply s)
    (fun _ _ waiting _ taken => turn_progress waiting.1 taken)
    (fun _ _ waiting short step => step_stable waiting short step)

/-- **An orphaned lease is taken over.** On every run in which time keeps
passing and the replica `a` keeps trying to acquire, a lease that nobody holds
at position `n` is acquired again at some later position, by `a` or by a
replica that got there first. The other replicas may do anything the protocol
allows, any number of times. -/
theorem reacquired_eventually [DecidableEq α] [DecidableEq τ] (a : α) (supply : Supply α τ)
    (r : Run (Step (α := α) (τ := τ) (ρ := ρ) tm)) (time : WeaklyFair r Passes)
    (tries : WeaklyFair r (Tries tm a)) (n : Nat) (orphaned : Orphaned (r.state n).lease) :
    Eventually r (fun s => (r.state n).lease.generation < s.lease.generation) n :=
  (ranking tm a supply (r.state n).lease.generation).eventually r
    (fun actor => by cases actor <;> assumption) n ⟨Nat.le_refl _, fun _ => orphaned⟩

/-- The same exit as reachability in the timed system: from an orphaned
lease, with clocks as they are, a later acquisition is reachable by waiting
and trying. -/
theorem reacquired_can_reach [DecidableEq α] [DecidableEq τ] (a : α) (supply : Supply α τ)
    (s : Sys α τ ρ) (orphaned : Orphaned s.lease) :
    CanReach (Step tm) (fun t => s.lease.generation < t.lease.generation) s :=
  (ranking tm a supply s.lease.generation).canReach
    (by
      intro actor u v taken
      cases actor with
      | time =>
        obtain ⟨seconds, _, rfl⟩ := taken
        exact .inr ⟨seconds, rfl⟩
      | acquirer =>
        obtain ⟨token, allowed, rfl⟩ := taken
        exact .inl ⟨_, allowed, rfl, rfl⟩)
    s ⟨Nat.le_refl _, fun _ => orphaned⟩

/-! ## Replaying the timed system -/

/-- A lease step with its reading replaced by its actor's clock. A caller of
the timed replay does not choose readings; the clocks do. -/
def stamp (c : Clocks α) : Event α τ ρ → Event α τ ρ
  | .acquire a _ token => .acquire a (c a) token
  | .renew a _ => .renew a (c a)
  | .write a _ v => .write a (c a) v
  | .release a => .release a
  | .crash a => .crash a

/-- A stamped step reads its actor's clock. -/
theorem stamp_timely (c : Clocks α) (e : Event α τ ρ) : Timely c (stamp c e) := by
  cases e <;> simp [stamp, Timely]

/-- One move of a timed replay. -/
inductive Move (α τ ρ : Type) where
  /-- A lease step, made on its actor's clock. Any reading in the event is
  ignored. -/
  | act (e : Event α τ ρ)
  /-- Seconds pass for every actor. -/
  | elapse (seconds : Nat)

/-- Replays moves in the timed system, recording for each lease step whether
it was accepted. A refused step changes nothing, the passage of time is
always accepted, and the replay continues. -/
def trace [DecidableEq α] [DecidableEq τ] (tm : Timing) (s : Sys α τ ρ) :
    List (Move α τ ρ) → List (Except Refusal Unit) × Sys α τ ρ
  | [] => ([], s)
  | .elapse seconds :: rest =>
    let next : Sys α τ ρ := ⟨s.lease, Clock.apply s.clocks (.elapse seconds)⟩
    (.ok () :: (trace tm next rest).1, (trace tm next rest).2)
  | .act e :: rest =>
    match check s.lease (stamp s.clocks e) with
    | .ok () =>
      let next : Sys α τ ρ := ⟨Lease.apply tm s.lease (stamp s.clocks e), s.clocks⟩
      (.ok () :: (trace tm next rest).1, (trace tm next rest).2)
    | .error why => (.error why :: (trace tm s rest).1, (trace tm s rest).2)

/-- A timed replay takes only steps of the timed system, so every theorem
about its reachable states holds of the result. -/
theorem trace_reaches [DecidableEq α] [DecidableEq τ] :
    ∀ (moves : List (Move α τ ρ)) (s : Sys α τ ρ), Star (Step tm) s (trace tm s moves).2
  | [], s => .refl s
  | .elapse seconds :: rest, s => by
    simp only [trace]
    exact Star.head (.inr ⟨seconds, rfl⟩) (trace_reaches rest _)
  | .act e :: rest, s => by
    simp only [trace]
    split
    · next accepted =>
      exact Star.head (.inl ⟨_, check_sound accepted, stamp_timely _ _, rfl⟩)
        (trace_reaches rest _)
    · exact trace_reaches rest s

end Hub.Lease.Timed
