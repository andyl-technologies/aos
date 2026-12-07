import Hub.Publish.Mirror
import Hub.Publish.LeaseShape
import Hub.Publish.Refine

/-!
# The mirror scheduler lease is a fenced lease

`Hub.Publish.Mirror` lets one scheduler at a time drive a mirror's imports:
`acquire` bumps an epoch on the lease row, and every import transition
carries the epoch its scheduler was given and commits only if it is still the
row's. This module proves that the row is the fenced lease of `Hub.Lease`.

## How to read the row as a lease

A mirror nobody has acquired is the lease nobody has held: epoch zero means
no holder and no grant. After that, the lease's holder is the scheduler that
made the last `acquire`. Its token is the row's epoch, its expiry is the
row's expiry, and an actor is named by the epoch it was issued. The lease's
lifetime is the row's (`leaseTiming`).

```text
acquire                                        acquire with the next epoch
admit, stage, publish, commit, retire,
  abort, cleanup, finishAbort                  write
lose, settle, bumpAuthority, repin,
  deleteRegistry                               nothing
```

`follow_matches` proves the match and `scheduler_simulates` states it as a
simulation. The row may be taken exactly when the lease may
(`acquire_iff_lapsed`): at or after the expiry on the taker's own clock.

## Where the row differs from the pattern

* **An unknown outcome suspends the holder.** While the outcome of a store
  effect is unknown, the row refuses every transition, including the current
  scheduler's, until the outcome is settled. The lease would accept the
  holder's write (`unknown_suspends_holder`). This is the row being stricter;
  it is the per-key fence of `Hub.Effect` laid over the lease.
* **There is no renewal and no release.** A scheduler holds the lease until
  its expiry, and it, or another replica, then acquires again under a new
  epoch. The pattern's `renew` and `release` are simply not used.

## Why epoch zero is nobody's token

`Hub.Publish.Mirror.acts` requires a positive epoch. Under the weaker rule
that only compares the token with the epoch (`actsLoose`), a caller that
presents token zero to a new mirror is accepted before anyone has acquired
the lease (`initial_token_acts`), and an import is admitted with no scheduler
(`unacquired_scheduler_admits`). The lease grants no such write: on the lease
nobody has held, every write is refused (`ungranted_lease_refuses_write`). So
the weaker row is not simulated by the lease from its initial state, and the
row as specified is.

## Theorems

* `leased_initial`: a new mirror row is related to the lease nobody has held.
* `follow_matches`: the lease steps matched to a row step are allowed and end
  in related states.
* `scheduler_simulates`: the relation is a simulation of the row by the
  lease.
* `reachable_leased`: every reachable row state is related to a lease state
  reachable from the lease nobody has held, and it satisfies the lease
  invariant.
* `scheduler_step_is_lease_write`: an accepted import transition is a write
  the lease accepts from the actor holding the current token.
* `follow_logs`: the matched lease run records the transition in the lease's
  log under the row's epoch.
* `lease_refusal_refuses`: a transition whose write the lease refuses is
  refused by the row.
* `superseded_scheduler_refused`: a scheduler whose token is no longer the
  lease's is refused every import transition.
* `transitions_one_scheduler_per_generation`: all transitions recorded under
  one lease generation were made by one scheduler with one token.
* `acquire_iff_lapsed`: the row may be taken exactly when the lease has
  lapsed on the taker's clock.
* `unknown_suspends_holder`: while an outcome is unknown the row refuses the
  holder's transition although the lease accepts its write.
* `ungranted_lease_refuses_write`: the lease nobody has held refuses every
  write.
* `initial_token_acts`: under the weaker rule, token zero acts on a new row
  before any `acquire`.
* `unacquired_scheduler_admits`: under the weaker rule, an import is admitted
  on a row nobody has acquired.
* `initial_admit_refused`: the row as specified refuses that admission for
  every token.
-/

namespace Hub.Publish.Mirror

open Hub.Publish.LeaseShape

/-- The lease the scheduler row is read as. An actor is named by the epoch it
was issued, the token is that epoch, and the protected resource is the last
accepted import transition. -/
abbrev SchedulerLease := Hub.Lease.State Nat Nat (Option Event)

/-- The lease constants of the scheduler row: its lifetime is the row's. The
other constants are not read by the lease's steps. -/
def leaseTiming (tm : Timing) : Hub.Lease.Timing :=
  { ttl := tm.ttl, heartbeat := 1, margin := 0, skew := 0 }

/-- The token an import transition carries, if it is one. -/
def tokenOf : Event → Option Nat
  | .admit token | .stage token | .publish token | .commit token | .retire token
  | .abort token | .cleanup token | .finishAbort token => some token
  | _ => none

/-- How a row state and a lease state correspond. -/
structure Leased (s : State) (l : SchedulerLease) : Prop where
  /-- No token above the row's epoch was ever granted. -/
  bounded : Bounded l s.epoch
  /-- A row nobody has acquired is a lease nobody holds, with no expiry. -/
  fresh : s.epoch = 0 → l.holder = none ∧ s.expires = 0
  /-- Once acquired, the scheduler issued the row's epoch holds the lease
  until the row's expiry. -/
  held : 0 < s.epoch → HeldBy l s.epoch ⟨s.epoch, s.expires⟩

/-- A new mirror row is related to the lease nobody has held. -/
theorem leased_initial : Leased State.initial (Hub.Lease.State.initial none) :=
  { bounded := fun _ hg => nomatch hg
    fresh := fun _ => ⟨rfl, rfl⟩
    held := fun pos => absurd pos (Nat.lt_irrefl 0) }

/-- An accepted import transition comes from a row that was acquired. -/
theorem acquired_of_allowed {s : State} {e : Event} {token : Nat}
    (carries : tokenOf e = some token) (allowed : Allowed s e) : 0 < s.epoch ∧ s.epoch = token := by
  cases e <;> simp only [tokenOf, Option.some.injEq, reduceCtorEq] at carries <;>
    subst carries <;> exact ⟨allowed.1.1, allowed.1.2.1⟩

/-- The lease state after the lease steps matched to one row step. -/
def follow (tm : Timing) (s : State) (e : Event) (l : SchedulerLease) : SchedulerLease :=
  match e with
  | .acquire now =>
    Hub.Lease.apply (leaseTiming tm) l (.acquire (s.epoch + 1) now (s.epoch + 1))
  | .admit _ | .stage _ | .publish _ | .commit _ | .retire _ | .abort _ | .cleanup _
  | .finishAbort _ => Hub.Lease.apply (leaseTiming tm) l (.write s.epoch 0 (some e))
  | _ => l

variable {tm : Timing}

/-- The lease steps matched to a row step are allowed and end in a lease
state related to the row state after the step. -/
theorem follow_matches {s : State} {l : SchedulerLease} {e : Event} (rel : Leased s l)
    (allowed : Allowed s e) :
    Star (Hub.Lease.Step (leaseTiming tm)) l (follow tm s e l) ∧
      Leased (apply tm s e) (follow tm s e l) := by
  have wrote : 0 < s.epoch → ∀ v : Option Event,
      Star (Hub.Lease.Step (leaseTiming tm)) l
          (Hub.Lease.apply (leaseTiming tm) l (.write s.epoch 0 v)) ∧
        Leased s (Hub.Lease.apply (leaseTiming tm) l (.write s.epoch 0 v)) :=
    fun pos v =>
      have held := rel.held pos
      ⟨.single (write_step held _ _),
        write_bounded held rel.bounded _ _,
        fun zero => absurd pos (zero ▸ Nat.lt_irrefl 0),
        fun _ => write_held held held _ _⟩
  cases e with
  | acquire now =>
    have lapse : Hub.Lease.lapsed now l.holder = true := by
      cases Nat.eq_zero_or_pos s.epoch with
      | inl zero => exact lapsed_free (rel.fresh zero).1 now
      | inr pos => exact (rel.held pos).lapsed allowed
    exact ⟨.single (acquire_step rel.bounded lapse _),
      acquire_bounded rel.bounded _ _, (fun zero => nomatch zero), fun _ => acquire_held _ _ _ _⟩
  | admit token =>
    have w := wrote (acquired_of_allowed rfl allowed).1 (some (.admit token))
    exact ⟨w.1, w.2.bounded, w.2.fresh, w.2.held⟩
  | stage token =>
    have w := wrote (acquired_of_allowed rfl allowed).1 (some (.stage token))
    exact ⟨w.1, w.2.bounded, w.2.fresh, w.2.held⟩
  | publish token =>
    have w := wrote (acquired_of_allowed rfl allowed).1 (some (.publish token))
    exact ⟨w.1, w.2.bounded, w.2.fresh, w.2.held⟩
  | commit token =>
    have w := wrote (acquired_of_allowed rfl allowed).1 (some (.commit token))
    exact ⟨w.1, w.2.bounded, w.2.fresh, w.2.held⟩
  | retire token =>
    have w := wrote (acquired_of_allowed rfl allowed).1 (some (.retire token))
    exact ⟨w.1, w.2.bounded, w.2.fresh, w.2.held⟩
  | abort token =>
    have w := wrote (acquired_of_allowed rfl allowed).1 (some (.abort token))
    exact ⟨w.1, w.2.bounded, w.2.fresh, w.2.held⟩
  | cleanup token =>
    have w := wrote (acquired_of_allowed rfl allowed).1 (some (.cleanup token))
    exact ⟨w.1, w.2.bounded, w.2.fresh, w.2.held⟩
  | finishAbort token =>
    have w := wrote (acquired_of_allowed rfl allowed).1 (some (.finishAbort token))
    exact ⟨w.1, w.2.bounded, w.2.fresh, w.2.held⟩
  | lose took =>
    refine ⟨.refl l, ?_⟩
    simp only [apply, follow]
    split <;> exact ⟨rel.bounded, rel.fresh, rel.held⟩
  | settle => exact ⟨.refl l, rel.bounded, rel.fresh, rel.held⟩
  | bumpAuthority => exact ⟨.refl l, rel.bounded, rel.fresh, rel.held⟩
  | repin => exact ⟨.refl l, rel.bounded, rel.fresh, rel.held⟩
  | deleteRegistry => exact ⟨.refl l, rel.bounded, rel.fresh, rel.held⟩

/-- The mirror scheduler row is simulated by the fenced lease. -/
theorem scheduler_simulates :
    Simulates (Step tm) (Hub.Lease.Step (leaseTiming tm)) Leased := by
  rintro s _ l rel ⟨e, allowed, rfl⟩
  exact ⟨follow tm s e l, follow_matches rel allowed⟩

/-- Every reachable row state is related to a lease state reachable from the
lease nobody has held, and that lease state satisfies the lease's
invariant. -/
theorem reachable_leased {s : State} (run : Star (Step tm) State.initial s) :
    ∃ l : SchedulerLease,
      Star (Hub.Lease.Step (leaseTiming tm)) (Hub.Lease.State.initial none) l ∧ Leased s l ∧
        Hub.Lease.Inv l :=
  scheduler_simulates.transport (fun _ _ inv step => Hub.Lease.Inv.step inv step) run
    leased_initial (Hub.Lease.Inv.initial none)

/-! ## The row's transitions are the lease's writes -/

/-- An accepted import transition is a write the lease accepts from the actor
holding the current token: the token the transition carries names the lease's
holder. -/
theorem scheduler_step_is_lease_write {s : State} {l : SchedulerLease} (rel : Leased s l)
    {e : Event} {token : Nat} (carries : tokenOf e = some token) (allowed : Allowed s e)
    (reading : Nat) (v : Option Event) : Hub.Lease.Allowed l (.write token reading v) := by
  obtain ⟨pos, current⟩ := acquired_of_allowed carries allowed
  exact current ▸ (rel.held pos).holds

/-- The lease run matched to an accepted import transition records it in the
lease's log, made by the holder under the row's epoch and the lease's current
generation. -/
theorem follow_logs {s : State} {l : SchedulerLease} (rel : Leased s l) {e : Event}
    {token : Nat} (carries : tokenOf e = some token) (allowed : Allowed s e) :
    ⟨s.epoch, s.epoch, l.generation, some e⟩ ∈ (follow tm s e l).log := by
  have held := rel.held (acquired_of_allowed carries allowed).1
  cases e <;> simp only [tokenOf, reduceCtorEq] at carries <;> simp only [follow] <;>
    rw [write_eq held] <;> exact List.mem_cons_self

/-- A transition whose write the lease refuses is refused by the row. -/
theorem lease_refusal_refuses {s : State} {l : SchedulerLease} (rel : Leased s l) {e : Event}
    {token reading : Nat} {v : Option Event} (carries : tokenOf e = some token)
    (refused : Hub.Lease.check l (.write token reading v) ≠ .ok ()) : ¬ Allowed s e :=
  fun allowed =>
    refused (Hub.Lease.check_complete (scheduler_step_is_lease_write rel carries allowed reading v))

/-- A scheduler that remembers a token which is no longer the lease's is
refused every import transition: the lease's `superseded_write_refused`
carried to the row. -/
theorem superseded_scheduler_refused {s : State} {l : SchedulerLease} (rel : Leased s l)
    {old : Nat} {c : Hub.Lease.Claim Nat} (remembers : l.memory old = some c)
    (stale : c.token ≠ s.epoch) {e : Event} (carries : tokenOf e = some old) : ¬ Allowed s e := by
  have refused : Hub.Lease.check l (.write old 0 (none : Option Event)) = .error .superseded :=
    Hub.Lease.superseded_write_refused 0 none remembers (by
      intro h hh
      cases Nat.eq_zero_or_pos s.epoch with
      | inl zero =>
        rw [(rel.fresh zero).1] at hh
        cases hh
      | inr pos =>
        rw [(rel.held pos).1] at hh
        cases hh
        exact fun same => stale same.symm)
  exact lease_refusal_refuses rel carries (by rw [refused]; simp)

/-- For every reachable row state there is a related lease state in whose log
all writes recorded under one generation were made by one scheduler with one
token. -/
theorem transitions_one_scheduler_per_generation {s : State}
    (run : Star (Step tm) State.initial s) :
    ∃ l : SchedulerLease, Leased s l ∧
      ∀ c ∈ l.log, ∀ c' ∈ l.log, c.generation = c'.generation →
        c.actor = c'.actor ∧ c.token = c'.token := by
  obtain ⟨l, _, rel, inv⟩ := reachable_leased (tm := tm) run
  exact ⟨l, rel, fun c hc c' hc' same => Hub.Lease.one_writer_per_generation inv hc hc' same⟩

/-! ## Where the row agrees with and differs from the pattern -/

/-- The row may be taken at a reading exactly when the lease it is read as
has lapsed at that reading. -/
theorem acquire_iff_lapsed {s : State} {l : SchedulerLease} (rel : Leased s l) (now : Nat) :
    Allowed s (.acquire now) ↔ Hub.Lease.lapsed now l.holder = true := by
  cases Nat.eq_zero_or_pos s.epoch with
  | inl zero => simp [Allowed, Hub.Lease.lapsed, (rel.fresh zero).1, (rel.fresh zero).2]
  | inr pos => simp [Allowed, Hub.Lease.lapsed, (rel.held pos).1]

/-- While the outcome of a store effect is unknown, the row refuses the
current scheduler's transition, although the lease accepts its write. -/
theorem unknown_suspends_holder {s : State} {l : SchedulerLease} (rel : Leased s l)
    (acquired : 0 < s.epoch) (unknown : s.unknown = true) {e : Event} (carries : tokenOf e = some s.epoch)
    (reading : Nat) (v : Option Event) :
    Hub.Lease.Allowed l (.write s.epoch reading v) ∧ ¬ Allowed s e := by
  refine ⟨(rel.held acquired).holds, ?_⟩
  cases e <;> simp only [tokenOf, reduceCtorEq] at carries <;>
    simp [Allowed, acts, unknown]

/-! ## Why epoch zero is nobody's token -/

/-- The lease nobody has held refuses every write, whatever the actor. -/
theorem ungranted_lease_refuses_write (actor reading : Nat) (v : Option Event) :
    ¬ Hub.Lease.Allowed (Hub.Lease.State.initial none : SchedulerLease)
        (.write actor reading v) := by
  simp [Hub.Lease.Allowed, Hub.Lease.holds, Hub.Lease.State.initial]

/-- The weaker rule: a caller is the scheduler when its token is the row's
epoch and no outcome is unknown, whether or not anyone acquired the lease. -/
def actsLoose (s : State) (token : Nat) : Prop :=
  s.epoch = token ∧ s.unknown = false

/-- One step of a design that admits imports under the weaker rule. Every
other step is the specified one. -/
def StepLoose (tm : Timing) (s t : State) : Prop :=
  Step tm s t ∨
    ∃ token, actsLoose s token ∧ s.row = none ∧ s.pinned = true ∧ s.catalogued = false ∧
      s.deleted = false ∧ t = apply tm s (.admit token)

/-- Under the weaker rule, a caller presenting token zero to a new row is the
scheduler although nobody has acquired the lease. -/
theorem initial_token_acts : actsLoose State.initial 0 :=
  ⟨rfl, rfl⟩

/-- Under the weaker rule, an import is admitted on a row nobody has
acquired: the row is `admitted` and its epoch is still zero. -/
theorem unacquired_scheduler_admits :
    ∃ t, StepLoose tm State.initial t ∧ t.row = some .admitted ∧ t.epoch = 0 :=
  ⟨apply tm State.initial (.admit 0),
    .inr ⟨0, initial_token_acts, rfl, rfl, rfl, rfl, rfl⟩, rfl, rfl⟩

/-- The row as specified refuses to admit an import before anyone has
acquired the lease, for every token. -/
theorem initial_admit_refused (token : Nat) : ¬ Allowed State.initial (.admit token) :=
  fun allowed => no_token_before_acquire token allowed.1

end Hub.Publish.Mirror
