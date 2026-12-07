import Hub.Upload.LifecycleInvariant

/-!
# A staging upload always ends, and a leak is always reclaimable

Two exits, for a service that must not accumulate staging objects.

**Every session's staging upload can be wound down.** `next` is the program
of whoever continues a session: abort it if it is still live or frozen;
settle the create effect, then the close effect, then the removal, each by
observing the provider once its request can no longer land; and end, by
recording a leak if the removal did not take effect. `next_progress` shows
the step is always allowed and lowers `rank`, so the session ends within
`rank` steps from any reachable state (`can_end`). No step of the program
waits for a clock: a session at an unqualified provider that cannot yet
remove its upload ends with a recorded leak instead, and the sweep removes
it later.

The program settles an in-flight request by letting it be lost. That is one
possible run; the theorem is that some run ends the session, not that every
schedule does.

**Every recorded leak can be reclaimed.** From any state in which the
session has ended with a leak on record, the sweep can run to completion:
whatever sweep attempt is outstanding is settled, the provider's clock
passes the last capability's expiry plus the part timeout plus the skew, the
sweep is begun, lands, and is recorded, and the leak record is cleared with
nothing stored (`leak_reclaimable`). After that the staging upload stays
gone (`accounted`, which holds in every reachable state).

## Theorems

* `next_progress`: the winding-down program's step is allowed and lowers the
  rank; it has no step only when the session has ended.
* `can_end_from`, `can_end`: every reachable state can reach the end of the session.
* `sweep_runs`: an ended session with a recorded leak and no sweep attempt outstanding can be swept.
* `leak_reclaimable`: every recorded leak of an ended session can be reclaimed.
* `ended_stays_accounted`: after reclamation, as before it, an ended session's
  staging upload is gone or on record.
-/

namespace Hub.Upload.Lifecycle

open Hub.Store (Body)

variable {su : Setup} {s : State}

/-! ## Winding a session down -/

/-- The next step of whoever continues the session, or `none` once it has
ended. -/
def next (s : State) : Option Event :=
  match s.phase with
  | .ended => none
  | .live | .frozen => some .abort
  | .winding =>
    if s.createFlight then some .createDrop
    else if s.create = .pending then
      (if s.stage.isSome then some .createFinish else some .createGiveUp)
    else if s.closeFlight then some .closeDrop
    else if s.close = .pending then
      (if isClosed s.stage then some .closeFinish else some .closeGiveUp)
    else if s.cleanFlight then some .cleanLand
    else if s.clean = .pending then
      (if gone s.stage then some .cleanFinish else some .cleanGiveUp)
    else if s.disposed then some .finish
    else some (.recordLeak (stored s.stage))

/-- One for a set flag, zero otherwise. -/
def weight (flag : Bool) : Nat :=
  if flag then 1 else 0

/-- A bound on the remaining steps of the winding-down program. -/
def rank (s : State) : Nat :=
  (match s.phase with
    | .live | .frozen => 40
    | .winding => 20
    | .ended => 0) +
    2 * (weight s.createFlight + weight s.closeFlight + weight s.cleanFlight) +
    weight (decide (s.create = .pending)) + weight (decide (s.close = .pending)) +
    weight (decide (s.clean = .pending)) + weight s.leak.isNone

/-- The program has no step only when the session has ended; otherwise its
step is allowed and lowers the rank. -/
theorem next_progress (inv : Inv su s) :
    (next s = none → s.phase = .ended) ∧
      ∀ e, next s = some e → Allowed su s e ∧ rank (apply su s e) < rank s := by
  have doneC := inv.doneC
  have tracked := inv.removedTracked
  have quiet := inv.notEnded
  cases phase : s.phase with
  | ended => simp [next, phase]
  | live => simp [next, phase, Allowed, conditions, apply, rank]
  | frozen => simp [next, phase, Allowed, conditions, apply, rank]
  | winding =>
    have sweep := (quiet (by simp [phase])).1
    refine ⟨?_, ?_⟩
    · intro stuck
      simp only [next, phase] at stuck
      (repeat' (split at stuck)) <;> simp at stuck
    intro e chosen
    simp only [next, phase] at chosen
    by_cases createFlight : s.createFlight = true
    · simp [createFlight] at chosen
      subst chosen
      simp [Allowed, conditions, apply, rank, weight, createFlight, phase]
    by_cases create : s.create = .pending
    · by_cases exists_ : s.stage.isSome = true
      · simp [createFlight, create, exists_] at chosen
        subst chosen
        simp [Allowed, conditions, apply, rank, weight, create, exists_, phase]
      · simp [createFlight, create, exists_] at chosen
        subst chosen
        simp_all [Allowed, conditions, apply, rank, weight]
    by_cases closeFlight : s.closeFlight = true
    · simp [createFlight, create, closeFlight] at chosen
      subst chosen
      simp [Allowed, conditions, apply, rank, weight, closeFlight, phase]
    by_cases close : s.close = .pending
    · by_cases closed : isClosed s.stage = true
      · simp [createFlight, create, closeFlight, close, closed] at chosen
        subst chosen
        simp [Allowed, conditions, apply, rank, weight, close, closed, phase]
      · simp [createFlight, create, closeFlight, close, closed] at chosen
        subst chosen
        simp_all [Allowed, conditions, apply, rank, weight]
    by_cases cleanFlight : s.cleanFlight = true
    · simp [createFlight, create, closeFlight, close, cleanFlight] at chosen
      subst chosen
      simp [Allowed, conditions, apply, rank, weight, cleanFlight, phase]
    by_cases clean : s.clean = .pending
    · by_cases empty : gone s.stage = true
      · simp [createFlight, create, closeFlight, close, cleanFlight, clean, empty] at chosen
        subst chosen
        simp [Allowed, conditions, apply, rank, weight, clean, empty, phase]
      · simp [createFlight, create, closeFlight, close, cleanFlight, clean, empty] at chosen
        subst chosen
        simp_all [Allowed, conditions, apply, rank, weight]
    by_cases disposed : s.disposed = true
    · simp [createFlight, create, closeFlight, close, cleanFlight, clean, disposed] at chosen
      subst chosen
      simp_all [Allowed, conditions, apply, rank, weight]
    · simp [createFlight, create, closeFlight, close, cleanFlight, clean, disposed] at chosen
      subst chosen
      have idle : s.clean = .idle := by
        cases effect : s.clean <;> simp_all [State.disposed]
      have unleaked : s.leak = none := by
        cases leak : s.leak <;> simp_all [State.disposed]
      have made : s.create = .done := by
        cases effect : s.create <;> simp_all [State.disposed]
      have present : gone s.stage = false := by
        rcases stage : s.stage with _ | (_ | _ | _) <;> simp_all [gone]
      simp [Allowed, conditions, apply, rank, weight, idle, unleaked, made, present, phase]

/-- From every state that satisfies the invariant, the session can be
ended. -/
theorem can_end_from (safe : su.Safe) (inv : Inv su s) :
    CanReach (Step su) (fun t => t.phase = .ended) s := by
  generalize bound : rank s = n
  induction n using Nat.strongRecOn generalizing s with
  | _ n ih =>
    obtain ⟨over, progress⟩ := next_progress (su := su) inv
    cases chosen : next s with
    | none => exact .now (over chosen)
    | some e =>
      obtain ⟨allowed, lower⟩ := progress e chosen
      exact .after ⟨e, allowed, rfl⟩ (ih _ (bound ▸ lower) (inv.step safe allowed) rfl)

/-- Every reachable state can reach the end of the session, with its staging
upload gone or recorded as a leak. -/
theorem can_end (safe : su.Safe) (run : Star (Step su) .init s) :
    CanReach (Step su)
      (fun t => t.phase = .ended ∧ (gone t.stage = true ∨ t.leak.isSome = true)) s := by
  have inv := Inv.reach safe run
  obtain ⟨t, more, over⟩ := can_end_from safe inv
  have later : Inv su t := by
    refine Star.invariant (inv := Inv su) ?_ more inv
    rintro a b held ⟨e, allowed, rfl⟩
    exact held.step safe allowed
  exact ⟨t, more, over, accounted later over⟩

/-! ## Reclaiming a leak -/

/-- What reclamation reaches: the session ended, nothing stored, no leak on
record. -/
def Reclaimed (t : State) : Prop :=
  t.phase = .ended ∧ gone t.stage = true ∧ t.leak = none

/-- An ended session with a leak on record and no sweep attempt outstanding
can be swept: wait out the capabilities, begin, land, record. -/
theorem sweep_runs (over : s.phase = .ended) (leaked : s.leak.isSome = true)
    (free : s.sweep ≠ .pending) : CanReach (Step su) Reclaimed s := by
  let wait := s.lastExpiry + su.partTimeout + su.tm.skew + 1
  let s1 := apply su s (.tick wait)
  let s2 := apply su s1 (.sweepBegin s1.now)
  let s3 := apply su s2 .sweepLand
  let s4 := apply su s3 .sweepFinish
  have waits : Allowed su s (.tick wait) := by simp [Allowed, conditions]
  have begins : Allowed su s1 (.sweepBegin s1.now) := by
    simp [Allowed, conditions, s1, apply, over, leaked, free, Past, wait]
    omega
  have lands : Allowed su s2 .sweepLand := by simp [Allowed, conditions, s2, apply]
  have records : Allowed su s3 .sweepFinish := by
    rcases stage : s.stage with _ | (_ | _ | _) <;>
      simp [Allowed, conditions, s3, s2, s1, apply, stage, removed, gone]
  refine ⟨s4, .tail (.tail (.tail (.single ⟨_, waits, rfl⟩) ⟨_, begins, rfl⟩) ⟨_, lands, rfl⟩)
    ⟨_, records, rfl⟩, ?_, ?_, ?_⟩
  · simp [s4, s3, s2, s1, apply, over]
  · rcases stage : s.stage with _ | (_ | _ | _) <;>
      simp [s4, s3, s2, s1, apply, stage, removed, gone]
  · simp [s4, apply]

/-- Every recorded leak of an ended session can be reclaimed: there is a run
after which nothing is stored for the session and no leak is on record. An
outstanding sweep attempt is settled first, by observing the provider once
its request is no longer in flight. -/
theorem leak_reclaimable (over : s.phase = .ended) (leaked : s.leak.isSome = true) :
    CanReach (Step su) Reclaimed s := by
  have settle : ∀ a : State, a.phase = .ended → a.leak.isSome = true → a.sweepFlight = false →
      CanReach (Step su) Reclaimed a := by
    intro a ended leak landed
    by_cases pending : a.sweep = .pending
    · by_cases empty : gone a.stage = true
      · refine ⟨apply su a .sweepFinish,
          .single ⟨_, by simp [Allowed, conditions, pending, empty], rfl⟩, ?_, ?_, ?_⟩
        · simpa [apply] using ended
        · simpa [apply] using empty
        · simp [apply]
      · have gives : Allowed su a .sweepGiveUp := by
          simp [Allowed, conditions, pending, landed, empty]
        refine .after ⟨_, gives, rfl⟩ (sweep_runs ?_ ?_ ?_)
        · simpa [apply] using ended
        · simpa [apply] using leak
        · simp [apply]
    · exact sweep_runs ended leak pending
  by_cases flight : s.sweepFlight = true
  · have drops : Allowed su s .sweepDrop := by simp [Allowed, conditions, flight]
    refine .after ⟨_, drops, rfl⟩ (settle _ ?_ ?_ ?_)
    · simpa [apply] using over
    · simpa [apply] using leaked
    · simp [apply]
  · exact settle s over leaked (by simpa using flight)

/-- An ended session's staging upload stays accounted for along every run:
before a sweep it is on record as a leak or gone, and after one it is
gone. -/
theorem ended_stays_accounted (safe : su.Safe) (inv : Inv su s) {t : State}
    (run : Star (Step su) s t) (over : t.phase = .ended) :
    gone t.stage = true ∨ t.leak.isSome = true := by
  have later : Inv su t := by
    refine Star.invariant (inv := Inv su) ?_ run inv
    rintro a b held ⟨e, allowed, rfl⟩
    exact held.step safe allowed
  exact accounted later over

end Hub.Upload.Lifecycle
