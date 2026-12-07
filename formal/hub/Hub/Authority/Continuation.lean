import Hub.Authority.Revocation

/-!
# Continuing a journal: reused namespaces and clock sessions

An issuer's journal outlives the process that writes it and may outlive the
deployment. Two things can go wrong when something new starts writing an old
journal's namespace: it can start from nothing and forget what was issued,
or it can start with a clock nobody has vouched for and reason about
expiries with it. This module specifies both recoveries.

## Attaching to a namespace

`attach` is the one way an issuer comes to hold a journal for an authority.

* *A retained journal exists.* The issuer continues it. The generation, the
  decision, the last sequence, and the largest expiry are kept exactly; the
  clock floor can only rise (`attach_continues`). So the cutoff is the one
  recorded before, and the next lease takes the next sequence number.
* *No journal exists and the namespace was never used.* A fresh journal is
  installed (`Issuer.install`).
* *No journal exists and the namespace was used.* Refused
  (`attach_empty_used_refused`). An empty journal would forget every lease
  and every cutoff of the namespace's past.

The current code has only the second and third cases: neither issuer adapter
can continue a retained journal for a reused bucket or prefix, and neither
proves the namespace unused beyond "no journal file or record is here".

## Clock sessions

Every expiry comparison the issuer makes assumes its reading is *qualified*:
within its stated uncertainty of the true instant
(`Hub.Authority.Reading.Qualified`). Qualification is a property of a running
process and its clock source. A process that stops cleanly hands it on; a
process that dies does not. The journal therefore records a *clock session*.

* The durable record: a session number, a clean-shutdown marker, and a
  *ceiling*, the largest upper bound of any reading acted on.
* `shutdown` writes the marker. `start` is accepted only with the marker,
  removes it, and continues the same session at a reading not behind the
  clock floor.
* `crash` leaves no marker. After it, `start` is refused, and nothing is
  issued or published.
* `recover` opens a new session after an unclean stop. It takes a reading
  that an independent reviewer has qualified, and it is accepted only when
  the earliest the true instant can be has reached both the ceiling and the
  largest expiry ever issued. The session number rises by one in the same
  write, so a recovery is used once.

**What that buys.** Every lease of an earlier session has expired before the
first lease of a later session is issued (`sessions_separated`). Within and
across sessions, a lease with a larger sequence number was issued at a
reading no earlier than any lease before it (`issue_clock_monotone`). And an
admission is accepted only when every lease of an older epoch has expired
(`admitted_after_expiry`), in every reachable state.

**Why a reviewed recovery.** `Policy.blind` lets a crashed issuer start
again on its own clock. `blind_restart_admits_before_expiry` is an issuer
whose clock came back far in the future: it sees the cutoff as long past and
admits a new epoch while a lease of the old one is still good for ninety
seconds.

**Sessions are numbered, so nothing accumulates.** The current native issuer
names sessions by random identifiers and keeps every recovery receipt for
ever to stop one being used twice. With a counter compared and advanced in
the recovery's own write, a used recovery names a session that is no longer
current, and no history is needed.

**What backs each guard.** `guards`: every guard reads the journal's own row
and is part of the compare-and-swap that writes it.

## Theorems

* `attach_continues`: a continued journal keeps its epoch, sequence, and largest
  expiry; its clock floor does not fall.
* `attach_keeps_cutoff`: continuation does not move the cutoff.
* `attach_empty_used_refused`: an empty journal is refused for a used namespace.
* `attach_fresh_is_install`: with no journal and an unused namespace, attaching is installing.
* `used_attaches_only_retained`: a used namespace is attached only by continuing
  its retained journal.
* `check_iff`: the executable check accepts exactly the allowed steps.
* `step_sound`: an accepted step is a step of the system.
* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `sessions_separated`: every lease of an earlier session expired before any
  lease of a later one was issued.
* `issue_clock_monotone`: no lease is issued under a clock earlier than one already recorded.
* `admitted_after_expiry`: while admitted, every lease of an older epoch has expired.
* `crash_stops_issuer`: a crash leaves the issuer not serving and without a clean marker.
* `unclean_start_refused`: without the clean marker a plain start is refused.
* `stopped_issuer_signs_nothing`: an issuer that is not serving accepts no command.
* `recover_beyond_recorded`: a recovery is accepted only at or beyond the
  ceiling and every recorded expiry.
* `recover_opens_new_session`: a recovery advances the session number, so it cannot be used twice.
* `strict_refuses_blind_start`: the specified rules never start on an unreviewed clock.
* `can_serve_again`: a stopped issuer can always be brought back to serving.
* `blind_restart_admits_before_expiry`: without reviewed recovery, an epoch is
  admitted while an older lease is unexpired.
* `guards_backed`: every guard is backed.
* `Inv.journal`: replacing the journal by one that keeps the sequence and
  largest expiry and admits nothing new keeps the invariant.
-/

namespace Hub.Authority.Continuation

open Hub.Authority.Issuer

/-! ## Attaching to a namespace -/

/-- Gives an issuer its journal for an authority: continue the retained one,
or install a fresh one where none exists and the namespace was never used. -/
def attach (tm : Timing) (retained : Option Journal) (used : Bool) (p : Publication)
    (r : Reading) : Except Refusal Journal :=
  match retained with
  | some j => if r.admissible tm j.clockFloor then .ok { j with clockFloor := r.observed } else .error .clock
  | none => install tm used p r

/-- A continued journal keeps its generation, decision, evidence expiry,
sequence, and largest expiry exactly, and its clock floor does not fall. -/
theorem attach_continues {tm : Timing} {j next : Journal} {used : Bool} {p : Publication}
    {r : Reading} (h : attach tm (some j) used p r = .ok next) :
    next.generation = j.generation ∧ next.decision = j.decision ∧ next.validUntil = j.validUntil ∧
      next.lastSequence = j.lastSequence ∧ next.largestExpiry = j.largestExpiry ∧
      j.clockFloor ≤ next.clockFloor := by
  simp only [attach] at h
  split at h
  · next clock =>
    simp only [Except.ok.injEq] at h
    subst h
    exact ⟨rfl, rfl, rfl, rfl, rfl, (Reading.admissible_iff.mp clock).1⟩
  · cases h

/-- Continuation does not move the cutoff: an admission after it waits for
exactly the instant recorded before. -/
theorem attach_keeps_cutoff {tm : Timing} {j next : Journal} {used : Bool} {p : Publication}
    {r : Reading} (h : attach tm (some j) used p r = .ok next) : cutoff tm next = cutoff tm j := by
  have ⟨_, _, _, _, expiry, _⟩ := attach_continues h
  simp only [cutoff, expiry]

/-- An empty journal is refused for a used namespace. -/
theorem attach_empty_used_refused (tm : Timing) (p : Publication) (r : Reading) :
    attach tm none true p r = .error .usedNamespace :=
  rfl

/-- With no journal and an unused namespace, attaching is installing. -/
theorem attach_fresh_is_install (tm : Timing) (p : Publication) (r : Reading) :
    attach tm none false p r = install tm false p r :=
  rfl

/-- A used namespace is attached only by continuing its retained journal:
whatever is accepted has that journal's sequence and largest expiry. -/
theorem used_attaches_only_retained {tm : Timing} {retained : Option Journal} {p : Publication}
    {r : Reading} {next : Journal} (h : attach tm retained true p r = .ok next) :
    ∃ j, retained = some j ∧ next.lastSequence = j.lastSequence ∧
      next.largestExpiry = j.largestExpiry ∧ next.generation = j.generation := by
  cases retained with
  | none => cases h
  | some j =>
    have ⟨generation, _, _, sequence, expiry, _⟩ := attach_continues h
    exact ⟨j, rfl, sequence, expiry, generation⟩

/-! ## Clock sessions -/

/-- Which rules the issuer follows. -/
structure Policy where
  /-- After an unclean stop, only a reviewed recovery starts the issuer. -/
  requireResolution : Bool
  deriving DecidableEq, Repr

/-- The specified rules. -/
def Policy.strict : Policy :=
  ⟨true⟩

/-- A lease and the session it was issued in. Bookkeeping. -/
structure Signed where
  /-- The clock session. -/
  session : Nat
  /-- The lease. -/
  lease : Lease
  deriving DecidableEq, Repr

/-- The issuer's journal with its clock session, the process, and time. -/
structure State where
  /-- The true instant. No actor reads it. -/
  instant : Nat
  /-- Durable: the journal. -/
  journal : Journal
  /-- Durable: the clock session number. -/
  session : Nat
  /-- Durable: the clean-shutdown marker. -/
  clean : Bool
  /-- Durable: the largest upper bound of any reading acted on. -/
  ceiling : Nat
  /-- Volatile: a process holds the session and serves. -/
  serving : Bool
  /-- Volatile: the serving process's clock is qualified. False only for a
  process started without review. -/
  trusted : Bool
  /-- Bookkeeping: the lower bound of the reading that opened the current
  session. -/
  opened : Nat
  /-- Bookkeeping: every lease committed, with its session. -/
  signed : List Signed
  deriving DecidableEq, Repr

/-- A freshly installed issuer, serving in its first session. -/
def State.init : State :=
  { instant := 0, journal := ⟨1, ⟨.blocked, 0⟩, 0, 0, 0, 0⟩, session := 0, clean := false,
    ceiling := 0, serving := true, trusted := true, opened := 0, signed := [] }

/-- One step of one actor. -/
inductive Event where
  /-- Time passes. -/
  | elapse (seconds : Nat)
  /-- Issuer: apply a publication, a denial, or an issuance. -/
  | command (c : Command)
  /-- Issuer: stop cleanly and write the marker. -/
  | shutdown
  /-- Issuer: the process dies. -/
  | crash
  /-- Issuer: start after a clean stop, in the same session. -/
  | start (r : Reading)
  /-- Operator and reviewer: open a new session after an unclean stop. -/
  | recover (r : Reading)
  /-- Issuer without the recovery rule: start after an unclean stop on its
  own clock. -/
  | blindStart
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (tm : Timing) (policy : Policy) (s : State) : Event → Prop
  | .elapse _ => True
  | .command c =>
    s.serving = true ∧ (s.trusted = true → (Revocation.readingOf c).Qualified s.instant) ∧
      (s.journal.run tm c).isOk = true
  | .shutdown => s.serving = true
  | .crash => True
  | .start r =>
    s.serving = false ∧ s.clean = true ∧ r.Qualified s.instant ∧
      r.admissible tm s.journal.clockFloor = true
  | .recover r =>
    s.serving = false ∧ s.clean = false ∧ r.Qualified s.instant ∧
      r.admissible tm s.journal.clockFloor = true ∧
      s.ceiling ≤ r.earliest ∧ s.journal.largestExpiry ≤ r.earliest
  | .blindStart => policy.requireResolution = false ∧ s.serving = false ∧ s.clean = false

/-- Whether a step may happen is decided by evaluating its guard. -/
instance (tm : Timing) (policy : Policy) (s : State) (e : Event) :
    Decidable (Allowed tm policy s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .elapse seconds => { s with instant := s.instant + seconds }
  | .command c =>
    match s.journal.run tm c with
    | .ok out =>
      { s with journal := out.transition.next,
               ceiling := max s.ceiling (Revocation.readingOf c).latest,
               signed := (out.lease.map fun l => ⟨s.session, l⟩).toList ++ s.signed }
    | .error _ => s
  | .shutdown => { s with serving := false, clean := true, trusted := true }
  | .crash => { s with serving := false }
  | .start r =>
    { s with serving := true, clean := false, trusted := true,
             journal := { s.journal with clockFloor := r.observed },
             ceiling := max s.ceiling r.latest }
  | .recover r =>
    { s with serving := true, trusted := true, session := s.session + 1,
             journal := { s.journal with clockFloor := r.observed },
             ceiling := max s.ceiling r.latest, opened := r.earliest }
  | .blindStart => { s with serving := true, trusted := false }

/-- One step of the system under a policy. -/
def Step (tm : Timing) (policy : Policy) (s t : State) : Prop :=
  ∃ e, Allowed tm policy s e ∧ t = apply tm s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- No process holds the session. -/
  | notServing
  /-- A process already holds the session. -/
  | alreadyServing
  /-- The reading is not within its stated uncertainty of the true instant. -/
  | unqualifiedClock
  /-- The journal refused the command. -/
  | journal (why : Issuer.Refusal)
  /-- Start: there is no clean-shutdown marker; a recovery is required. -/
  | uncleanSession
  /-- Recover: the session stopped cleanly; start it. -/
  | cleanSession
  /-- The reading is behind the clock floor or its uncertainty is too large. -/
  | clock
  /-- Recover: the reading has not reached the ceiling and every recorded
  expiry. -/
  | beforeRecordedExpiry
  /-- A start on an unreviewed clock is not permitted. -/
  | resolutionRequired
  deriving DecidableEq, Repr

/-- Decides whether a step may happen, and says why not. -/
def check (tm : Timing) (policy : Policy) (s : State) : Event → Except Refusal Unit
  | .elapse _ => .ok ()
  | .command c =>
    if s.serving = false then .error .notServing
    else if s.trusted = true ∧ ¬ (Revocation.readingOf c).Qualified s.instant then
      .error .unqualifiedClock
    else
      match s.journal.run tm c with
      | .ok _ => .ok ()
      | .error why => .error (.journal why)
  | .shutdown => if s.serving = true then .ok () else .error .notServing
  | .crash => .ok ()
  | .start r =>
    if s.serving = true then .error .alreadyServing
    else if s.clean = false then .error .uncleanSession
    else if ¬ r.Qualified s.instant then .error .unqualifiedClock
    else if r.admissible tm s.journal.clockFloor = false then .error .clock
    else .ok ()
  | .recover r =>
    if s.serving = true then .error .alreadyServing
    else if s.clean = true then .error .cleanSession
    else if ¬ r.Qualified s.instant then .error .unqualifiedClock
    else if r.admissible tm s.journal.clockFloor = false then .error .clock
    else if ¬ (s.ceiling ≤ r.earliest ∧ s.journal.largestExpiry ≤ r.earliest) then
      .error .beforeRecordedExpiry
    else .ok ()
  | .blindStart =>
    if policy.requireResolution = true then .error .resolutionRequired
    else if s.serving = true then .error .alreadyServing
    else if s.clean = true then .error .cleanSession
    else .ok ()

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (tm : Timing) (policy : Policy) (s : State) (e : Event) :
    check tm policy s e = .ok () ↔ Allowed tm policy s e := by
  cases e with
  | command c =>
    simp only [check, Allowed]
    cases ran : s.journal.run tm c <;> repeat' split
    all_goals simp_all [Except.isOk, Except.toBool]
  | _ =>
    simp only [check, Allowed]
    repeat' split
    all_goals simp_all

/-- The reason a step is refused, if it is. -/
def refusal (tm : Timing) (policy : Policy) (s : State) (e : Event) : Option Refusal :=
  match check tm policy s e with
  | .ok () => none
  | .error why => some why

/-- Runs one step: the state after it, or a refusal. -/
def step (tm : Timing) (policy : Policy) (s : State) (e : Event) : Except Refusal State :=
  match check tm policy s e with
  | .ok () => .ok (apply tm s e)
  | .error why => .error why

/-- An accepted step is a step of the system. -/
theorem step_sound (tm : Timing) (policy : Policy) (s : State) (e : Event) (t : State)
    (accepted : step tm policy s e = .ok t) : Step tm policy s t := by
  simp only [step] at accepted
  split at accepted
  · next ok =>
    simp only [Except.ok.injEq] at accepted
    exact ⟨e, (check_iff tm policy s e).mp ok, accepted.symm⟩
  · cases accepted

/-! ## Invariant -/

/-- What holds in every state reachable under the specified rules. -/
structure Inv (s : State) : Prop where
  /-- The serving process's clock is qualified. -/
  trusted : s.trusted = true
  /-- Every lease is counted in the journal, and was issued in a session no
  later than the current one. -/
  bound : ∀ x ∈ s.signed, x.lease.notAfter ≤ s.journal.largestExpiry ∧
    x.lease.issuedAt ≤ s.journal.clockFloor ∧ x.lease.sequence ≤ s.journal.lastSequence ∧
    x.session ≤ s.session ∧ x.lease.generation ≤ s.journal.generation
  /-- Every lease of an earlier session expired before the current session
  was opened. -/
  past : ∀ x ∈ s.signed, x.session < s.session → x.lease.notAfter ≤ s.opened
  /-- The current session was opened no later than the clock floor. -/
  openedFloor : s.opened ≤ s.journal.clockFloor
  /-- Leases of an earlier session expired before any lease of a later one
  was issued. -/
  separated : ∀ x ∈ s.signed, ∀ y ∈ s.signed, x.session < y.session →
    x.lease.notAfter ≤ y.lease.issuedAt
  /-- A later sequence number was issued at a reading no earlier. -/
  monotone : ∀ x ∈ s.signed, ∀ y ∈ s.signed, x.lease.sequence < y.lease.sequence →
    x.lease.issuedAt ≤ y.lease.issuedAt
  /-- While admitted, every lease of an older epoch has expired. -/
  closed : s.journal.standing = .admitted → ∀ x ∈ s.signed,
    x.lease.generation < s.journal.generation → x.lease.notAfter ≤ s.instant

/-- The invariant holds of a freshly installed issuer. -/
theorem Inv.init : Inv State.init :=
  { trusted := rfl
    bound := fun _ m => nomatch m
    past := fun _ m => nomatch m
    openedFloor := Nat.le_refl _
    separated := fun _ m => nomatch m
    monotone := fun _ m => nomatch m
    closed := fun _ _ m => nomatch m }

/-- Replacing the journal by one that keeps the sequence and the largest
expiry, is no lower in generation and clock floor, and is not a new
admission, keeps the invariant. -/
theorem Inv.journal {s : State} (inv : Inv s) {j : Journal} {ceiling : Nat}
    (generation : s.journal.generation ≤ j.generation)
    (sequence : j.lastSequence = s.journal.lastSequence)
    (expiry : j.largestExpiry = s.journal.largestExpiry)
    (floor : s.journal.clockFloor ≤ j.clockFloor)
    (closed : j.standing = .admitted → ∀ x ∈ s.signed, x.lease.generation < j.generation →
      x.lease.notAfter ≤ s.instant) :
    Inv { s with journal := j, ceiling := ceiling } :=
  { trusted := inv.trusted
    bound := fun x m => by
      have ⟨_, _, _, _, _⟩ := inv.bound x m
      exact ⟨by simp only [expiry]; omega, by simp only; omega, by simp only [sequence]; omega,
        by assumption, by simp only; omega⟩
    past := inv.past
    openedFloor := Nat.le_trans inv.openedFloor floor
    separated := inv.separated
    monotone := inv.monotone
    closed := closed }

/-- Every step under the specified rules preserves the invariant. -/
theorem Inv.step {tm : Timing} {s t : State} (inv : Inv s) (h : Step tm .strict s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | elapse seconds =>
    exact
      { trusted := inv.trusted, bound := inv.bound, past := inv.past, openedFloor := inv.openedFloor
        separated := inv.separated, monotone := inv.monotone
        closed := fun admitted x m older =>
          Nat.le_trans (inv.closed admitted x m older) (Nat.le_add_right _ _) }
  | command c =>
    obtain ⟨_, qualified, accepted⟩ := allowed
    have qualified := qualified inv.trusted
    cases ran : s.journal.run tm c with
    | error why => simp [ran, Except.isOk, Except.toBool] at accepted
    | ok out =>
      simp only [apply, ran]
      rcases run_cases ran with ⟨p, r, rfl, ok, rfl⟩ | ⟨p, remote, r, rfl, ok, rfl⟩ |
        ⟨head, cohort, purposes, keyId, requested, r, rfl, ok, rfl⟩
      · have ⟨generation, _, _, floor⟩ := run_monotone ran
        refine inv.journal generation rfl rfl floor fun admitted x m _ => ?_
        have ⟨_, reached0, _⟩ := ok.2.2.2.2 admitted
        have reached : s.journal.largestExpiry + tm.dispatchPause ≤ r.earliest :=
          of_decide_eq_true reached0
        have early := Reading.earliest_le_instant qualified
        simp only [Revocation.readingOf] at early
        have := (inv.bound x m).1
        omega
      · have ⟨generation, _, _, floor⟩ := run_monotone ran
        exact inv.journal generation rfl rfl floor fun admitted => absurd admitted ok.2.1
      · have spec := issue_spec ok cohort purposes keyId
        have ⟨floor, _, _⟩ := Reading.admissible_iff.mp ok.2.2.1
        have fresh : ∀ x ∈ s.signed, x.lease.issuedAt ≤ r.observed ∧
            x.lease.sequence < s.journal.lastSequence + 1 := fun x m => by
          have ⟨_, _, _, _, _⟩ := inv.bound x m
          exact ⟨by omega, by omega⟩
        simp only [Option.map_some, Option.toList, List.cons_append, List.nil_append]
        refine ⟨inv.trusted, fun x m => ?_, fun x m earlier => ?_, ?_, fun x mx y my earlier => ?_,
          fun x mx y my earlier => ?_, fun _ x m older => ?_⟩
        · rcases List.mem_cons.mp m with rfl | old
          · exact ⟨spec.2.2.2.2.2.1, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
          · have ⟨_, _, _, _, _⟩ := inv.bound x old
            simp only [Journal.issued]
            exact ⟨by omega, by omega, by omega, by assumption, by assumption⟩
        · rcases List.mem_cons.mp m with rfl | old
          · exact absurd earlier (Nat.lt_irrefl _)
          · exact inv.past x old earlier
        · exact Nat.le_trans inv.openedFloor floor
        · rcases List.mem_cons.mp mx with rfl | oldX <;> rcases List.mem_cons.mp my with rfl | oldY
          · exact absurd earlier (Nat.lt_irrefl _)
          · have := (inv.bound y oldY).2.2.2.1
            simp only at earlier
            omega
          · have := inv.past x oldX earlier
            have := inv.openedFloor
            show x.lease.notAfter ≤ r.observed
            omega
          · exact inv.separated x oldX y oldY earlier
        · rcases List.mem_cons.mp mx with rfl | oldX <;> rcases List.mem_cons.mp my with rfl | oldY
          · exact Nat.le_refl _
          · have := (fresh y oldY).2
            simp only [leaseOf] at earlier
            omega
          · exact (fresh x oldX).1
          · exact inv.monotone x oldX y oldY earlier
        · rcases List.mem_cons.mp m with rfl | old
          · exact absurd older (Nat.lt_irrefl _)
          · exact inv.closed ok.1 x old older
  | shutdown =>
    exact ⟨rfl, inv.bound, inv.past, inv.openedFloor, inv.separated, inv.monotone, inv.closed⟩
  | crash =>
    exact ⟨inv.trusted, inv.bound, inv.past, inv.openedFloor, inv.separated, inv.monotone,
      inv.closed⟩
  | start r =>
    have ⟨floor, _, _⟩ := Reading.admissible_iff.mp allowed.2.2.2
    have moved := inv.journal (j := { s.journal with clockFloor := r.observed })
      (ceiling := max s.ceiling r.latest) (Nat.le_refl _) rfl rfl floor inv.closed
    exact ⟨rfl, moved.bound, moved.past, moved.openedFloor, moved.separated, moved.monotone,
      moved.closed⟩
  | recover r =>
    obtain ⟨_, _, _, clock, _, expired⟩ := allowed
    have ⟨floor, _, _⟩ := Reading.admissible_iff.mp clock
    refine ⟨rfl, fun x m => ?_, fun x m _ => ?_, ?_, inv.separated, inv.monotone, inv.closed⟩
    · have ⟨e1, e2, e3, e4, e5⟩ := inv.bound x m
      exact ⟨e1, Nat.le_trans e2 floor, e3, Nat.le_succ_of_le e4, e5⟩
    · exact Nat.le_trans (inv.bound x m).1 expired
    · show r.earliest ≤ r.observed
      simp only [Reading.earliest]
      omega
  | blindStart => exact absurd allowed.1 (by simp [Policy.strict])

/-- The invariant holds in every state reachable under the specified rules. -/
theorem Inv.reach {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s) : Inv s :=
  Star.invariant (inv := Inv) (fun _ _ kept h => Inv.step kept h) run Inv.init

/-! ## What sessions guarantee -/

/-- Every lease of an earlier clock session expired, by its own stated
expiry, before any lease of a later session was issued: nothing signed under
a clock that was lost overlaps anything signed under its successor. -/
theorem sessions_separated {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    {x y : Signed} (inX : x ∈ s.signed) (inY : y ∈ s.signed) (earlier : x.session < y.session) :
    x.lease.notAfter ≤ y.lease.issuedAt :=
  (Inv.reach run).separated x inX y inY earlier

/-- No lease is issued under a clock earlier than one already recorded: a
lease with a larger sequence number carries an issue time no earlier, across
restarts and recoveries. -/
theorem issue_clock_monotone {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    {x y : Signed} (inX : x ∈ s.signed) (inY : y ∈ s.signed)
    (earlier : x.lease.sequence < y.lease.sequence) : x.lease.issuedAt ≤ y.lease.issuedAt :=
  (Inv.reach run).monotone x inX y inY earlier

/-- While the journal is admitted, every lease of an older epoch has expired
at the true instant. -/
theorem admitted_after_expiry {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    (admitted : s.journal.standing = .admitted) {x : Signed} (member : x ∈ s.signed)
    (older : x.lease.generation < s.journal.generation) : x.lease.notAfter ≤ s.instant :=
  (Inv.reach run).closed admitted x member older

/-- A crash leaves the issuer not serving, and writes no clean marker. -/
theorem crash_stops_issuer (tm : Timing) (s : State) :
    (apply tm s .crash).serving = false ∧ (apply tm s .crash).clean = s.clean ∧
      (apply tm s .crash).journal = s.journal :=
  ⟨rfl, rfl, rfl⟩

/-- Without the clean-shutdown marker a plain start is refused. -/
theorem unclean_start_refused {tm : Timing} {policy : Policy} {s : State} (unclean : s.clean = false)
    (r : Reading) : ¬ Allowed tm policy s (.start r) := by
  intro ⟨_, clean, _⟩
  rw [unclean] at clean
  cases clean

/-- An issuer that is not serving accepts no command: after a crash nothing
is published, denied, or issued until a start or a recovery. -/
theorem stopped_issuer_signs_nothing {tm : Timing} {policy : Policy} {s : State}
    (stopped : s.serving = false) (c : Command) : ¬ Allowed tm policy s (.command c) := by
  intro ⟨serving, _⟩
  rw [stopped] at serving
  cases serving

/-- A recovery is accepted only when the earliest the true instant can be has
reached the ceiling and the largest expiry ever issued, so every lease
already issued has expired. -/
theorem recover_beyond_recorded {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    {r : Reading} (allowed : Allowed tm .strict s (.recover r)) :
    s.ceiling ≤ r.earliest ∧ s.journal.largestExpiry ≤ r.earliest ∧
      ∀ x ∈ s.signed, x.lease.notAfter ≤ s.instant := by
  obtain ⟨_, _, qualified, _, ceiling, expired⟩ := allowed
  refine ⟨ceiling, expired, fun x m => ?_⟩
  have := ((Inv.reach run).bound x m).1
  have := Reading.earliest_le_instant qualified
  omega

/-- A recovery advances the session number in the same write, so it names a
session that is no longer current the moment it is used. -/
theorem recover_opens_new_session (tm : Timing) (s : State) (r : Reading) :
    (apply tm s (.recover r)).session = s.session + 1 ∧
      (apply tm s (.recover r)).journal.lastSequence = s.journal.lastSequence ∧
      (apply tm s (.recover r)).journal.largestExpiry = s.journal.largestExpiry :=
  ⟨rfl, rfl, rfl⟩

/-- The specified rules never start an issuer on an unreviewed clock. -/
theorem strict_refuses_blind_start (tm : Timing) (s : State) : ¬ Allowed tm .strict s .blindStart :=
  fun allowed => absurd allowed.1 (by simp [Policy.strict])

/-- A stopped issuer can always be brought back to serving: by a start after
a clean stop, or by a recovery once time has passed the ceiling and every
recorded expiry. -/
theorem can_serve_again {tm : Timing} (s : State) :
    CanReach (Step tm .strict) (fun t => t.serving = true) s := by
  by_cases serving : s.serving = true
  · exact .now serving
  · have stopped : s.serving = false := by simpa using serving
    let wait := s.ceiling + s.journal.largestExpiry + s.journal.clockFloor
    let waited : State := { s with instant := s.instant + wait }
    have elapsed : Step tm .strict s waited := ⟨.elapse wait, trivial, rfl⟩
    have clock : (Reading.exact waited.instant).admissible tm waited.journal.clockFloor = true :=
      Reading.exact_admissible tm (by show s.journal.clockFloor ≤ s.instant + wait; omega)
    by_cases clean : s.clean = true
    · exact .after elapsed (.after
        ⟨.start (Reading.exact waited.instant), ⟨stopped, clean, Reading.exact_qualified _, clock⟩,
          rfl⟩ (.now rfl))
    · have unclean : s.clean = false := by simpa using clean
      exact .after elapsed (.after
        ⟨.recover (Reading.exact waited.instant),
          ⟨stopped, unclean, Reading.exact_qualified _, clock,
            by show s.ceiling ≤ s.instant + wait - 0; omega,
            by show s.journal.largestExpiry ≤ s.instant + wait - 0; omega⟩, rfl⟩ (.now rfl))

/-! ## Counterexample: starting again without review -/

/-- An issuer that may start after a crash on its own clock. -/
def Policy.blind : Policy :=
  ⟨false⟩

/-- A lease good until instant 100 is issued and the authority is denied.
The issuer crashes and starts again with a clock that reads 1000 while the
true instant is still 10. It finds the cutoff of 105 long past and admits
generation four. -/
def blindScenario : List Event :=
  [ .elapse 10,
    .command (.publish Revocation.firstAdmission ⟨10, 0⟩),
    .command (.issue ⟨2, ⟨.admitted, 1⟩⟩ 0 [] 0 100 ⟨10, 0⟩),
    .command (.publish Revocation.denial ⟨10, 0⟩),
    .crash,
    .blindStart,
    .command (.publish ⟨4, ⟨.admitted, 3⟩, 3, some ⟨.blocked, 2⟩, 5000, []⟩ ⟨1000, 0⟩) ]

/-- Without a reviewed recovery an epoch is admitted while a lease of an
older epoch has not expired: generation four is admitted at instant 10, and
the lease of generation two is good until 100. -/
theorem blind_restart_admits_before_expiry :
    ∃ t, Star (Step .standard .blind) State.init t ∧ t.journal.standing = .admitted ∧
      ∃ x ∈ t.signed, x.lease.generation < t.journal.generation ∧ t.instant < x.lease.notAfter := by
  refine ⟨runWith (step .standard .blind) State.init blindScenario,
    runWith_reaches (step_sound _ _) _ _, ?_, ⟨0, Revocation.scenarioLease⟩, ?_, ?_, ?_⟩ <;> decide

/-! ## Guard backing -/

/-- What backs each guard: all of them read the journal's own row and are
part of the compare-and-swap that writes it. -/
def guards : List Hub.Sql.GuardDecl :=
  [ { transition := "attach", guard := "no journal exists, or the retained one is continued",
      backing := .uniqueKey, row := "issuer journal (singleton)" },
    { transition := "start", guard := "the clean-shutdown marker names this session and head",
      backing := .compareAndSwap, row := "issuer journal (session, marker)" },
    { transition := "recover", guard := "the session is the one the review names",
      backing := .compareAndSwap, row := "issuer journal (session)" },
    { transition := "recover", guard := "the reading has reached the ceiling and the largest expiry",
      backing := .compareAndSwap, row := "issuer journal (ceiling, largest expiry)" },
    { transition := "command", guard := "the writer holds the current session",
      backing := .compareAndSwap, row := "issuer journal (session)" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Authority.Continuation
