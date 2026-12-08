import Hub.Authority.Issuer

/-!
# Bounded revocation

Denying an authority stops the issuer at once, but leases already signed are
out of its hands: any guard holding one may still admit work until the lease
expires, and nothing can reach every guard in time. The design accepts that
window and bounds it. This module is the system in which the bound is
proved: the issuer's journal, the leases in circulation, the guards that
check them, and time.

**Actors and clocks.** The model has a true `instant` that advances and that
no actor reads. The issuer and each guard act on their own `Reading`, and the
platform assumption is that a reading is `Reading.Qualified`: the instant
lies within its stated uncertainty. Two such readings differ by at most
`Timing.skew` (`Reading.qualified_agree`).

**The steps.**

* `command`: the issuer applies a publication, a denial, or an issuance to
  its journal (`Issuer.Journal.run`). An issuance writes the journal and
  leaves the unsigned lease *prepared*: nothing has left the issuer yet.
* `release`: the issuer signs a prepared lease and returns it, provided the
  journal is still admitted at the lease's generation. This is the
  implementation's second journal comparison before the token bytes return.
* `crash`: the issuer loses its prepared leases. The journal keeps their
  sequence numbers and expiries.
* `check`: a guard holding a released lease reads its clock and finds the
  lease timely (`Lease.timely`).
* `dispatch`: the guard calls the provider for a check it made. The second
  platform assumption is the guard of this step: the call happens no more
  than `Timing.dispatchPause` after the check.
* `elapse`: time passes.

**What is proved.** In every reachable state:

* every provider call made under a lease happened strictly before the
  journal's cutoff (`dispatch_before_cutoff`), and while the authority is
  denied the cutoff does not move (`denied_cutoff_fixed`), so after a denial
  no new dispatch is admitted at or after the cutoff recorded at the denial
  (`bounded_revocation`);
* every dispatch under an older epoch happened strictly before any later
  epoch was admitted (`no_epoch_overlap`), and once a later epoch is admitted
  no lease of an older one can pass a guard's time check
  (`old_epoch_cannot_validate`). This is what the re-admission rule buys;
* sequence numbers are never reused, across crashes and epochs
  (`sequence_never_reused`).

**What is not claimed.** A dispatch before the cutoff can still be in flight
at the provider after it. "Cutoff reached" is not "work drained"; the outcome
of each request belongs to its key's guard (`Hub.Effect`).

**Counterexamples.** `Policy` switches off one rule at a time.
`early_reopen_overlaps`: admitting before the cutoff lets an old lease
dispatch after the new epoch opened. `unpersisted_token_exceeds_cutoff`: an
issuer that returns a token before its journal write is durable, and then
crashes, has a lease in circulation that the recorded cutoff does not cover.

## Theorems

* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `Inv.journal`, `Inv.opened`, `Inv.prepared`, `Inv.tokens_subset`: the
  invariant survives a journal that only grows, an admission after the cutoff, a
  newly prepared lease, and the loss or return of prepared leases.
* `step_sound`: an accepted step is a step of the system.
* `dispatch_before_cutoff`: every dispatch happened strictly before the journal's cutoff.
* `denied_cutoff_fixed`: while the authority is denied, no step moves the cutoff.
* `bounded_revocation`: while the authority is denied, a dispatch is possible
  only strictly before the cutoff.
* `no_epoch_overlap`: every dispatch of an older epoch precedes the admission of every later epoch.
* `old_epoch_cannot_validate`: after a later epoch is admitted, no older lease
  passes a guard's time check.
* `sequence_never_reused`: two leases with one sequence number are the same lease.
* `step_history_monotone`: no step lowers the sequence or the largest expiry.
* `crash_consumes_sequence`: a crash keeps the journal, so a lost token's
  sequence and expiry stay counted.
* `denial_stops_issuance`: while denied, nothing is issued and no prepared lease is released.
* `issued_within_journal`: every lease in circulation is counted in the journal.
* `early_reopen_overlaps`: without the cutoff rule, two epochs overlap.
* `unpersisted_token_exceeds_cutoff`: without persisting first, a dispatch lands
  at or after the recorded cutoff.
-/

namespace Hub.Authority.Revocation

open Hub.Authority.Issuer

/-! ## State -/

/-- A guard found a lease timely and has not yet called the provider. -/
structure Check where
  /-- The generation of the lease. -/
  generation : Nat
  /-- The lease's expiry. -/
  notAfter : Nat
  /-- The instant of the check. -/
  checkedAt : Nat
  deriving DecidableEq, Repr

/-- A provider call made under a lease. Bookkeeping for the theorems. -/
structure Dispatch where
  /-- The generation of the lease. -/
  generation : Nat
  /-- The lease's expiry. -/
  notAfter : Nat
  /-- The instant of the call. -/
  sentAt : Nat
  deriving DecidableEq, Repr

/-- An admission of a generation by the issuer. Bookkeeping for the
theorems. -/
structure Opening where
  /-- The admitted generation. -/
  generation : Nat
  /-- The instant it was admitted. -/
  openedAt : Nat
  deriving DecidableEq, Repr

/-- Which rules the issuer follows. The specification is `Policy.strict`; the
others exist for the counterexamples. -/
structure Policy where
  /-- An admission waits for the cutoff. -/
  requireCutoff : Bool
  /-- A lease is written to the journal before it is returned. -/
  persistFirst : Bool
  deriving DecidableEq, Repr

/-- The specified rules. -/
def Policy.strict : Policy :=
  ⟨true, true⟩

/-- The issuer, the leases, the guards, and time. -/
structure State where
  /-- The true instant. No actor reads it. -/
  instant : Nat
  /-- Issuer, durable: the journal. -/
  journal : Journal
  /-- Issuer, volatile: leases written to the journal and not yet returned. -/
  prepared : List Lease
  /-- Every lease returned to a caller. -/
  issued : List Lease
  /-- Guards, volatile: time checks passed and not yet acted on. -/
  checks : List Check
  /-- Bookkeeping: every provider call made under a lease. -/
  dispatches : List Dispatch
  /-- Bookkeeping: every admission. -/
  openings : List Opening
  deriving DecidableEq, Repr

/-- A freshly installed issuer: generation one, blocked, nothing issued. -/
def State.init : State :=
  { instant := 0, journal := ⟨1, ⟨.blocked, 0⟩, 0, 0, 0, 0⟩, prepared := [], issued := [],
    checks := [], dispatches := [], openings := [] }

/-- Every lease the journal has committed: prepared or returned. -/
def State.tokens (s : State) : List Lease :=
  s.prepared ++ s.issued

/-! ## Steps -/

/-- One step of one actor. -/
inductive Event where
  /-- Time passes. -/
  | elapse (seconds : Nat)
  /-- Issuer: apply a publication, a denial, or an issuance to the journal. -/
  | command (c : Command)
  /-- Issuer: sign and return a prepared lease. -/
  | release (l : Lease)
  /-- Issuer: the process dies; prepared leases are lost. -/
  | crash
  /-- Guard: find a released lease timely at the guard's own reading. -/
  | check (l : Lease) (r : Reading)
  /-- Guard: call the provider for a check it made. -/
  | dispatch (c : Check)
  /-- Issuer without the cutoff rule: admit a blocked journal at once. -/
  | forceOpen (p : Publication) (r : Reading)
  /-- Issuer without persist-first: return a lease, then crash before the
  journal write. -/
  | leak (requested : Nat) (r : Reading)
  deriving DecidableEq, Repr

/-- The reading a command was decided on. -/
def readingOf : Command → Reading
  | .publish _ r => r
  | .denyGap _ _ r => r
  | .issue _ _ _ _ _ r => r

/-- The admission a command makes, if it makes one. -/
def admissionsOf : Command → Nat → List Opening
  | .publish p _, instant => if p.decision.standing = .admitted then [⟨p.generation, instant⟩] else []
  | .denyGap _ _ _, _ => []
  | .issue _ _ _ _ _ _, _ => []

/-- When a step may happen. -/
def Allowed (tm : Timing) (policy : Policy) (s : State) : Event → Prop
  | .elapse _ => True
  | .command c => (readingOf c).Qualified s.instant ∧ (s.journal.run tm c).isOk = true
  | .release l =>
    l ∈ s.prepared ∧ s.journal.standing = .admitted ∧ s.journal.generation = l.generation
  | .crash => True
  | .check l r => l ∈ s.issued ∧ r.Qualified s.instant ∧ l.timely r = true
  | .dispatch c => c ∈ s.checks ∧ s.instant ≤ c.checkedAt + tm.dispatchPause
  | .forceOpen p _ =>
    policy.requireCutoff = false ∧ s.journal.standing = .blocked ∧
      p.decision.standing = .admitted ∧ p.generation = s.journal.generation + 1
  | .leak requested r =>
    policy.persistFirst = false ∧ r.Qualified s.instant ∧
      issueRefusal tm s.journal s.journal.mark requested r = none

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
      { s with journal := out.transition.next, prepared := out.lease.toList ++ s.prepared,
               openings := admissionsOf c s.instant ++ s.openings }
    | .error _ => s
  | .release l => { s with issued := l :: s.issued }
  | .crash => { s with prepared := [] }
  | .check l _ => { s with checks := ⟨l.generation, l.notAfter, s.instant⟩ :: s.checks }
  | .dispatch c => { s with dispatches := ⟨c.generation, c.notAfter, s.instant⟩ :: s.dispatches }
  | .forceOpen p r =>
    { s with journal := s.journal.advance p r,
             openings := ⟨p.generation, s.instant⟩ :: s.openings }
  | .leak requested r => { s with issued := leaseOf tm s.journal 0 [] 0 requested r :: s.issued }

/-- One step of the system under a policy. -/
def Step (tm : Timing) (policy : Policy) (s t : State) : Prop :=
  ∃ e, Allowed tm policy s e ∧ t = apply tm s e

/-- Runs one step: the state after it, or a refusal. -/
def step (tm : Timing) (policy : Policy) (s : State) (e : Event) : Except Unit State :=
  if Allowed tm policy s e then .ok (apply tm s e) else .error ()

/-- An accepted step is a step of the system. -/
theorem step_sound (tm : Timing) (policy : Policy) (s : State) (e : Event) (t : State)
    (accepted : step tm policy s e = .ok t) : Step tm policy s t := by
  simp only [step] at accepted
  split at accepted
  · next allowed =>
    simp only [Except.ok.injEq] at accepted
    exact ⟨e, allowed, accepted.symm⟩
  · cases accepted

/-! ## Invariant -/

/-- What holds in every state reachable under the specified rules. -/
structure Inv (tm : Timing) (s : State) : Prop where
  /-- The journal is installed. -/
  installed : 0 < s.journal.generation
  /-- Every committed lease is counted in the journal: its expiry, its
  sequence, and its generation are within the journal's. -/
  bound : ∀ l ∈ s.tokens, l.notAfter ≤ s.journal.largestExpiry ∧
    l.sequence ≤ s.journal.lastSequence ∧ l.generation ≤ s.journal.generation
  /-- Two committed leases with one sequence number are one lease. -/
  distinct : ∀ l ∈ s.tokens, ∀ l' ∈ s.tokens, l.sequence = l'.sequence → l = l'
  /-- A pending check was made before its lease expired, and the lease is
  counted in the journal. -/
  checks : ∀ c ∈ s.checks, c.checkedAt < c.notAfter ∧ c.notAfter ≤ s.journal.largestExpiry
  /-- A dispatch happened less than the dispatch pause after its lease's
  expiry, and the lease is counted in the journal. -/
  dispatches : ∀ d ∈ s.dispatches,
    d.sentAt < d.notAfter + tm.dispatchPause ∧ d.notAfter ≤ s.journal.largestExpiry
  /-- An admission happened no later than now, at a generation the journal
  has reached. -/
  openings : ∀ a ∈ s.openings, a.openedAt ≤ s.instant ∧ a.generation ≤ s.journal.generation
  /-- When a generation was admitted, every lease of an older generation was
  past its expiry by the dispatch pause. -/
  leasesClosed : ∀ a ∈ s.openings, ∀ l ∈ s.tokens,
    l.generation < a.generation → l.notAfter + tm.dispatchPause ≤ a.openedAt
  /-- The same for every pending check of an older generation. -/
  checksClosed : ∀ a ∈ s.openings, ∀ c ∈ s.checks,
    c.generation < a.generation → c.notAfter + tm.dispatchPause ≤ a.openedAt
  /-- Every dispatch of an older generation happened strictly before the
  admission. -/
  separated : ∀ a ∈ s.openings, ∀ d ∈ s.dispatches,
    d.generation < a.generation → d.sentAt < a.openedAt

/-- The invariant holds of a freshly installed issuer. -/
theorem Inv.init (tm : Timing) : Inv tm State.init :=
  { installed := Nat.one_pos
    bound := fun _ m => by cases m
    distinct := fun _ m => by cases m
    checks := fun _ m => by cases m
    dispatches := fun _ m => by cases m
    openings := fun _ m => by cases m
    leasesClosed := fun _ m => by cases m
    checksClosed := fun _ m => by cases m
    separated := fun _ m => by cases m }

/-- Replacing the journal by one that is no lower in generation, sequence,
and largest expiry keeps the invariant. -/
theorem Inv.journal {tm : Timing} {s : State} (inv : Inv tm s) {j : Journal}
    (generation : s.journal.generation ≤ j.generation)
    (sequence : s.journal.lastSequence ≤ j.lastSequence)
    (expiry : s.journal.largestExpiry ≤ j.largestExpiry) : Inv tm { s with journal := j } :=
  { installed := Nat.lt_of_lt_of_le inv.installed generation
    bound := fun l m => by
      have ⟨_, _, _⟩ := inv.bound l m
      exact ⟨by simp only; omega, by simp only; omega, by simp only; omega⟩
    distinct := inv.distinct
    checks := fun c m => ⟨(inv.checks c m).1, Nat.le_trans (inv.checks c m).2 expiry⟩
    dispatches := fun d m => ⟨(inv.dispatches d m).1, Nat.le_trans (inv.dispatches d m).2 expiry⟩
    openings := fun a m => ⟨(inv.openings a m).1, Nat.le_trans (inv.openings a m).2 generation⟩
    leasesClosed := inv.leasesClosed
    checksClosed := inv.checksClosed
    separated := inv.separated }

/-- Recording an admission at the current instant keeps the invariant when
the cutoff has been reached. -/
theorem Inv.opened {tm : Timing} {s : State} (inv : Inv tm s) {generation : Nat}
    (reached : cutoff tm s.journal ≤ s.instant) (within : generation ≤ s.journal.generation) :
    Inv tm { s with openings := ⟨generation, s.instant⟩ :: s.openings } := by
  simp only [cutoff] at reached
  refine ⟨inv.installed, inv.bound, inv.distinct, inv.checks, inv.dispatches, ?_, ?_, ?_, ?_⟩
  · intro a m
    rcases List.mem_cons.mp m with rfl | old
    · exact ⟨Nat.le_refl _, within⟩
    · exact inv.openings a old
  · intro a m l inL older
    rcases List.mem_cons.mp m with rfl | old
    · have := (inv.bound l inL).1
      show l.notAfter + tm.dispatchPause ≤ s.instant
      omega
    · exact inv.leasesClosed a old l inL older
  · intro a m c inC older
    rcases List.mem_cons.mp m with rfl | old
    · have := (inv.checks c inC).2
      show c.notAfter + tm.dispatchPause ≤ s.instant
      omega
    · exact inv.checksClosed a old c inC older
  · intro a m d inD older
    rcases List.mem_cons.mp m with rfl | old
    · have ⟨_, _⟩ := inv.dispatches d inD
      show d.sentAt < s.instant
      omega
    · exact inv.separated a old d inD older

/-- Adding a prepared lease keeps the invariant when the lease is counted in
the journal, belongs to the journal's generation, and has a sequence number
above every committed lease's. -/
theorem Inv.prepared {tm : Timing} {s : State} (inv : Inv tm s) {l : Lease}
    (expiry : l.notAfter ≤ s.journal.largestExpiry) (sequence : l.sequence ≤ s.journal.lastSequence)
    (generation : l.generation = s.journal.generation)
    (fresh : ∀ l' ∈ s.tokens, l'.sequence < l.sequence) :
    Inv tm { s with prepared := l :: s.prepared } := by
  refine ⟨inv.installed, ?_, ?_, inv.checks, inv.dispatches, inv.openings, ?_, inv.checksClosed,
    inv.separated⟩
  · intro x m
    rcases List.mem_cons.mp m with rfl | old
    · exact ⟨expiry, sequence, Nat.le_of_eq generation⟩
    · exact inv.bound x old
  · intro x inX y inY same
    rcases List.mem_cons.mp inX with rfl | oldX <;> rcases List.mem_cons.mp inY with rfl | oldY
    · rfl
    · have := fresh y oldY; omega
    · have := fresh x oldX; omega
    · exact inv.distinct x oldX y oldY same
  · intro a inA x m older
    rcases List.mem_cons.mp m with rfl | old
    · have := (inv.openings a inA).2
      omega
    · exact inv.leasesClosed a inA x old older

/-- Replacing the prepared and returned leases by leases that were already
committed keeps the invariant. -/
theorem Inv.tokens_subset {tm : Timing} {s : State} (inv : Inv tm s) {prepared issued : List Lease}
    (subset : ∀ l ∈ prepared ++ issued, l ∈ s.tokens) :
    Inv tm { s with prepared := prepared, issued := issued } :=
  { installed := inv.installed
    bound := fun l m => inv.bound l (subset l m)
    distinct := fun l m l' m' => inv.distinct l (subset l m) l' (subset l' m')
    checks := inv.checks
    dispatches := inv.dispatches
    openings := inv.openings
    leasesClosed := fun a inA l m => inv.leasesClosed a inA l (subset l m)
    checksClosed := inv.checksClosed
    separated := inv.separated }

/-- Every step under the specified rules preserves the invariant. -/
theorem Inv.step {tm : Timing} {s t : State} (inv : Inv tm s) (h : Step tm .strict s t) :
    Inv tm t := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | elapse seconds =>
    refine ⟨inv.installed, inv.bound, inv.distinct, inv.checks, inv.dispatches, fun a m => ?_,
      inv.leasesClosed, inv.checksClosed, inv.separated⟩
    exact ⟨Nat.le_trans (inv.openings a m).1 (Nat.le_add_right _ _), (inv.openings a m).2⟩
  | command c =>
    obtain ⟨qualified, accepted⟩ := allowed
    cases ran : s.journal.run tm c with
    | error why => simp [ran, Except.isOk, Except.toBool] at accepted
    | ok out =>
      have ⟨generation, sequence, expiry, _⟩ := run_monotone ran
      simp only [apply, ran]
      rcases run_cases ran with ⟨p, r, rfl, ok, rfl⟩ | ⟨p, remote, r, rfl, ok, rfl⟩ |
        ⟨head, cohort, purposes, keyId, requested, r, rfl, ok, rfl⟩
      · by_cases admitted : p.decision.standing = .admitted
        · have ⟨_, reached, _⟩ := ok.2.2.2.2 admitted
          simp only [cutoffReached, decide_eq_true_eq] at reached
          have early := Reading.earliest_le_instant qualified
          simp only [readingOf] at early
          simp only [admissionsOf, admitted, ite_true, Option.toList, List.nil_append, List.cons_append]
          exact (inv.journal generation sequence expiry).opened
            (generation := p.generation) (by simp only [cutoff] at reached ⊢; exact Nat.le_trans reached early)
            (Nat.le_refl _)
        · simp only [admissionsOf, admitted, ite_false, Option.toList, List.nil_append]
          exact inv.journal generation sequence expiry
      · simp only [admissionsOf, Option.toList, List.nil_append]
        exact inv.journal generation sequence expiry
      · have spec := issue_spec ok cohort purposes keyId
        simp only [admissionsOf, Option.toList, List.nil_append, List.cons_append]
        refine (inv.journal generation sequence expiry).prepared spec.2.2.2.2.2.1 ?_ spec.1 ?_
        · simp only [leaseOf, Journal.issued]
          exact Nat.le_refl _
        · intro l' m
          have := (inv.bound l' m).2.1
          simp only [leaseOf]
          omega
  | release l =>
    refine inv.tokens_subset (prepared := s.prepared) (issued := l :: s.issued) fun x m => ?_
    simp only [State.tokens, List.mem_append, List.mem_cons] at m ⊢
    rcases m with old | rfl | old
    · exact .inl old
    · exact .inl allowed.1
    · exact .inr old
  | crash =>
    refine inv.tokens_subset (prepared := []) (issued := s.issued) fun x m => ?_
    simp only [State.tokens, List.mem_append] at m ⊢
    exact .inr (by simpa using m)
  | check l r =>
    obtain ⟨member, qualified, timely⟩ := allowed
    have live := Lease.timely_live timely qualified
    have inTokens : l ∈ s.tokens := List.mem_append_right _ member
    refine ⟨inv.installed, inv.bound, inv.distinct, ?_, inv.dispatches, inv.openings,
      inv.leasesClosed, ?_, inv.separated⟩
    · intro c m
      rcases List.mem_cons.mp m with rfl | old
      · exact ⟨live, (inv.bound l inTokens).1⟩
      · exact inv.checks c old
    · intro a inA c m older
      rcases List.mem_cons.mp m with rfl | old
      · exact inv.leasesClosed a inA l inTokens older
      · exact inv.checksClosed a inA c old older
  | dispatch c =>
    obtain ⟨member, soon⟩ := allowed
    have ⟨before, counted⟩ := inv.checks c member
    refine ⟨inv.installed, inv.bound, inv.distinct, inv.checks, ?_, inv.openings,
      inv.leasesClosed, inv.checksClosed, ?_⟩
    · intro d m
      rcases List.mem_cons.mp m with rfl | old
      · exact ⟨by show s.instant < c.notAfter + tm.dispatchPause; omega, counted⟩
      · exact inv.dispatches d old
    · intro a inA d m older
      rcases List.mem_cons.mp m with rfl | old
      · have := inv.checksClosed a inA c member older
        have := (inv.openings a inA).1
        omega
      · exact inv.separated a inA d old older
  | forceOpen p r => exact absurd allowed.1 (by simp [Policy.strict])
  | leak requested r => exact absurd allowed.1 (by simp [Policy.strict])

/-- The invariant holds in every state reachable under the specified rules. -/
theorem Inv.reach {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s) :
    Inv tm s :=
  Star.invariant (inv := Inv tm) (fun _ _ kept h => Inv.step kept h) run (Inv.init tm)

/-! ## Bounded revocation -/

/-- Every provider call made under a lease happened strictly before the
journal's cutoff. -/
theorem dispatch_before_cutoff {tm : Timing} {s : State}
    (run : Star (Step tm .strict) State.init s) {d : Dispatch} (member : d ∈ s.dispatches) :
    d.sentAt < cutoff tm s.journal := by
  have ⟨_, _⟩ := (Inv.reach run).dispatches d member
  simp only [cutoff]
  omega

/-- While the authority is denied, no step moves the cutoff: the cutoff is
recorded at the denial and stays until the authority is admitted again. -/
theorem denied_cutoff_fixed {tm : Timing} {s t : State} (h : Step tm .strict s t)
    (denied : s.journal.standing ≠ .admitted) : cutoff tm t.journal = cutoff tm s.journal := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | command c =>
    cases ran : s.journal.run tm c with
    | error why => simp [apply, ran]
    | ok out =>
      simp only [apply, ran]
      rcases run_cases ran with ⟨p, r, _, _, rfl⟩ | ⟨p, remote, r, _, _, rfl⟩ |
        ⟨_, _, _, _, _, _, _, ok, _⟩
      · rfl
      · rfl
      · exact absurd ok.1 denied
  | forceOpen p r => exact absurd allowed.1 (by simp [Policy.strict])
  | _ => rfl

/-- Bounded revocation. While the authority is denied, a guard can make a
provider call under a lease only strictly before the recorded cutoff: the
largest expiry the issuer ever committed, plus the dispatch pause. The two
assumptions are the guards of the steps involved: the guard's reading was
qualified when it checked the lease, and it called the provider within the
dispatch pause of that check. -/
theorem bounded_revocation {tm : Timing} {s : State}
    (run : Star (Step tm .strict) State.init s) {c : Check}
    (allowed : Allowed tm .strict s (.dispatch c)) : s.instant < cutoff tm s.journal := by
  have ⟨_, _⟩ := (Inv.reach run).checks c allowed.1
  have := allowed.2
  simp only [cutoff]
  omega

/-- No two epochs dispatch at once: every provider call made under a lease of
an older generation happened strictly before any later generation was
admitted. -/
theorem no_epoch_overlap {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    {d : Dispatch} {a : Opening} (inD : d ∈ s.dispatches) (inA : a ∈ s.openings)
    (older : d.generation < a.generation) : d.sentAt < a.openedAt :=
  (Inv.reach run).separated a inA d inD older

/-- Once a later generation has been admitted, no lease of an older
generation passes a guard's time check, at any qualified reading. -/
theorem old_epoch_cannot_validate {tm : Timing} {s : State}
    (run : Star (Step tm .strict) State.init s) {a : Opening} (inA : a ∈ s.openings) {l : Lease}
    (older : l.generation < a.generation) (r : Reading) :
    ¬ Allowed tm .strict s (.check l r) := by
  intro ⟨member, qualified, timely⟩
  have inv := Inv.reach run
  have := inv.leasesClosed a inA l (List.mem_append_right _ member) older
  have := (inv.openings a inA).1
  have := Lease.timely_live timely qualified
  omega

/-! ## Issuance history -/

/-- Sequence numbers are never reused: two committed leases with one sequence
number are the same lease, across crashes and across epochs. -/
theorem sequence_never_reused {tm : Timing} {s : State}
    (run : Star (Step tm .strict) State.init s) {l l' : Lease} (inL : l ∈ s.tokens)
    (inL' : l' ∈ s.tokens) (same : l.sequence = l'.sequence) : l = l' :=
  (Inv.reach run).distinct l inL l' inL' same

/-- Every lease in circulation is counted in the journal: its expiry is at
most the largest expiry, so the cutoff covers it. -/
theorem issued_within_journal {tm : Timing} {s : State}
    (run : Star (Step tm .strict) State.init s) {l : Lease} (member : l ∈ s.issued) :
    l.notAfter ≤ s.journal.largestExpiry ∧ l.sequence ≤ s.journal.lastSequence :=
  have ⟨expiry, sequence, _⟩ := (Inv.reach run).bound l (List.mem_append_right _ member)
  ⟨expiry, sequence⟩

/-- No step lowers the journal's sequence or its largest expiry. -/
theorem step_history_monotone {tm : Timing} {s t : State} (h : Step tm .strict s t) :
    s.journal.lastSequence ≤ t.journal.lastSequence ∧
      s.journal.largestExpiry ≤ t.journal.largestExpiry := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | command c =>
    cases ran : s.journal.run tm c with
    | error why => simp [apply, ran]
    | ok out =>
      have ⟨_, sequence, expiry, _⟩ := run_monotone ran
      simp only [apply, ran]
      exact ⟨sequence, expiry⟩
  | forceOpen p r => exact absurd allowed.1 (by simp [Policy.strict])
  | _ => exact ⟨Nat.le_refl _, Nat.le_refl _⟩

/-- A crash after the journal write consumes the sequence number: the journal
is unchanged by the crash, so the lost token's sequence and expiry stay
counted, and the next issuance takes the next number. -/
theorem crash_consumes_sequence (tm : Timing) (s : State) :
    (apply tm s .crash).journal = s.journal ∧ (apply tm s .crash).prepared = [] :=
  ⟨rfl, rfl⟩

/-- Denial stops issuance at once: while the journal is not admitted, no
issuance is accepted and no prepared lease is released. -/
theorem denial_stops_issuance {tm : Timing} {s : State} (denied : s.journal.standing ≠ .admitted) :
    (∀ head cohort purposes keyId requested r,
      ¬ Allowed tm .strict s (.command (.issue head cohort purposes keyId requested r))) ∧
    ∀ l, ¬ Allowed tm .strict s (.release l) := by
  refine ⟨fun head cohort purposes keyId requested r allowed => ?_, fun l allowed => ?_⟩
  · have refused := denied_refuses_issue (tm := tm) denied head cohort purposes keyId requested r
    have accepted := allowed.2
    simp [Journal.run, refused, Except.map, Except.isOk, Except.toBool] at accepted
  · exact denied allowed.2.1

/-! ## Counterexamples -/

/-- An issuer without the cutoff rule. -/
def Policy.noCutoff : Policy :=
  ⟨false, true⟩

/-- An issuer that returns a token before writing its journal. -/
def Policy.returnFirst : Policy :=
  ⟨true, false⟩

/-- The first admission in both scenarios: generation two, admitted, with
evidence good until instant 1000. -/
def firstAdmission : Publication :=
  ⟨2, ⟨.admitted, 1⟩, 1, some ⟨.blocked, 0⟩, 1000, []⟩

/-- The denial in both scenarios. -/
def denial : Publication :=
  ⟨3, ⟨.blocked, 2⟩, 2, some ⟨.admitted, 1⟩, 0, []⟩

/-- The lease issued at instant 10 with a requested expiry of 100. -/
def scenarioLease : Lease :=
  ⟨2, ⟨.admitted, 1⟩, 0, [], 0, 10, 100, 1⟩

/-- A lease is issued, the authority is denied, and it is admitted again at
instant 50, before the cutoff of 105. A guard still holding the lease then
checks it and dispatches. -/
def earlyReopenScenario : List Event :=
  [ .elapse 10,
    .command (.publish firstAdmission ⟨10, 0⟩),
    .command (.issue ⟨2, ⟨.admitted, 1⟩⟩ 0 [] 0 100 ⟨10, 0⟩),
    .release scenarioLease,
    .command (.publish denial ⟨10, 0⟩),
    .elapse 40,
    .forceOpen ⟨4, ⟨.admitted, 3⟩, 3, some ⟨.blocked, 2⟩, 1000, []⟩ ⟨50, 0⟩,
    .check scenarioLease ⟨50, 0⟩,
    .dispatch ⟨2, 100, 50⟩ ]

/-- Admitting before the cutoff overlaps epochs: a provider call under a
lease of generation two is made at instant 50, when generation four has
already been admitted. -/
theorem early_reopen_overlaps :
    ∃ t, Star (Step .standard .noCutoff) State.init t ∧
      ∃ d ∈ t.dispatches, ∃ a ∈ t.openings, d.generation < a.generation ∧
        a.openedAt ≤ d.sentAt := by
  refine ⟨runWith (step .standard .noCutoff) State.init earlyReopenScenario,
    runWith_reaches (step_sound _ _) _ _, ⟨2, 100, 50⟩, ?_, ⟨4, 50⟩, ?_, ?_⟩ <;> decide

/-- A token is returned before the journal write and the issuer crashes; the
authority is then denied, and the journal's cutoff knows nothing of the
token. -/
def returnFirstScenario : List Event :=
  [ .elapse 10,
    .command (.publish firstAdmission ⟨10, 0⟩),
    .leak 100 ⟨10, 0⟩,
    .command (.publish denial ⟨10, 0⟩),
    .elapse 40,
    .check scenarioLease ⟨50, 0⟩,
    .dispatch ⟨2, 100, 50⟩ ]

/-- An issuer that returns the token before persisting can exceed its
recorded cutoff after a crash: the authority is denied with a cutoff of 5,
and a provider call is made under the unrecorded lease at instant 50. -/
theorem unpersisted_token_exceeds_cutoff :
    ∃ t, Star (Step .standard .returnFirst) State.init t ∧
      t.journal.standing = .blocked ∧
      ∃ d ∈ t.dispatches, cutoff .standard t.journal ≤ d.sentAt := by
  refine ⟨runWith (step .standard .returnFirst) State.init returnFirstScenario,
    runWith_reaches (step_sound _ _) _ _, ?_, ⟨2, 100, 50⟩, ?_, ?_⟩ <;> decide

end Hub.Authority.Revocation
