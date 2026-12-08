import Hub.Authority.Issuer
import Hub.Effect.Guard

/-!
# The verifier floor at a key

Every physical object key has one durable guard (`Hub.Effect`). Before the
guard sends work to the provider under a lease, it validates the lease
against a durable *floor* it keeps for the key: the newest admission epoch it
has seen, the largest issuance sequence it has seen, whether that epoch was
denied, and its own clock floor. This module is that validation, following
`AuthenticatedEpochLease::validate` and `observe_trusted_denial` of the
implementation.

**Validation.** A lease is accepted for a purpose at a reading when all of
the following hold; the floor is then raised to the lease's epoch and
sequence and persisted *before* any provider call.

* The floor is not retired.
* The lease's cohort is exactly the independently configured snapshot, and
  the purpose is one the lease lists.
* The lease's generation is not below the floor's. At the same generation its
  decision is the floor's, and the floor has not seen that generation denied.
* A lease of a newer generation carries a sequence above the floor's: the
  issuer's sequence never resets, so a lower one is evidence of a rolled-back
  or substituted journal.
* A lease with the floor's own sequence is the very lease the floor recorded.
* The reading is admissible against the floor's clock floor and the lease is
  timely (`Lease.timely`).

**Denial.** A guard that is shown an authenticated `blocked` or `retired`
head raises its floor to it (`observeDenial`). From then on every lease of
that generation or older is refused at this key, however much time it has
left. Denial fan-out is an optimisation: `Hub.Authority.Revocation` bounds
revocation for guards it never reaches.

**Why a durable floor.** With qualified clocks the cutoff alone keeps epochs
apart. The floor is what holds when a clock does not: its theorems assume
nothing about readings. `older_never_follows_newer` says the epochs of the
work a key admits never decrease, for arbitrary clocks. `Floorless` drops the
durability (a guard that forgets its floor on restart) and
`floorless_accepts_older_epoch` shows a lease of generation one admitted after
work of generation three.

**A lease is not permission.** A lease admits a *class* of work for a cohort.
It does not say that a particular deletion was reviewed, and it knows nothing
of the key's pending intent. `Admits` composes validation with the key guard's
own rule for beginning an operation, and the theorems show that the guard's
rules are untouched: a deletion still needs the reviewed incarnation to be
current, a pending unknown intent still blocks everything, and beginning work
never clears one.

**What backs each step.** The floor lives in the guard's own storage, written
by one actor at a time (`guards`).

## Theorems

* `validate_ok_iff`, `observeDenial_ok_iff`: each function accepts exactly its
  stated guard and returns the stated floor.
* `validRefusal_none_iff`, `denialRefusal_none_iff`: no refusal reason applies
  exactly when the guard holds.
* `step_sound`: an accepted step is a step at the key.
* `validate_timely`: an accepted lease is timely at the reading.
* `validate_raises`: an accepted lease raises the floor to its generation and
  never lowers the sequence or the clock floor.
* `older_generation_refused`: a lease below the floor's generation is refused.
* `fork_refused`: a lease at the floor's generation with another decision is refused.
* `denied_epoch_refused`: a lease at a generation the floor saw denied is refused.
* `stale_sequence_refused`: a newer generation whose sequence does not advance is refused.
* `retired_admits_nothing`: a retired floor accepts no lease.
* `denial_raises_floor`: an observed denial refuses every lease of its
  generation or older, from then on.
* `denial_monotone`: an observed denial never lowers the floor.
* `Inv.init`, `Inv.step`, `Inv.reach`: the key's invariant holds in every reachable state.
* `older_never_follows_newer`: the epochs of the work a key admits never decrease.
* `admit_not_below_history`: a lease is admitted only at or above every epoch
  the key has admitted work under.
* `floor_never_lowers`: no step lowers the floor's generation.
* `floorless_accepts_older_epoch`: a guard that forgets its floor admits an
  older epoch after a newer one.
* `durable_floor_refuses_older_epoch`: the same requests against a durable floor.
* `lease_alone_never_deletes`: an admitted deletion still satisfied the key
  guard's own deletion rule.
* `pending_blocks_every_lease`: no lease admits work at a key with a pending intent.
* `lease_never_settles`: admitting work leaves the key with a pending intent; a lease clears none.
* `guards_backed`: every guard is backed.
-/

namespace Hub.Authority.Verifier

/-! ## The floor -/

/-- The durable floor one object guard keeps for its key. -/
structure Floor where
  /-- The newest generation seen; zero before any. -/
  generation : Nat
  /-- The decision of that generation. -/
  decision : Option Decision
  /-- The largest issuance sequence seen. -/
  sequence : Nat
  /-- The lease that carried that sequence. -/
  payload : Option Lease
  /-- Whether the floor's generation was seen denied. -/
  denied : Bool
  /-- Whether the authority was seen retired. -/
  retired : Bool
  /-- The largest clock reading the guard has acted on. -/
  clockFloor : Nat
  deriving DecidableEq, Repr

/-- The floor of a newly qualified guard. -/
def Floor.fresh (observed : Nat) : Floor :=
  ⟨0, none, 0, none, false, false, observed⟩

/-- The independently configured facts a lease must match exactly. -/
structure Cohort where
  /-- The admission generation. -/
  generation : Nat
  /-- The decision of that generation. -/
  decision : Decision
  /-- The association, credential member, and prefix. -/
  cohort : Nat
  /-- The purposes the cohort allows. -/
  purposes : List Purpose
  deriving DecidableEq, Repr

/-- The cohort a lease claims. -/
def cohortOf (l : Lease) : Cohort :=
  ⟨l.generation, l.decision, l.cohort, l.purposes⟩

/-- Why a lease or a denial is refused. -/
inductive Refusal where
  /-- The floor is retired. -/
  | retired
  /-- The lease's cohort is not the configured snapshot. -/
  | cohortMismatch
  /-- The purpose is not one the lease lists. -/
  | outOfScope
  /-- The lease's generation is below the floor's. -/
  | belowFloor
  /-- The lease is at the floor's generation with a different decision. -/
  | fork
  /-- The floor saw this generation denied. -/
  | denied
  /-- A newer generation carries a sequence that does not advance. -/
  | sequenceRollback
  /-- A different lease carries the floor's own sequence. -/
  | sequenceFork
  /-- The reading is behind the clock floor or not qualified. -/
  | clock
  /-- The lease is not yet valid or has expired. -/
  | untimely
  /-- An observed denial carried an admitted decision. -/
  | notADenial
  deriving DecidableEq, Repr

/-! ## Validating a lease -/

/-- The guard of `validate`. -/
def ValidOk (tm : Timing) (f : Floor) (expected : Cohort) (l : Lease) (purpose : Purpose)
    (r : Reading) : Prop :=
  f.retired = false ∧ cohortOf l = expected ∧ purpose ∈ l.purposes ∧
    f.generation ≤ l.generation ∧
    (l.generation = f.generation → f.decision = some l.decision ∧ f.denied = false) ∧
    (f.generation < l.generation → f.sequence < l.sequence) ∧
    (l.sequence = f.sequence → f.payload = some l) ∧
    r.admissible tm f.clockFloor = true ∧ l.timely r = true

/-- The first reason a lease is refused, if any. -/
def validRefusal (tm : Timing) (f : Floor) (expected : Cohort) (l : Lease) (purpose : Purpose)
    (r : Reading) : Option Refusal :=
  if f.retired = true then some .retired
  else if cohortOf l ≠ expected then some .cohortMismatch
  else if purpose ∉ l.purposes then some .outOfScope
  else if l.generation < f.generation then some .belowFloor
  else if l.generation = f.generation ∧ f.decision ≠ some l.decision then some .fork
  else if l.generation = f.generation ∧ f.denied = true then some .denied
  else if f.generation < l.generation ∧ ¬ f.sequence < l.sequence then some .sequenceRollback
  else if l.sequence = f.sequence ∧ f.payload ≠ some l then some .sequenceFork
  else if r.admissible tm f.clockFloor = false then some .clock
  else if l.timely r = false then some .untimely
  else none

/-- The floor after accepting a lease: its epoch, the larger sequence with
the lease that carried it, and the reading as the clock floor. -/
def Floor.raise (f : Floor) (l : Lease) (r : Reading) : Floor :=
  { generation := l.generation, decision := some l.decision,
    sequence := max f.sequence l.sequence,
    payload := if f.sequence < l.sequence then some l else f.payload,
    denied := false, retired := f.retired, clockFloor := r.observed }

/-- Validates a lease for a purpose against the floor. The returned floor
must be durable before any provider call. -/
def validate (tm : Timing) (f : Floor) (expected : Cohort) (l : Lease) (purpose : Purpose)
    (r : Reading) : Except Refusal Floor :=
  match validRefusal tm f expected l purpose r with
  | some why => .error why
  | none => .ok (f.raise l r)

/-- No refusal reason applies exactly when the guard holds. -/
theorem validRefusal_none_iff {tm : Timing} {f : Floor} {expected : Cohort} {l : Lease}
    {purpose : Purpose} {r : Reading} :
    validRefusal tm f expected l purpose r = none ↔ ValidOk tm f expected l purpose r := by
  simp only [validRefusal, ValidOk]
  repeat' split
  all_goals simp_all
  all_goals omega

/-- A lease is accepted exactly when its guard holds, and then the floor is
raised to it. -/
theorem validate_ok_iff {tm : Timing} {f : Floor} {expected : Cohort} {l : Lease}
    {purpose : Purpose} {r : Reading} {next : Floor} :
    validate tm f expected l purpose r = .ok next ↔
      ValidOk tm f expected l purpose r ∧ next = f.raise l r := by
  simp only [validate, ← validRefusal_none_iff]
  cases validRefusal tm f expected l purpose r <;> simp [eq_comm]

/-- An accepted lease is timely at the reading: validation includes the time
test that bounded revocation rests on. -/
theorem validate_timely {tm : Timing} {f : Floor} {expected : Cohort} {l : Lease}
    {purpose : Purpose} {r : Reading} {next : Floor}
    (h : validate tm f expected l purpose r = .ok next) : l.timely r = true :=
  (validate_ok_iff.mp h).1.2.2.2.2.2.2.2.2

/-- An accepted lease raises the floor to its generation and never lowers
the sequence or the clock floor. -/
theorem validate_raises {tm : Timing} {f : Floor} {expected : Cohort} {l : Lease}
    {purpose : Purpose} {r : Reading} {next : Floor}
    (h : validate tm f expected l purpose r = .ok next) :
    next.generation = l.generation ∧ f.generation ≤ next.generation ∧
      f.sequence ≤ next.sequence ∧ l.sequence ≤ next.sequence ∧
      f.clockFloor ≤ next.clockFloor := by
  obtain ⟨⟨_, _, _, above, _, _, _, clock, _⟩, rfl⟩ := validate_ok_iff.mp h
  exact ⟨rfl, above, Nat.le_max_left _ _, Nat.le_max_right _ _,
    (Reading.admissible_iff.mp clock).1⟩

/-- Older generations fail closed: a lease below the floor's generation is
refused. -/
theorem older_generation_refused {tm : Timing} {f : Floor} {l : Lease}
    (older : l.generation < f.generation) (expected : Cohort) (purpose : Purpose) (r : Reading)
    (next : Floor) : validate tm f expected l purpose r ≠ .ok next := by
  intro h
  have := (validate_ok_iff.mp h).1.2.2.2.1
  omega

/-- Same-generation forks fail closed: a lease at the floor's generation
with a different decision is refused. -/
theorem fork_refused {tm : Timing} {f : Floor} {l : Lease} (same : l.generation = f.generation)
    (differs : f.decision ≠ some l.decision) (expected : Cohort) (purpose : Purpose) (r : Reading)
    (next : Floor) : validate tm f expected l purpose r ≠ .ok next := by
  intro h
  exact differs ((validate_ok_iff.mp h).1.2.2.2.2.1 same).1

/-- A lease at a generation the floor saw denied is refused. -/
theorem denied_epoch_refused {tm : Timing} {f : Floor} {l : Lease} (denied : f.denied = true)
    (within : l.generation ≤ f.generation) (expected : Cohort) (purpose : Purpose) (r : Reading)
    (next : Floor) : validate tm f expected l purpose r ≠ .ok next := by
  intro h
  have ok := (validate_ok_iff.mp h).1
  have same : l.generation = f.generation := Nat.le_antisymm within ok.2.2.2.1
  rw [(ok.2.2.2.2.1 same).2] at denied
  cases denied

/-- A lease of a newer generation whose sequence does not advance past the
floor's is refused: the issuer's sequence never resets. -/
theorem stale_sequence_refused {tm : Timing} {f : Floor} {l : Lease}
    (newer : f.generation < l.generation) (stale : l.sequence ≤ f.sequence) (expected : Cohort)
    (purpose : Purpose) (r : Reading) (next : Floor) :
    validate tm f expected l purpose r ≠ .ok next := by
  intro h
  have := (validate_ok_iff.mp h).1.2.2.2.2.2.1 newer
  omega

/-- A retired floor accepts no lease. -/
theorem retired_admits_nothing {tm : Timing} {f : Floor} (retired : f.retired = true)
    (expected : Cohort) (l : Lease) (purpose : Purpose) (r : Reading) (next : Floor) :
    validate tm f expected l purpose r ≠ .ok next := by
  intro h
  rw [(validate_ok_iff.mp h).1.1] at retired
  cases retired

/-! ## Observing a denial -/

/-- The guard of `observeDenial`. -/
def DenialOk (tm : Timing) (f : Floor) (m : Mark) (r : Reading) : Prop :=
  m.decision.standing ≠ .admitted ∧
    (f.retired = true → m.decision.standing = .retired ∧ m.generation = f.generation) ∧
    f.generation ≤ m.generation ∧
    (m.generation = f.generation → f.decision = some m.decision) ∧
    r.admissible tm f.clockFloor = true

/-- The first reason an observed denial is refused, if any. -/
def denialRefusal (tm : Timing) (f : Floor) (m : Mark) (r : Reading) : Option Refusal :=
  if m.decision.standing = .admitted then some .notADenial
  else if f.retired = true ∧ ¬ (m.decision.standing = .retired ∧ m.generation = f.generation) then
    some .retired
  else if m.generation < f.generation then some .belowFloor
  else if m.generation = f.generation ∧ f.decision ≠ some m.decision then some .fork
  else if r.admissible tm f.clockFloor = false then some .clock
  else none

/-- The floor after observing a denial. -/
def Floor.deny (f : Floor) (m : Mark) (r : Reading) : Floor :=
  { f with generation := m.generation, decision := some m.decision, denied := true,
           retired := decide (m.decision.standing = .retired), clockFloor := r.observed }

/-- Raises the floor to an authenticated denied head. -/
def observeDenial (tm : Timing) (f : Floor) (m : Mark) (r : Reading) : Except Refusal Floor :=
  match denialRefusal tm f m r with
  | some why => .error why
  | none => .ok (f.deny m r)

/-- No refusal reason applies exactly when the guard holds. -/
theorem denialRefusal_none_iff {tm : Timing} {f : Floor} {m : Mark} {r : Reading} :
    denialRefusal tm f m r = none ↔ DenialOk tm f m r := by
  simp only [denialRefusal, DenialOk]
  repeat' split
  all_goals simp_all
  all_goals omega

/-- A denial is accepted exactly when its guard holds, and then the floor is
raised to it. -/
theorem observeDenial_ok_iff {tm : Timing} {f : Floor} {m : Mark} {r : Reading} {next : Floor} :
    observeDenial tm f m r = .ok next ↔ DenialOk tm f m r ∧ next = f.deny m r := by
  simp only [observeDenial, ← denialRefusal_none_iff]
  cases denialRefusal tm f m r <;> simp [eq_comm]

/-- An observed denial never lowers the floor's generation, sequence, or
clock floor. -/
theorem denial_monotone {tm : Timing} {f : Floor} {m : Mark} {r : Reading} {next : Floor}
    (h : observeDenial tm f m r = .ok next) :
    f.generation ≤ next.generation ∧ f.sequence ≤ next.sequence ∧
      f.clockFloor ≤ next.clockFloor := by
  obtain ⟨⟨_, _, above, _, clock⟩, rfl⟩ := observeDenial_ok_iff.mp h
  have ⟨_, _, _⟩ := Reading.admissible_iff.mp clock
  simp only [Floor.deny]
  omega

/-- A verified denial raises the floor: afterwards every lease of the denied
generation or an older one is refused at this key, whatever its expiry. -/
theorem denial_raises_floor {tm : Timing} {f : Floor} {m : Mark} {r : Reading} {next : Floor}
    (h : observeDenial tm f m r = .ok next) {l : Lease} (within : l.generation ≤ m.generation)
    (expected : Cohort) (purpose : Purpose) (r' : Reading) (after : Floor) :
    validate tm next expected l purpose r' ≠ .ok after := by
  obtain ⟨_, rfl⟩ := observeDenial_ok_iff.mp h
  exact denied_epoch_refused (f := f.deny m r) rfl within expected purpose r' after

/-! ## One key over time -/

/-- A guard's floor and the epochs of the work it has admitted. -/
structure State where
  /-- The floor. -/
  floor : Floor
  /-- Bookkeeping: the generation of every lease the guard admitted work
  under, newest first. -/
  history : List Nat
  deriving DecidableEq, Repr

/-- A newly qualified guard. -/
def State.init : State :=
  ⟨Floor.fresh 0, []⟩

/-- One step at one key. -/
inductive Event where
  /-- Validate a lease, persist the raised floor, and admit the work. -/
  | admit (expected : Cohort) (l : Lease) (purpose : Purpose) (r : Reading)
  /-- Persist an observed denial. -/
  | observeDenial (m : Mark) (r : Reading)
  /-- A guard without a durable floor restarts and starts from a fresh one. -/
  | forget
  deriving DecidableEq, Repr

/-- When a step may happen. `durable` says whether the floor survives a
restart; the specification requires it. -/
def Allowed (tm : Timing) (durable : Bool) (s : State) : Event → Prop
  | .admit expected l purpose r => validRefusal tm s.floor expected l purpose r = none
  | .observeDenial m r => denialRefusal tm s.floor m r = none
  | .forget => durable = false

/-- Whether a step may happen is decided by evaluating its guard. -/
instance (tm : Timing) (durable : Bool) (s : State) (e : Event) :
    Decidable (Allowed tm durable s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .admit _ l _ r => ⟨s.floor.raise l r, l.generation :: s.history⟩
  | .observeDenial m r => { s with floor := s.floor.deny m r }
  | .forget => { s with floor := Floor.fresh 0 }

/-- One step at a key. -/
def Step (tm : Timing) (durable : Bool) (s t : State) : Prop :=
  ∃ e, Allowed tm durable s e ∧ t = apply s e

/-- Runs one step: the state after it, or a refusal. -/
def step (tm : Timing) (durable : Bool) (s : State) (e : Event) : Except Unit State :=
  if Allowed tm durable s e then .ok (apply s e) else .error ()

/-- An accepted step is a step at the key. -/
theorem step_sound (tm : Timing) (durable : Bool) (s : State) (e : Event) (t : State)
    (accepted : step tm durable s e = .ok t) : Step tm durable s t := by
  simp only [step] at accepted
  split at accepted
  · next allowed =>
    simp only [Except.ok.injEq] at accepted
    exact ⟨e, allowed, accepted.symm⟩
  · cases accepted

/-- Generations listed newest first never increase down the list: no entry
is followed (in time) by a smaller one. -/
def NonIncreasing : List Nat → Prop
  | [] => True
  | g :: rest => (∀ h ∈ rest, h ≤ g) ∧ NonIncreasing rest

/-- What holds of a key with a durable floor. -/
structure Inv (s : State) : Prop where
  /-- Every admitted epoch is at or below the floor. -/
  below : ∀ g ∈ s.history, g ≤ s.floor.generation
  /-- Admitted epochs never decrease over time. -/
  ordered : NonIncreasing s.history

/-- The invariant holds of a newly qualified guard. -/
theorem Inv.init : Inv State.init :=
  { below := fun _ m => by cases m
    ordered := trivial }

/-- Every step of a guard with a durable floor preserves the invariant. -/
theorem Inv.step {tm : Timing} {s t : State} (inv : Inv s) (h : Step tm true s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | admit expected l purpose r =>
    have above := (validRefusal_none_iff.mp allowed).2.2.2.1
    refine ⟨fun g m => ?_, fun g m => ?_, inv.ordered⟩
    · rcases List.mem_cons.mp m with rfl | old
      · exact Nat.le_refl _
      · exact Nat.le_trans (inv.below g old) above
    · exact Nat.le_trans (inv.below g m) above
  | observeDenial m r =>
    have above := (denialRefusal_none_iff.mp allowed).2.2.1
    exact ⟨fun g inG => Nat.le_trans (inv.below g inG) above, inv.ordered⟩
  | forget => cases allowed

/-- The invariant holds in every state a durable guard can reach. -/
theorem Inv.reach {tm : Timing} {s : State} (run : Star (Step tm true) State.init s) : Inv s :=
  Star.invariant (inv := Inv) (fun _ _ kept h => Inv.step kept h) run Inv.init

/-- An older lease can never follow newer-epoch work at a key: the epochs of
the work a durable guard admits never decrease. The readings are arbitrary;
no clock assumption is used. -/
theorem older_never_follows_newer {tm : Timing} {s : State}
    (run : Star (Step tm true) State.init s) : NonIncreasing s.history :=
  (Inv.reach run).ordered

/-- A lease is admitted only at or above every epoch the key has already
admitted work under. -/
theorem admit_not_below_history {tm : Timing} {s : State}
    (run : Star (Step tm true) State.init s) {expected : Cohort} {l : Lease} {purpose : Purpose}
    {r : Reading} (allowed : Allowed tm true s (.admit expected l purpose r)) :
    ∀ g ∈ s.history, g ≤ l.generation := fun g m =>
  Nat.le_trans ((Inv.reach run).below g m) (validRefusal_none_iff.mp allowed).2.2.2.1

/-- No step of a durable guard lowers the floor's generation. -/
theorem floor_never_lowers {tm : Timing} {s t : State} (h : Step tm true s t) :
    s.floor.generation ≤ t.floor.generation := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | admit expected l purpose r => exact (validRefusal_none_iff.mp allowed).2.2.2.1
  | observeDenial m r => exact (denialRefusal_none_iff.mp allowed).2.2.1
  | forget => cases allowed

/-! ## Counterexample: a floor that does not survive a restart -/

/-- A lease of generation three. -/
def newerLease : Lease :=
  ⟨3, ⟨.admitted, 3⟩, 0, [.write], 0, 10, 100, 7⟩

/-- A lease of generation one that a slow or wrong clock still finds timely. -/
def olderLease : Lease :=
  ⟨1, ⟨.admitted, 1⟩, 0, [.write], 0, 5, 60, 2⟩

/-- Work is admitted under generation three; the guard restarts; a lease of
generation one is presented. -/
def restartScenario : List Event :=
  [ .admit (cohortOf newerLease) newerLease .write ⟨20, 0⟩,
    .forget,
    .admit (cohortOf olderLease) olderLease .write ⟨20, 0⟩ ]

/-- A verifier without a durable floor accepts an older epoch after a newer
mutation: the key's history shows generation one admitted after generation
three. -/
theorem floorless_accepts_older_epoch :
    ∃ t, Star (Step .standard false) State.init t ∧ t.history = [1, 3] :=
  ⟨runWith (step .standard false) State.init restartScenario,
    runWith_reaches (step_sound _ _) _ _, by decide⟩

/-- Against a durable floor the same requests admit only the newer epoch: the
restart keeps the floor, and the older lease is refused. -/
theorem durable_floor_refuses_older_epoch :
    (runWith (step .standard true) State.init restartScenario).history = [3] := by
  decide

/-! ## A lease is not permission -/

/-- The purpose a key operation needs from a lease. -/
def purposeOf : Hub.Effect.Kind → Purpose
  | .put _ => .write
  | .delete _ => .delete

/-- An operation begins at a key under a lease: the lease validates for the
operation's purpose, and the key guard's own rule for beginning the operation
holds. Both are required; neither implies the other. -/
def Admits (cfg : Hub.Effect.Timing) (tm : Timing) (f : Floor) (expected : Cohort) (l : Lease)
    (r : Reading) (s : Hub.Effect.State) (id : Hub.Effect.OpId) (kind : Hub.Effect.Kind) : Prop :=
  validRefusal tm f expected l (purposeOf kind) r = none ∧
    Hub.Effect.Allowed cfg s (.begin id kind)

/-- A lease alone never permits a deletion: an admitted deletion had a lease
that lists the delete purpose, and it also satisfied the key guard's rule,
which the lease cannot supply: the key holds an object, the deletion names the
key's current incarnation, and nothing is pending. -/
theorem lease_alone_never_deletes {cfg : Hub.Effect.Timing} {tm : Timing} {f : Floor}
    {expected : Cohort} {l : Lease} {r : Reading} {s : Hub.Effect.State} {id : Hub.Effect.OpId}
    {reviewed : Nat} (h : Admits cfg tm f expected l r s id (.delete reviewed)) :
    Purpose.delete ∈ l.purposes ∧ s.live = true ∧ reviewed = s.incarnation ∧ s.pending = none := by
  obtain ⟨valid, pending, _, _, live, current⟩ := h
  exact ⟨(validRefusal_none_iff.mp valid).2.2.1, live, current, pending⟩

/-- No lease admits work at a key whose outcome is unknown: a pending intent
blocks every operation, whatever lease is presented. -/
theorem pending_blocks_every_lease {cfg : Hub.Effect.Timing} {tm : Timing} {f : Floor}
    {expected : Cohort} {l : Lease} {r : Reading} {s : Hub.Effect.State} {id : Hub.Effect.OpId}
    {kind : Hub.Effect.Kind} {intent : Hub.Effect.Intent} (pending : s.pending = some intent) :
    ¬ Admits cfg tm f expected l r s id kind := by
  intro ⟨_, idle, _⟩
  rw [pending] at idle
  cases idle

/-- A lease never settles an unknown intent: the only thing admitting work
does to the key guard is to record a new pending intent. Clearing one remains
the guard's own acknowledgement or settlement. -/
theorem lease_never_settles {cfg : Hub.Effect.Timing} {tm : Timing} {f : Floor}
    {expected : Cohort} {l : Lease} {r : Reading} {s : Hub.Effect.State} {id : Hub.Effect.OpId}
    {kind : Hub.Effect.Kind} (_h : Admits cfg tm f expected l r s id kind) :
    (Hub.Effect.apply s (.begin id kind)).pending ≠ none ∧
      (Hub.Effect.apply s (.begin id kind)).receipts = s.receipts ∧
      (Hub.Effect.apply s (.begin id kind)).incarnation = s.incarnation := by
  simp [Hub.Effect.apply]

/-! ## Guard backing -/

/-- What backs each guard: the floor is in the object guard's own storage,
which one actor writes at a time. -/
def guards : List Hub.Sql.GuardDecl :=
  [ { transition := "admit", guard := "the lease is not below the floor",
      backing := .lockedRow, row := "object guard input gate" },
    { transition := "admit", guard := "the floor has not seen the generation denied",
      backing := .lockedRow, row := "object guard input gate" },
    { transition := "admit", guard := "a newer generation advances the sequence",
      backing := .lockedRow, row := "object guard input gate" },
    { transition := "observeDenial", guard := "the denial is not below the floor",
      backing := .lockedRow, row := "object guard input gate" },
    { transition := "admit, observeDenial", guard := "the floor is not retired",
      backing := .stableFact, row := "retirement is terminal" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Authority.Verifier
