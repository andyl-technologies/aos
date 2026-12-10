import Hub.Lifecycle.SchemaInvariant
import Hub.Lifecycle.RegistrationInvariant

/-!
# The schema and the registrations as one machine

`Hub.Lifecycle.Schema` says who may migrate and who may serve, with
registration rows that an operator removes in one untimed step.
`Hub.Lifecycle.Registration` says how a registration really ends (an
eviction mark, then a lapse on the registry's clock), gives a transaction a
deadline, and makes the step that raises the minimum version wait. Each is
proved on its own. This module runs them as one machine over one state, so
that the statements are about the same replica, the same registration, and
the same minimum version.

## How the two are joined

The state is a pair: the schema machine's state and the registration
machine's state. Every step of the fleet is a step of one of them, or one
step of each taken together:

| Fleet step | Schema step | Registration step |
| --- | --- | --- |
| `boot r b` | `boot r b` | `boot r b.newest` |
| `acquire`, `release`, `create`, `statement`, `finish` | the same | none |
| `start r` | `start r` | `raise f` when the script raises `requires` to `f` |
| `register r now` | `register r now` | first heartbeat, acknowledged |
| `heartbeat r sent now ack` | `recheck r now`, which must pass | `heartbeat` |
| `recheck r now` | `recheck r now` | `abort r` when the check fails with work open |
| `begin r now` | `begin r now` | `begin r now` |
| `commit r now` | `commit r` | `commit r now` |
| `abort r`, `crash r` | the same | the same |
| `evict r` | none | `evict r` (a mark) |
| `lapse r` | `evict r` (the row is removed) | `lapse r` |
| `elapse n` | none | `elapse n` |

A fleet step is allowed when each of its parts is allowed in its own
machine. So a replica begins work only when its schema check is recent *and*
its own clock says its registration is live; it commits only when the schema
row still serves its binary *and* the transaction is inside its deadline;
and a script that raises `requires` starts only when no registration row
(evicted or not) is below the new value *and* the wait since the last lapse
has passed.

The two changes this makes to the schema machine's story: an operator's
eviction no longer removes the row that `start` reads (the lapse does, on
the registry's clock), and a contracting `start` is the step that raises the
registration machine's floor.

What backs each guard is what backs it in the part: the schema row's lock
for `start`, `register`, and `commit`; the registry's conditional writes for
heartbeat, lapse, and raise. `start` reads the registration rows in the
transaction that locks the schema row, and a heartbeat writes its row under
that lock.

## Theorems

* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
* `schema_step`, `registration_step`, `schema_reach`, `registration_reach`:
  every run of the fleet is a run of each part.
* `Linked.initial`, `Linked.step`, `Linked.reach`: in every reachable state a
  replica's registered generation is its binary's newest, and the
  registration floor is at most the schema row's `requires`.
* `commits_in_range`: every committed transaction saw a schema row its
  binary serves. No replica serves under a generation outside its range.
* `commits_meet_floor`: every commit met the floor it compared.
* `schema_guard_implies_floor`: a commit the schema row's guard accepts
  meets the registration floor, so the row's comparison is the only one a
  commit needs.
* `start_excludes_only_stopped`: when a script raises `requires` past a
  replica's binary, that replica has no transaction inside its deadline,
  cannot begin one afterwards, and can never commit again. The minimum
  version never moves past a replica that can still commit.
* `registered_never_excluded`: every registration row the schema machine
  holds names a generation the schema still serves.
-/

namespace Hub.Lifecycle.Fleet

/-! ## State and steps -/

/-- The database, the registry, and every replica, as both machines see
them. -/
structure State where
  /-- The schema row, the migration lock, and each replica's process. -/
  schema : Schema.State
  /-- The registration rows with their expiry, the floor, and each replica's
  view of its own registration. -/
  registration : Registration.State

/-- An empty database, no registration, no process. -/
def State.initial : State :=
  { schema := Schema.State.initial, registration := Registration.State.initial }

/-- One step of one replica, of the operator, or of time. -/
inductive Event where
  /-- A process starts with a binary. -/
  | boot (replica : Nat) (binary : Schema.Binary)
  /-- A process takes the migration lock. -/
  | acquire (replica : Nat)
  /-- The lock holder gives the lock up. -/
  | release (replica : Nat)
  /-- The lock holder creates the schema row of an empty database. -/
  | create (replica : Nat)
  /-- The lock holder starts the next script, raising the minimum version if
  the script contracts. -/
  | start (replica : Nat)
  /-- The lock holder applies the next statement. -/
  | statement (replica : Nat)
  /-- The lock holder records the started script as applied. -/
  | finish (replica : Nat)
  /-- A process registers and begins serving. -/
  | register (replica : Nat) (now : Nat)
  /-- A serving replica passes its periodic check and renews its
  registration. -/
  | heartbeat (replica : Nat) (sent now : Nat) (ack : Bool)
  /-- A serving replica runs its periodic check without renewing. -/
  | recheck (replica : Nat) (now : Nat)
  /-- A serving replica begins a transaction. -/
  | begin (replica : Nat) (now : Nat)
  /-- A replica commits its open transaction. -/
  | commit (replica : Nat) (now : Nat)
  /-- A replica abandons its open transaction. -/
  | abort (replica : Nat)
  /-- The operator evicts a replica: its row is marked. -/
  | evict (replica : Nat)
  /-- A replica's expired registration row is removed. -/
  | lapse (replica : Nat)
  /-- A process dies. -/
  | crash (replica : Nat)
  /-- Time passes on the registry's clock. -/
  | elapse (seconds : Nat)
  deriving DecidableEq, Repr

/-- The value a `start` would raise `requires` to, if the next script raises
it. -/
def raised (cat : Schema.Catalogue) (s : Schema.State) : Option Nat :=
  match s.row with
  | some w =>
    if w.requires < cat.needs (w.generation + 1) then some (cat.needs (w.generation + 1)) else none
  | none => none

/-- The schema machine's part of a fleet step. -/
def schemaPart : Event → Option Schema.Event
  | .boot r b => some (.boot r b)
  | .acquire r => some (.acquire r)
  | .release r => some (.release r)
  | .create r => some (.create r)
  | .start r => some (.start r)
  | .statement r => some (.statement r)
  | .finish r => some (.finish r)
  | .register r now => some (.register r now)
  | .heartbeat r _ now _ => some (.recheck r now)
  | .recheck r now => some (.recheck r now)
  | .begin r now => some (.begin r now)
  | .commit r _ => some (.commit r)
  | .abort r => some (.abort r)
  | .evict _ => none
  | .lapse r => some (.evict r)
  | .crash r => some (.crash r)
  | .elapse _ => none

/-- The registration machine's part of a fleet step. -/
def registrationPart (cat : Schema.Catalogue) (s : State) : Event → Option Registration.Event
  | .boot r b => some (.boot r b.newest)
  | .start _ => (raised cat s.schema).map .raise
  | .register r now => some (.heartbeat r now now true)
  | .heartbeat r sent now ack => some (.heartbeat r sent now ack)
  | .recheck r _ =>
    if Schema.fresh s.schema r = false ∧ ((s.registration.replicas r).work).isSome = true then
      some (.abort r)
    else none
  | .begin r now => some (.begin r now)
  | .commit r now => some (.commit r now)
  | .abort r => some (.abort r)
  | .evict r => some (.evict r)
  | .lapse r => some (.lapse r)
  | .crash r => some (.crash r)
  | .elapse n => some (.elapse n)
  | _ => none

/-- What a fleet step needs beyond its parts: a replica renews its
registration only when its schema check passes. -/
def renewable (s : State) : Event → Bool
  | .heartbeat r _ _ _ => Schema.fresh s.schema r
  | _ => true

/-- When a step may happen: each part is allowed in its own machine. -/
def Allowed (cat : Schema.Catalogue) (stm : Schema.Timing) (rtm : Registration.Timing) (s : State)
    (e : Event) : Prop :=
  (∀ x, schemaPart e = some x → Schema.Allowed cat stm s.schema x) ∧
    (∀ x, registrationPart cat s e = some x → Registration.Allowed rtm s.registration x) ∧
    renewable s e = true

/-- What a step does: each machine takes its part. -/
def apply (cat : Schema.Catalogue) (rtm : Registration.Timing) (s : State) (e : Event) : State :=
  { schema :=
      match schemaPart e with
      | some x => Schema.apply cat s.schema x
      | none => s.schema
    registration :=
      match registrationPart cat s e with
      | some x => Registration.apply rtm s.registration x
      | none => s.registration }

/-- Any allowed step. -/
abbrev Step (cat : Schema.Catalogue) (stm : Schema.Timing) (rtm : Registration.Timing) :
    State → State → Prop :=
  StepOf (Allowed cat stm rtm) (apply cat rtm)

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The schema machine refuses its part. -/
  | schema (why : Schema.Refusal)
  /-- The registration machine refuses its part. -/
  | registration (why : Registration.Refusal)
  /-- Heartbeat: the replica's schema check fails, so it does not renew. -/
  | checkFailed
  deriving DecidableEq, Repr

/-- The schema machine's verdict on its part. -/
def schemaVerdict (cat : Schema.Catalogue) (stm : Schema.Timing) (s : State) (e : Event) :
    Option Schema.Refusal :=
  match schemaPart e with
  | some x => Schema.check cat stm s.schema x
  | none => none

/-- The registration machine's verdict on its part. -/
def registrationVerdict (cat : Schema.Catalogue) (rtm : Registration.Timing) (s : State)
    (e : Event) : Option Registration.Refusal :=
  match registrationPart cat s e with
  | some x => Registration.check rtm s.registration x
  | none => none

/-- Decides whether a step is allowed and says why not: the schema machine's
reason first, then the registration machine's. -/
def check (cat : Schema.Catalogue) (stm : Schema.Timing) (rtm : Registration.Timing) (s : State)
    (e : Event) : Option Refusal :=
  match schemaVerdict cat stm s e with
  | some why => some (.schema why)
  | none =>
    match registrationVerdict cat rtm s e with
    | some why => some (.registration why)
    | none => if renewable s e then none else some .checkFailed

variable {cat : Schema.Catalogue} {stm : Schema.Timing} {rtm : Registration.Timing}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check cat stm rtm s e = none) :
    Allowed cat stm rtm s e := by
  unfold check at accepted
  cases hs : schemaVerdict cat stm s e with
  | some why => rw [hs] at accepted; cases accepted
  | none =>
    rw [hs] at accepted
    cases hr : registrationVerdict cat rtm s e with
    | some why => rw [hr] at accepted; cases accepted
    | none =>
      rw [hr] at accepted
      cases hx : renewable s e with
      | false => rw [hx] at accepted; cases accepted
      | true =>
        refine ⟨fun x part => Schema.check_sound ?_, fun x part => Registration.check_sound ?_, hx⟩
        · simpa only [schemaVerdict, part] using hs
        · simpa only [registrationVerdict, part] using hr

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed cat stm rtm s e) :
    check cat stm rtm s e = none := by
  obtain ⟨schemaOk, registrationOk, renew⟩ := allowed
  have hs : schemaVerdict cat stm s e = none := by
    unfold schemaVerdict
    cases part : schemaPart e with
    | none => rfl
    | some x => exact Schema.check_complete (schemaOk x part)
  have hr : registrationVerdict cat rtm s e = none := by
    unfold registrationVerdict
    cases part : registrationPart cat s e with
    | none => rfl
    | some x => exact Registration.check_complete (registrationOk x part)
  simp only [check, hs, hr, renew, ite_true]

/-! ## Every run is a run of each part -/

/-- A fleet step is a step of the schema machine, or leaves it alone. -/
theorem schema_step {s t : State} (step : Step cat stm rtm s t) :
    Schema.Step cat stm s.schema t.schema ∨ t.schema = s.schema := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases part : schemaPart e with
  | none => exact .inr (by simp only [apply, part])
  | some x => exact .inl ⟨x, allowed.1 x part, by simp only [apply, part]⟩

/-- A fleet step is a step of the registration machine, or leaves it alone. -/
theorem registration_step {s t : State} (step : Step cat stm rtm s t) :
    Registration.Step rtm s.registration t.registration ∨ t.registration = s.registration := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases part : registrationPart cat s e with
  | none => exact .inr (by simp only [apply, part])
  | some x => exact .inl ⟨x, allowed.2.1 x part, by simp only [apply, part]⟩

/-- The schema state of a reachable fleet is reachable in the schema
machine. -/
theorem schema_reach {s : State} (reach : Star (Step cat stm rtm) State.initial s) :
    Star (Schema.Step cat stm) Schema.State.initial s.schema :=
  Refines.star (view := (·.schema)) (fun _ _ step => schema_step step) reach

/-- The registration state of a reachable fleet is reachable in the
registration machine. -/
theorem registration_reach {s : State} (reach : Star (Step cat stm rtm) State.initial s) :
    Star (Registration.Step rtm) Registration.State.initial s.registration :=
  Refines.star (view := (·.registration)) (fun _ _ step => registration_step step) reach

/-! ## The two views agree -/

/-- The schema row's `requires`, or zero for an empty database. -/
def required (s : Schema.State) : Nat :=
  match s.row with
  | some w => w.requires
  | none => 0

/-- What ties the two machines' states together. -/
structure Linked (s : State) : Prop where
  /-- The generation a replica registers under is its binary's newest. -/
  generation : ∀ j,
    (s.registration.replicas j).generation = (s.schema.replicas j).binary.newest
  /-- The registration floor is at most the schema row's `requires`. -/
  floor : s.registration.floor ≤ required s.schema

/-- Replacing a replica by one with the same binary changes no binary. -/
theorem put_binary (s : Schema.State) (r j : Nat) (x : Schema.Replica)
    (same : x.binary = (s.replicas r).binary) :
    ((s.put r x).replicas j).binary = (s.replicas j).binary := by
  by_cases h : j = r
  · subst h; rw [Schema.State.put_same]; exact same
  · rw [Schema.State.put_other _ _ h]

/-- Replacing a replica by one with the same generation changes no
generation. -/
theorem put_generation (s : Registration.State) (r j : Nat) (x : Registration.Replica)
    (same : x.generation = (s.replicas r).generation) :
    ((s.put r x).replicas j).generation = (s.replicas j).generation := by
  by_cases h : j = r
  · subst h; rw [Registration.State.put_same]; exact same
  · rw [Registration.State.put_other _ _ h]

/-- Only a boot changes a replica's binary. -/
theorem binary_kept (s : Schema.State) {x : Schema.Event} (notBoot : ∀ r b, x ≠ .boot r b)
    (j : Nat) : ((Schema.apply cat s x).replicas j).binary = (s.replicas j).binary := by
  cases x with
  | boot r b => exact absurd rfl (notBoot r b)
  | _ =>
    simp only [Schema.apply]
    repeat' split
    all_goals first | rfl | exact put_binary _ _ _ _ rfl

/-- Only a boot changes the generation a replica registers under. -/
theorem generation_kept (s : Registration.State) {x : Registration.Event}
    (notBoot : ∀ r g, x ≠ .boot r g) (j : Nat) :
    ((Registration.apply rtm s x).replicas j).generation = (s.replicas j).generation := by
  cases x with
  | boot r g => exact absurd rfl (notBoot r g)
  | _ => first | rfl | exact put_generation _ _ _ _ rfl

/-- The registration machine's part of a `recheck`: an abort, or nothing. -/
theorem recheck_part (s : State) (r now : Nat) :
    registrationPart cat s (.recheck r now) = some (.abort r) ∨
      registrationPart cat s (.recheck r now) = none := by
  simp only [registrationPart]
  split
  · exact .inl rfl
  · exact .inr rfl

/-- A fleet step other than a boot changes no binary. -/
theorem binary_step (s : State) {e : Event} (notBoot : ∀ r b, e ≠ .boot r b) (j : Nat) :
    (((apply cat rtm s e).schema).replicas j).binary = (s.schema.replicas j).binary := by
  cases e with
  | boot r b => exact absurd rfl (notBoot r b)
  | evict r => rfl
  | elapse n => rfl
  | _ =>
    simp only [apply, schemaPart]
    exact binary_kept _ (by intro _ _ h; cases h) j

/-- A fleet step other than a boot changes no registered generation. -/
theorem generation_step (s : State) {e : Event} (notBoot : ∀ r b, e ≠ .boot r b) (j : Nat) :
    (((apply cat rtm s e).registration).replicas j).generation =
      (s.registration.replicas j).generation := by
  cases e with
  | boot r b => exact absurd rfl (notBoot r b)
  | recheck r now =>
    rcases recheck_part (cat := cat) s r now with part | part
    · simp only [apply, part]
      exact generation_kept _ (by intro _ _ h; cases h) j
    · simp only [apply, part]
  | start r =>
    cases rises : raised cat s.schema with
    | none => simp only [apply, registrationPart, rises, Option.map_none]
    | some f =>
      simp only [apply, registrationPart, rises, Option.map_some]
      exact generation_kept _ (by intro _ _ h; cases h) j
  | acquire r => rfl
  | release r => rfl
  | create r => rfl
  | statement r => rfl
  | finish r => rfl
  | _ =>
    simp only [apply, registrationPart]
    exact generation_kept _ (by intro _ _ h; cases h) j

/-- A fleet step other than a `start` leaves the registration floor alone. -/
theorem floor_step (s : State) {e : Event} (notStart : ∀ r, e ≠ .start r) :
    (apply cat rtm s e).registration.floor = s.registration.floor := by
  cases e with
  | start r => exact absurd rfl (notStart r)
  | recheck r now =>
    rcases recheck_part (cat := cat) s r now with part | part
    · simp only [apply, part]
      rfl
    · simp only [apply, part]
  | _ => rfl

/-- A step of the schema machine never lowers `requires`. -/
theorem required_mono {a b : Schema.State} (step : Schema.Step cat stm a b) :
    required a ≤ required b := by
  cases ha : a.row with
  | none => simp only [required, ha]; exact Nat.zero_le _
  | some w =>
    obtain ⟨w', hb, _, _, le⟩ := Schema.row_monotone step ha
    simp only [required, ha, hb]
    exact le

/-- The link holds of an empty fleet. -/
theorem Linked.initial : Linked State.initial :=
  ⟨fun _ => rfl, Nat.le_refl _⟩

/-- Every step preserves the link. -/
theorem Linked.step {s t : State} (link : Linked s) (step : Step cat stm rtm s t) : Linked t := by
  have grows : required s.schema ≤ required t.schema := by
    rcases schema_step step with moved | same
    · exact required_mono moved
    · rw [same]; exact Nat.le_refl _
  obtain ⟨e, allowed, rfl⟩ := step
  refine ⟨fun j => ?_, ?_⟩
  · cases e with
    | boot r b =>
      by_cases h : j = r
      · subst h
        simp only [apply, schemaPart, registrationPart, Schema.apply, Registration.apply,
          Schema.State.put_same, Registration.State.put_same]
      · simp only [apply, schemaPart, registrationPart, Schema.apply, Registration.apply,
          Schema.State.put_other _ _ h, Registration.State.put_other _ _ h]
        exact link.generation j
    | _ =>
      rw [generation_step s (by intro _ _ h; cases h) j, binary_step s (by intro _ _ h; cases h) j]
      exact link.generation j
  · cases e with
    | start r =>
      obtain ⟨_, w, hrow, _⟩ := allowed.1 (.start r) rfl
      by_cases rises : w.requires < cat.needs (w.generation + 1)
      · have hraised : raised cat s.schema = some (cat.needs (w.generation + 1)) := by
          simp only [raised, hrow, rises, ite_true]
        simp only [apply, schemaPart, registrationPart, hraised, Option.map_some, Schema.apply,
          hrow, Registration.apply, required]
        exact Nat.le_max_right _ _
      · have hraised : raised cat s.schema = none := by
          simp only [raised, hrow, rises, ite_false]
        have same : (apply cat rtm s (.start r)).registration.floor = s.registration.floor := by
          simp only [apply, registrationPart, hraised, Option.map_none]
        rw [same]
        exact Nat.le_trans link.floor grows
    | _ =>
      rw [floor_step s (by intro _ h; cases h)]
      exact Nat.le_trans link.floor grows

/-- The link holds in every reachable state. -/
theorem Linked.reach {s : State} (reach : Star (Step cat stm rtm) State.initial s) : Linked s :=
  Star.invariant (inv := Linked) (fun _ _ link step => link.step step) reach Linked.initial

/-! ## The joint statements -/

/-- Every committed transaction saw a schema row its binary serves: the
lineage is the binary's, the schema is at least as new as the binary's code
expects, and no contracting script has passed the binary. No replica serves
under a generation outside its supported range. -/
theorem commits_in_range {s : State} (reach : Star (Step cat stm rtm) State.initial s)
    {c : Schema.Commit} (mem : c ∈ s.schema.commits) :
    Schema.Servable c.binary ⟨c.lineage, c.generation, c.requires, false, 0⟩ :=
  Schema.commits_in_range (schema_reach reach) mem

/-- Every commit met the floor it compared. -/
theorem commits_meet_floor (valid : rtm.Valid) {s : State}
    (reach : Star (Step cat stm rtm) State.initial s) {c : Nat × Nat}
    (mem : c ∈ s.registration.commits) : c.2 ≤ c.1 :=
  Registration.commits_supported valid (registration_reach reach) mem

/-- Every registration row the schema machine holds names a generation the
schema still serves: no script has excluded a replica whose row has not
lapsed. -/
theorem registered_never_excluded {s : State} (reach : Star (Step cat stm rtm) State.initial s)
    {r newest : Nat} (mem : (r, newest) ∈ s.schema.registry) :
    ∃ w, s.schema.row = some w ∧ w.requires ≤ newest ∧ newest ≤ w.generation :=
  Schema.registered_never_excluded (schema_reach reach) mem

/-- A commit the schema row's guard accepts meets the registration floor.
The floor needs no comparison of its own at commit: the schema row, which the
committing transaction locks, already carries it. -/
theorem schema_guard_implies_floor {s : State} (link : Linked s) {r : Nat}
    (guard : Schema.Allowed cat stm s.schema (.commit r)) :
    s.registration.floor ≤ (s.registration.replicas r).generation := by
  obtain ⟨_, w, hrow, servable⟩ := guard
  have floor := link.floor
  simp only [required, hrow] at floor
  rw [link.generation r]
  exact Nat.le_trans floor servable.2.2

/-- The minimum version never moves past a replica that can still commit.
When a script raises `requires` to `f`, every replica whose binary is below
`f` has no transaction inside its deadline on any reading within the clock
bound, and in the state the start leaves it can neither begin a transaction
nor commit one. -/
theorem start_excludes_only_stopped (valid : rtm.Valid) {s : State}
    (reach : Star (Step cat stm rtm) State.initial s) {r f : Nat}
    (allowed : Allowed cat stm rtm s (.start r)) (rises : raised cat s.schema = some f) {j : Nat}
    (below : (s.schema.replicas j).binary.newest < f) (now : Nat) :
    (Registration.near rtm now s.registration.registry →
        Registration.timely rtm (s.registration.replicas j) now = false) ∧
      ¬ Allowed cat stm rtm (apply cat rtm s (.start r)) (.begin j now) ∧
      ¬ Allowed cat stm rtm (apply cat rtm s (.start r)) (.commit j now) := by
  have part : registrationPart cat s (.start r) = some (.raise f) := by
    simp only [registrationPart, rises, Option.map_some]
  have raise : Registration.Allowed rtm s.registration (.raise f) := allowed.2.1 _ part
  have after : (apply cat rtm s (.start r)).registration =
      Registration.apply rtm s.registration (.raise f) := by
    simp only [apply, part]
  have behind : (s.registration.replicas j).generation < f := by
    rw [(Linked.reach reach).generation j]; exact below
  obtain ⟨noBegin, stopped⟩ :=
    Registration.raise_excludes_only_stopped valid
      (Registration.Inv.reach valid (registration_reach reach)) raise behind now
  refine ⟨stopped, fun begins => noBegin ?_, fun commits => ?_⟩
  · have := begins.2.1 (.begin j now) rfl
    rw [after] at this
    exact this
  · have := commits.2.1 (.commit j now) rfl
    rw [after] at this
    have met : f ≤ (s.registration.replicas j).generation := this.2.2
    omega

end Hub.Lifecycle.Fleet
