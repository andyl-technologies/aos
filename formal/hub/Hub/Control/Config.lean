import Hub.Base
import Hub.Sql.Guard

/-!
# Configuration change-sets and revert

Identity, membership, and registry configuration are changed through
*change-sets*: a recorded, reviewed change of one configuration object from
an old value to a new one. A change-set can be *reverted*. This module
specifies what a revert is and proves that it is safe.

## Design decisions

**A change-set is applied in one transaction.** `change` compares the
object's version, writes the new value, increments the version, and appends
the change-set to the log with the old and new values and the versions it
moved between. The log is the audit record of the change. Writing the value,
marking the change-set applied, and recording the audit as separate
statements leaves a window in which the value changed and the log does not
say so; this specification has no such window.

**A revert is a change.** Reverting change-set `c` is not an undo operation
with its own semantics. It is a new change-set, planned and applied through
the same path as any other (`revert_is_a_change`): its target value is `c`'s
old value and its expected version is the version `c` left. It is reviewed,
it is recorded, and it can itself be reverted.

**A revert against changed state is refused.** Because the revert expects
the version its change-set left, it is accepted only while that change-set
is still the latest change of its object (`revert_only_latest`). If anything
has changed the object since, the revert is stale and is refused with no
effect (`revert_stale_refused`): it never overwrites a later change with an
older value. The operator plans a new change instead.

**Revert of a revert restores.** Reverting the change-set a revert produced
puts the object back to the value the original change-set gave it
(`revert_of_revert_restores`).

**Security objects are exempt.** A change-set that created or revoked a
secret-bearing object (an access token, a credential, a membership) is
marked `exempt` and cannot be reverted: reverting a revocation would bring a
revoked secret back to life. The operator issues a replacement through its
own plan (`exempt_not_revertible`).

## What backs each guard

`guards` lists them. The version comparison is on the object row the
statement updates. The revert reads its change-set from the log, which is
append-only, so what it read cannot change.

## Theorems

* `check_sound`, `check_complete`, `trace_reaches`, `guards_backed`.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `revert_is_a_change`: a revert is the change to the old value at the
  version the change-set left.
* `revert_restores`: an accepted revert leaves the object at the
  change-set's old value.
* `revert_of_revert_restores`: reverting the revert leaves the object at the
  value the original change-set gave it.
* `revert_only_latest`: a revert is accepted only for the change-set that
  produced the object's current version, and the object then still holds
  that change-set's value.
* `revert_stale_refused`: after any later change of the object, the revert
  is refused.
* `exempt_not_revertible`: an exempt change-set is never reverted.
* `log_append_only`: a step only appends to the log.
-/

namespace Hub.Control.Config

/-! ## State -/

/-- One applied change-set. -/
structure Change (κ ν : Type) where
  /-- The change-set's identity. -/
  id : Nat
  /-- The configuration object changed. -/
  key : κ
  /-- The object's value before; none if the change created it. -/
  old : Option ν
  /-- The object's value after; none if the change deleted it. -/
  new : Option ν
  /-- The object's version after the change. -/
  version : Nat
  /-- Whether the change is of a security object and so cannot be
  reverted. -/
  exempt : Bool

/-- The configuration objects and the change-set log. -/
structure State (κ ν : Type) where
  /-- Each object's current value. -/
  value : κ → Option ν
  /-- Each object's version: the number of changes applied to it. -/
  version : κ → Nat
  /-- The next change-set identity. -/
  next : Nat
  /-- The applied change-sets, newest first. Append-only. -/
  log : List (Change κ ν)

/-- No objects and no changes. -/
def State.initial {κ ν : Type} : State κ ν :=
  { value := fun _ => none, version := fun _ => 0, next := 0, log := [] }

/-- One step. Each is one transaction, reached through a reviewed plan. -/
inductive Event (κ ν : Type) where
  /-- Apply a change-set: set an object to a value, expecting a version. -/
  | change (key : κ) (expected : Nat) (new : Option ν) (exempt : Bool)
  /-- Revert a change-set. -/
  | revert (id : Nat)

variable {κ ν : Type} [DecidableEq κ]

/-- The change-set with an identity, if it was applied. -/
def State.find (s : State κ ν) (id : Nat) : Option (Change κ ν) :=
  s.log.find? fun c => decide (c.id = id)

/-- The change a revert of a change-set performs: back to the old value,
expecting the version the change-set left. A revert is never itself
exempt, since an exempt change-set cannot be reverted. -/
def reversal (c : Change κ ν) : Event κ ν :=
  .change c.key c.version c.old false

/-- When a step may happen.

* `change`: the object's version is the expected one.
* `revert`: the change-set was applied, is not exempt, and the object's
  version is still the one the change-set left. -/
def Allowed (s : State κ ν) : Event κ ν → Prop
  | .change key expected _ _ => s.version key = expected
  | .revert id =>
    match s.find id with
    | none => False
    | some c => c.exempt = false ∧ s.version c.key = c.version

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State κ ν) (e : Event κ ν) : Decidable (Allowed s e) := by
  cases e <;> simp only [Allowed] <;> first
    | infer_instance
    | (split <;> infer_instance)

/-- The state after an object is set to a value and the change-set is
logged. -/
def write (s : State κ ν) (key : κ) (new : Option ν) (exempt : Bool) : State κ ν :=
  { value := fun k => if k = key then new else s.value k
    version := fun k => if k = key then s.version k + 1 else s.version k
    next := s.next + 1
    log := ⟨s.next, key, s.value key, new, s.version key + 1, exempt⟩ :: s.log }

/-- What a step does. A revert is the write of its reversal. -/
def apply (s : State κ ν) : Event κ ν → State κ ν
  | .change key _ new exempt => write s key new exempt
  | .revert id =>
    match s.find id with
    | none => s
    | some c => write s c.key c.old false

/-- One step of the system. -/
def Step (s t : State κ ν) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The object's version is not the expected one. For a revert: the object
  has changed since the change-set. -/
  | stale
  /-- Revert: no change-set has this identity. -/
  | noSuchChange
  /-- Revert: the change-set is of a security object. -/
  | exempt
  deriving DecidableEq, Repr

/-- The reason a refused step is refused. -/
def reason (s : State κ ν) : Event κ ν → Refusal
  | .change _ _ _ _ => .stale
  | .revert id =>
    match s.find id with
    | none => .noSuchChange
    | some c => if c.exempt then .exempt else .stale

/-- Decides whether a step is allowed, and says why not. -/
def check (s : State κ ν) (e : Event κ ν) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

omit [DecidableEq κ] in
/-- A step the check accepts is allowed. -/
theorem check_sound {s : State κ ν} {e : Event κ ν} (accepted : check s e = .ok ()) :
    Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

omit [DecidableEq κ] in
/-- An allowed step is accepted. -/
theorem check_complete {s : State κ ν} {e : Event κ ν} (allowed : Allowed s e) :
    check s e = .ok () := by
  simp [check, allowed]

/-- Replays steps, recording for each whether it was accepted. A refused step
changes nothing and the replay continues. -/
def trace (s : State κ ν) : List (Event κ ν) → List (Except Refusal Unit) × State κ ν
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (.ok () :: (trace (apply s e) rest).1, (trace (apply s e) rest).2)
    | .error why => (.error why :: (trace s rest).1, (trace s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches : ∀ (events : List (Event κ ν)) (s : State κ ν), Star Step s (trace s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

open Hub.Sql in
/-- The guards of the change-set transactions. -/
def guards : List GuardDecl :=
  [ { transition := "change", guard := "the object's version is the expected one",
      backing := .compareAndSwap, row := "configuration object (resource_version)" },
    { transition := "revert", guard := "the change-set exists and is not exempt",
      backing := .stableFact, row := "change_requests, an append-only log" },
    { transition := "revert", guard := "the object's version is the one the change-set left",
      backing := .compareAndSwap, row := "configuration object (resource_version)" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State κ ν) : Prop where
  /-- Change-set identities are below the next identity. -/
  ids_lt : ∀ c ∈ s.log, c.id < s.next
  /-- No two change-sets share an identity. -/
  ids_unique : s.log.Pairwise fun a b => a.id ≠ b.id
  /-- No change-set left a version beyond the object's current one. -/
  version_le : ∀ c ∈ s.log, c.version ≤ s.version c.key
  /-- The change-set that left the object's current version left its current
  value. -/
  current : ∀ c ∈ s.log, c.version = s.version c.key → s.value c.key = c.new
  /-- Every change-set raised the version, so version zero is before any
  change. -/
  version_pos : ∀ c ∈ s.log, 0 < c.version

omit [DecidableEq κ] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv (State.initial : State κ ν) := by
  constructor <;> simp [State.initial]

/-- A write keeps the invariant. -/
theorem Inv.write {s : State κ ν} (inv : Inv s) (key : κ) (new : Option ν) (exempt : Bool) :
    Inv (write s key new exempt) := by
  obtain ⟨lt, unique, le, current, pos⟩ := inv
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro c hc
    rcases List.mem_cons.mp hc with rfl | hc
    · exact Nat.lt_succ_self _
    · exact Nat.lt_succ_of_lt (lt c hc)
  · exact List.pairwise_cons.mpr ⟨fun c hc => Nat.ne_of_gt (lt c hc), unique⟩
  · intro c hc
    rcases List.mem_cons.mp hc with rfl | hc
    · simp [Config.write]
    · have := le c hc
      simp only [Config.write]
      split <;> omega
  · intro c hc latest
    rcases List.mem_cons.mp hc with rfl | hc
    · simp [Config.write]
    · have bound := le c hc
      simp only [Config.write] at latest ⊢
      by_cases same : c.key = key
      · rw [same] at bound
        simp only [same, ↓reduceIte] at latest
        omega
      · simp only [same, ↓reduceIte] at latest ⊢
        exact current c hc latest
  · intro c hc
    rcases List.mem_cons.mp hc with rfl | hc
    · exact Nat.succ_pos _
    · exact pos c hc

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State κ ν} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | change key expected new exempt => exact inv.write key new exempt
  | revert id =>
    simp only [apply]
    cases s.find id with
    | none => exact inv
    | some c => exact inv.write c.key c.old false

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State κ ν} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => i.step st) run inv

omit [DecidableEq κ] in
/-- A change-set found by identity is in the log and has that identity. -/
theorem find_spec {s : State κ ν} {id : Nat} {c : Change κ ν} (found : s.find id = some c) :
    c ∈ s.log ∧ c.id = id := by
  simp only [State.find] at found
  exact ⟨List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩

/-! ## Revert -/

/-- **A revert is a change.** An accepted revert of a change-set is accepted
as, and does exactly what, the ordinary change to the change-set's old value
at the version the change-set left: the same guard, the same write, the same
log record. -/
theorem revert_is_a_change {s : State κ ν} {id : Nat} {c : Change κ ν}
    (found : s.find id = some c) (allowed : Allowed s (.revert id)) :
    Allowed s (reversal c) ∧ apply s (.revert id) = apply s (reversal c) := by
  simp only [Allowed, found] at allowed
  exact ⟨allowed.2, by simp [apply, found, reversal]⟩

/-- An accepted revert leaves the object at the change-set's old value, one
version on, and logs a change-set from the value it replaced. -/
theorem revert_restores {s : State κ ν} (inv : Inv s) {id : Nat} {c : Change κ ν}
    (found : s.find id = some c) (allowed : Allowed s (.revert id)) :
    (apply s (.revert id)).value c.key = c.old ∧
      (apply s (.revert id)).version c.key = c.version + 1 ∧
      (apply s (.revert id)).find s.next = some ⟨s.next, c.key, c.new, c.old, c.version + 1, false⟩ := by
  simp only [Allowed, found] at allowed
  have held := inv.current c (find_spec found).1 allowed.2.symm
  have done : apply s (.revert id) = write s c.key c.old false := by simp only [apply, found]
  rw [done]
  simp [write, State.find, allowed.2, held]

/-- **Revert of a revert restores.** After reverting change-set `c`, the
revert's own change-set can be reverted, and that leaves the object at the
value `c` gave it. -/
theorem revert_of_revert_restores {s : State κ ν} (inv : Inv s) {id : Nat} {c : Change κ ν}
    (found : s.find id = some c) (allowed : Allowed s (.revert id)) :
    Allowed (apply s (.revert id)) (.revert s.next) ∧
      (apply (apply s (.revert id)) (.revert s.next)).value c.key = c.new := by
  obtain ⟨_, version, logged⟩ := revert_restores inv found allowed
  generalize apply s (.revert id) = s₁ at version logged ⊢
  have again : Allowed s₁ (.revert s.next) := by
    simp [Allowed, logged, version]
  have done : apply s₁ (.revert s.next) = write s₁ c.key c.new false := by
    simp only [apply, logged]
  exact ⟨again, by simp [done, write]⟩

omit [DecidableEq κ] in
/-- A revert is accepted only for the change-set that produced the object's
current version, and the object then still holds that change-set's value: a
revert never acts on state the change-set did not leave. -/
theorem revert_only_latest {s : State κ ν} (inv : Inv s) {id : Nat} {c : Change κ ν}
    (found : s.find id = some c) (allowed : Allowed s (.revert id)) :
    s.version c.key = c.version ∧ s.value c.key = c.new := by
  simp only [Allowed, found] at allowed
  exact ⟨allowed.2, inv.current c (find_spec found).1 allowed.2.symm⟩

omit [DecidableEq κ] in
/-- **A revert against changed state is refused.** Once any later change, or
any revert, has been applied to the object, the revert of an earlier
change-set is refused: it would overwrite the later change. -/
theorem revert_stale_refused {s : State κ ν} {id : Nat} {c : Change κ ν}
    (found : s.find id = some c) (moved : s.version c.key ≠ c.version) :
    ¬ Allowed s (.revert id) := by
  simp only [Allowed, found]
  exact fun h => moved h.2

omit [DecidableEq κ] in
/-- An exempt change-set, of a security object, is never reverted. -/
theorem exempt_not_revertible {s : State κ ν} {id : Nat} {c : Change κ ν}
    (found : s.find id = some c) (exempt : c.exempt = true) : ¬ Allowed s (.revert id) := by
  simp only [Allowed, found]
  exact fun h => by rw [exempt] at h; cases h.1

/-- The log is append-only: a step keeps every change-set that was in it. -/
theorem log_append_only {s t : State κ ν} (step : Step s t) {c : Change κ ν} (hc : c ∈ s.log) :
    c ∈ t.log := by
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | change key expected new exempt => exact List.mem_cons_of_mem _ hc
  | revert id =>
    simp only [apply]
    cases s.find id with
    | none => exact hc
    | some d => exact List.mem_cons_of_mem _ hc

end Hub.Control.Config
