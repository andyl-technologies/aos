import Hub.Base
import Hub.Sql.Guard

/-!
# Resource versions with incarnations

Every durable management resource (a binding, a route, a gateway, a
membership) is read with a *resource version* and written by compare-and-swap
against it. A plan seals the versions it was computed from; apply compares
them again inside the transaction that writes. This module specifies the
version token and proves the one property everything else leans on: a token
that has been replaced is never current again.

## The token

A resource is found by a logical key (a name inside a scope). A key can be
deleted and created again. The row revision alone is therefore not a safe
token: the first revision of the replacement has the same number as the first
revision of the resource a reviewer looked at. The token binds two things:

* the **incarnation**: a stable identity allocated when the resource is
  created and never used for any other resource, and
* the **revision**: a counter that starts at one and grows by one with every
  write of that incarnation.

Clients treat the pair as opaque and compare it only for equality. A plan for
revision one of a deleted incarnation fails against revision one of its
replacement because the incarnations differ (`spent_never_current`,
`stale_refused`).

## Stable identities are never reused

The incarnation is the resource's stable identity, and other tables keep it
after the resource is gone: audit records, tombstones, deletion jobs, signed
evidence. If a later resource could take the same identity, those records
would silently describe the wrong resource. The specification keeps one
permanent reservation per identity ever allocated. Creating a resource
inserts its reservation under a unique key in the transaction that inserts
the resource, and nothing deletes a reservation. Deleting a resource leaves
the reservation behind as its tombstone (`reserved_forever`,
`create_identity_fresh`).

An implementation may draw identities from a sequence, generate them at
random, or accept them from an import. The reservation makes all three safe:
the unique key refuses a repeat, whichever process allocated it.

## What backs each guard

* `create`: "no resource has this key" is the unique key on the resource
  table; "this identity was never allocated" is the unique key on the
  reservation table. Both rows are inserted by the creating transaction.
* `update`, `delete`: "the row's token is the expected one" is a predicate on
  the row the statement updates or deletes, with the affected row count
  checked.

`spent` is proof bookkeeping: the set of tokens that have been replaced. An
implementation does not store it.

## Theorems

* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is a unique key or a compare-and-swap.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `spent_never_current`: a replaced token is never a live row's token again.
* `stale_refused`: an update or delete that names a replaced token is
  refused.
* `incarnation_one_key`: no two live resources share a stable identity.
* `reserved_forever`, `spent_forever`: reservations and replaced tokens are
  permanent.
* `create_identity_fresh`: a create is accepted only for an identity no
  resource ever had.
* `recreate_changes_token`: after delete and create under the same key, the
  new token differs from the token that was deleted.
-/

namespace Hub.Control.Version

/-- A resource version. Opaque to clients, compared only for equality. -/
structure Token where
  /-- The stable identity of the resource this version belongs to. Fixed at
  creation; never given to another resource. -/
  incarnation : Nat
  /-- The row revision: one at creation, plus one per write. -/
  revision : Nat
  deriving DecidableEq, Repr

/-- One live resource row. -/
structure Row (ν : Type) where
  /-- The row's current version. -/
  token : Token
  /-- The resource's desired state. The protocol never inspects it. -/
  value : ν

/-- The resource table of one kind, with its identity reservations. -/
structure State (κ ν : Type) where
  /-- The live rows, by logical key. -/
  live : Map κ (Row ν)
  /-- The identities ever allocated. An entry is never removed: after its
  resource is deleted it is the tombstone. -/
  reserved : Nat → Bool
  /-- The tokens that have been replaced by an update or a delete. Proof
  bookkeeping, not stored. -/
  spent : Token → Bool

/-- The empty table. -/
def State.initial {κ ν : Type} : State κ ν :=
  { live := Map.empty, reserved := fun _ => false, spent := fun _ => false }

/-- A resource's current version, if the key is live. -/
def State.current {κ ν : Type} (s : State κ ν) (key : κ) : Option Token :=
  (s.live key).map (·.token)

/-- One write. Each is one transaction. -/
inductive Event (κ ν : Type) where
  /-- Create a resource under a key that is not live, with a stable identity
  that was never allocated. -/
  | create (key : κ) (id : Nat) (value : ν)
  /-- Replace the desired state of the resource whose version is
  `expected`. -/
  | update (key : κ) (expected : Token) (value : ν)
  /-- Delete the resource whose version is `expected`. -/
  | delete (key : κ) (expected : Token)
  deriving DecidableEq

/-- The logical key a write names. -/
def Event.key {κ ν : Type} : Event κ ν → κ
  | .create key _ _ => key
  | .update key _ _ => key
  | .delete key _ => key

variable {κ ν : Type} [DecidableEq κ]

/-- When a write may commit.

* `create`: the key is not live (unique key on the resource table) and the
  identity is not reserved (unique key on the reservation table).
* `update`, `delete`: the row's token equals `expected` (compare-and-swap on
  the row written). -/
def Allowed (s : State κ ν) : Event κ ν → Prop
  | .create key id _ => s.current key = none ∧ s.reserved id = false
  | .update key expected _ => s.current key = some expected
  | .delete key expected => s.current key = some expected

/-- Whether a write may commit is decided by evaluating its guard. -/
instance (s : State κ ν) (e : Event κ ν) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a write does. A create starts at revision one and reserves the
identity. An update keeps the incarnation and adds one to the revision. A
delete removes the row and leaves the reservation. Update and delete mark the
replaced token spent. -/
def apply (s : State κ ν) : Event κ ν → State κ ν
  | .create key id value =>
    { s with
      live := s.live.set key ⟨⟨id, 1⟩, value⟩
      reserved := fun i => decide (i = id) || s.reserved i }
  | .update key expected value =>
    { s with
      live := s.live.set key ⟨⟨expected.incarnation, expected.revision + 1⟩, value⟩
      spent := fun t => decide (t = expected) || s.spent t }
  | .delete key expected =>
    { s with
      live := s.live.erase key
      spent := fun t => decide (t = expected) || s.spent t }

/-- One step: any allowed write. -/
def Step (s t : State κ ν) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- The version a write leaves on its key: the new token, or none after a
delete. This is the result an apply records. -/
def outcome : Event κ ν → Option Token
  | .create _ id _ => some ⟨id, 1⟩
  | .update _ expected _ => some ⟨expected.incarnation, expected.revision + 1⟩
  | .delete _ _ => none

/-- The recorded outcome is the key's version after the write. -/
theorem current_after (s : State κ ν) (e : Event κ ν) :
    (apply s e).current e.key = outcome e := by
  cases e <;> simp [apply, State.current, Event.key, outcome]

/-! ## Deciding steps -/

/-- Why a write is refused. -/
inductive Refusal where
  /-- Create: a resource with this key is live. -/
  | keyExists
  /-- Create: the stable identity was allocated before. -/
  | identityReserved
  /-- Update or delete: no resource has this key. -/
  | noSuchResource
  /-- Update or delete: the resource's version is not the expected one. -/
  | staleVersion
  deriving DecidableEq, Repr

/-- The reason a refused write is refused. -/
def reason (s : State κ ν) : Event κ ν → Refusal
  | .create key _ _ => if s.current key = none then .identityReserved else .keyExists
  | .update key _ _ => if s.current key = none then .noSuchResource else .staleVersion
  | .delete key _ => if s.current key = none then .noSuchResource else .staleVersion

/-- Decides whether a write may commit, and says why not. -/
def check (s : State κ ν) (e : Event κ ν) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

omit [DecidableEq κ] in
/-- A write the check accepts is allowed. -/
theorem check_sound {s : State κ ν} {e : Event κ ν} (accepted : check s e = .ok ()) :
    Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

omit [DecidableEq κ] in
/-- An allowed write is accepted. -/
theorem check_complete {s : State κ ν} {e : Event κ ν} (allowed : Allowed s e) :
    check s e = .ok () := by
  simp [check, allowed]

/-- Replays writes, recording for each whether it was accepted. A refused
write changes nothing and the replay continues. -/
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

/-! ## What backs each guard -/

open Hub.Sql in
/-- The guards of the three writes. -/
def guards : List GuardDecl :=
  [ { transition := "create", guard := "no resource has this key",
      backing := .uniqueKey, row := "resource (scope, name)" },
    { transition := "create", guard := "the stable identity was never allocated",
      backing := .uniqueKey, row := "identity reservation (stable_id)" },
    { transition := "update", guard := "the row's version is the expected one",
      backing := .compareAndSwap, row := "resource (incarnation, revision)" },
    { transition := "delete", guard := "the row's version is the expected one",
      backing := .compareAndSwap, row := "resource (incarnation, revision)" } ]

/-- Every guard is a unique key or a compare-and-swap on the row written. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State κ ν) : Prop where
  /-- Every live row's identity is reserved. -/
  live_reserved : ∀ k r, s.live k = some r → s.reserved r.token.incarnation = true
  /-- No two live rows share an identity. -/
  live_unique : ∀ k k' r r', s.live k = some r → s.live k' = some r' →
    r.token.incarnation = r'.token.incarnation → k = k'
  /-- Every replaced token's identity is reserved. -/
  spent_reserved : ∀ t, s.spent t = true → s.reserved t.incarnation = true
  /-- A live row is at a later revision than every replaced token of its
  identity. -/
  spent_below : ∀ t k r, s.spent t = true → s.live k = some r →
    r.token.incarnation = t.incarnation → t.revision < r.token.revision

omit [DecidableEq κ] in
/-- The empty table satisfies the invariant. -/
theorem Inv.initial : Inv (State.initial : State κ ν) :=
  ⟨by simp [State.initial], by simp [State.initial], by simp [State.initial],
    by simp [State.initial]⟩

omit [DecidableEq κ] in
/-- A key's current version, unfolded to its row. -/
theorem current_eq_some {s : State κ ν} {key : κ} {t : Token}
    (h : s.current key = some t) : ∃ r, s.live key = some r ∧ r.token = t := by
  simpa [State.current] using h

omit [DecidableEq κ] in
/-- A key with no current version has no row. -/
theorem current_eq_none {s : State κ ν} {key : κ} (h : s.current key = none) :
    s.live key = none := by
  simpa [State.current] using h

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State κ ν} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨lr, lu, sr, sb⟩ := inv
  cases e with
  | create key id value =>
    obtain ⟨absent, fresh⟩ := allowed
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro k r h
      by_cases same : k = key
      · subst same; simp [apply] at h; subst h; simp [apply]
      · simp only [apply, Map.set_other _ _ same] at h
        simp [apply, lr k r h]
    · intro k k' r r' h h' eq
      by_cases same : k = key <;> by_cases same' : k' = key
      · rw [same, same']
      · subst same
        simp only [apply, Map.set_same, Option.some.injEq, Map.set_other _ _ same'] at h h'
        subst h
        have := lr k' r' h'
        simp only at eq
        rw [← eq, fresh] at this
        cases this
      · subst same'
        simp only [apply, Map.set_same, Option.some.injEq, Map.set_other _ _ same] at h h'
        subst h'
        have := lr k r h
        simp only at eq
        rw [eq, fresh] at this
        cases this
      · simp only [apply, Map.set_other _ _ same, Map.set_other _ _ same'] at h h'
        exact lu k k' r r' h h' eq
    · intro t h
      simp [apply, sr t h]
    · intro t k r h hl eq
      by_cases same : k = key
      · subst same
        simp only [apply, Map.set_same, Option.some.injEq] at hl
        subst hl
        have := sr t h
        simp only at eq
        rw [← eq, fresh] at this
        cases this
      · simp only [apply, Map.set_other _ _ same] at hl
        exact sb t k r h hl eq
  | update key expected value =>
    obtain ⟨old, hold, tok⟩ := current_eq_some allowed
    subst tok
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro k r h
      by_cases same : k = key
      · subst same; simp [apply] at h; subst h; exact lr k old hold
      · simp only [apply, Map.set_other _ _ same] at h
        exact lr k r h
    · intro k k' r r' h h' eq
      by_cases same : k = key <;> by_cases same' : k' = key
      · rw [same, same']
      · subst same
        simp only [apply, Map.set_same, Option.some.injEq, Map.set_other _ _ same'] at h h'
        subst h
        exact lu k k' old r' hold h' eq
      · subst same'
        simp only [apply, Map.set_same, Option.some.injEq, Map.set_other _ _ same] at h h'
        subst h'
        exact lu k k' r old h hold eq
      · simp only [apply, Map.set_other _ _ same, Map.set_other _ _ same'] at h h'
        exact lu k k' r r' h h' eq
    · intro t h
      simp only [apply, Bool.or_eq_true, decide_eq_true_eq] at h
      rcases h with rfl | h
      · exact lr key old hold
      · exact sr t h
    · intro t k r h hl eq
      simp only [apply, Bool.or_eq_true, decide_eq_true_eq] at h
      by_cases same : k = key
      · subst same
        simp only [apply, Map.set_same, Option.some.injEq] at hl
        subst hl
        rcases h with rfl | h
        · exact Nat.lt_succ_self _
        · exact Nat.lt_succ_of_lt (sb t k old h hold eq)
      · simp only [apply, Map.set_other _ _ same] at hl
        rcases h with rfl | h
        · exact absurd (lu k key r old hl hold eq) same
        · exact sb t k r h hl eq
  | delete key expected =>
    obtain ⟨old, hold, tok⟩ := current_eq_some allowed
    subst tok
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro k r h
      by_cases same : k = key
      · subst same; simp [apply] at h
      · simp only [apply, Map.erase_other _ same] at h
        exact lr k r h
    · intro k k' r r' h h' eq
      by_cases same : k = key
      · subst same; simp [apply] at h
      · by_cases same' : k' = key
        · subst same'; simp [apply] at h'
        · simp only [apply, Map.erase_other _ same, Map.erase_other _ same'] at h h'
          exact lu k k' r r' h h' eq
    · intro t h
      simp only [apply, Bool.or_eq_true, decide_eq_true_eq] at h
      rcases h with rfl | h
      · exact lr key old hold
      · exact sr t h
    · intro t k r h hl eq
      simp only [apply, Bool.or_eq_true, decide_eq_true_eq] at h
      by_cases same : k = key
      · subst same; simp [apply] at hl
      · simp only [apply, Map.erase_other _ same] at hl
        rcases h with rfl | h
        · exact absurd (lu k key r old hl hold eq) same
        · exact sb t k r h hl eq

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State κ ν} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => i.step st) run inv

/-! ## Safety -/

omit [DecidableEq κ] in
/-- A token that an update or delete replaced is not the version of any live
resource: not of the resource it belonged to, and not of a resource created
later under the same key. -/
theorem spent_never_current {s : State κ ν} (inv : Inv s) {t : Token} (spent : s.spent t = true)
    (key : κ) : s.current key ≠ some t := by
  intro h
  obtain ⟨r, hr, tok⟩ := current_eq_some h
  have := inv.spent_below t key r spent hr (by rw [tok])
  rw [tok] at this
  exact Nat.lt_irrefl _ this

omit [DecidableEq κ] in
/-- A write that names a replaced token is refused. A plan computed against
a version that has since been written over, or against a resource that was
deleted and created again, cannot take effect. -/
theorem stale_refused {s : State κ ν} (inv : Inv s) {t : Token} (spent : s.spent t = true)
    (key : κ) (value : ν) : ¬ Allowed s (.update key t value) ∧ ¬ Allowed s (.delete key t) :=
  ⟨spent_never_current inv spent key, spent_never_current inv spent key⟩

omit [DecidableEq κ] in
/-- No two live resources share a stable identity. -/
theorem incarnation_one_key {s : State κ ν} (inv : Inv s) {k k' : κ} {t t' : Token}
    (h : s.current k = some t) (h' : s.current k' = some t')
    (same : t.incarnation = t'.incarnation) : k = k' := by
  obtain ⟨r, hr, rfl⟩ := current_eq_some h
  obtain ⟨r', hr', rfl⟩ := current_eq_some h'
  exact inv.live_unique k k' r r' hr hr' same

/-- A reservation is never removed, whatever happens to its resource. -/
theorem reserved_forever {s t : State κ ν} (run : Star Step s t) {id : Nat}
    (reserved : s.reserved id = true) : t.reserved id = true := by
  induction run with
  | refl => exact reserved
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    cases e <;> simp [apply, ih]

/-- A replaced token stays replaced. -/
theorem spent_forever {s t : State κ ν} (run : Star Step s t) {tok : Token}
    (spent : s.spent tok = true) : t.spent tok = true := by
  induction run with
  | refl => exact spent
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    cases e <;> simp [apply, ih]

omit [DecidableEq κ] in
/-- A create is accepted only for an identity that no live resource has and
no replaced token ever carried: an identity no resource ever had. -/
theorem create_identity_fresh {s : State κ ν} (inv : Inv s) {key : κ} {id : Nat} {value : ν}
    (allowed : Allowed s (.create key id value)) :
    (∀ k t, s.current k = some t → t.incarnation ≠ id) ∧
      ∀ t, s.spent t = true → t.incarnation ≠ id := by
  refine ⟨?_, ?_⟩
  · intro k t h same
    obtain ⟨r, hr, rfl⟩ := current_eq_some h
    have := inv.live_reserved k r hr
    rw [same, allowed.2] at this
    cases this
  · intro t h same
    have := inv.spent_reserved t h
    rw [same, allowed.2] at this
    cases this

/-- Delete and create again under one key: whatever identity the new resource
is given, its version differs from the version that was deleted, and a write
naming the deleted version is refused against the replacement. -/
theorem recreate_changes_token {s : State κ ν} (inv : Inv s) {key : κ} {old : Token}
    (deleting : Allowed s (.delete key old)) {id : Nat} {value : ν}
    (creating : Allowed (apply s (.delete key old)) (.create key id value)) (again : ν) :
    (apply (apply s (.delete key old)) (.create key id value)).current key ≠ some old ∧
      ¬ Allowed (apply (apply s (.delete key old)) (.create key id value))
        (.update key old again) := by
  have inv₁ : Inv (apply s (.delete key old)) := inv.step ⟨_, deleting, rfl⟩
  have inv₂ := inv₁.step ⟨_, creating, rfl⟩
  have spent : (apply (apply s (.delete key old)) (.create key id value)).spent old = true := by
    simp [apply]
  exact ⟨spent_never_current inv₂ spent key, (stale_refused inv₂ spent key again).1⟩

end Hub.Control.Version
