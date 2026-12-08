import Hub.Lifecycle.Trace

/-!
# Version negotiation between components

The Hub is several separately deployed components: the native Hub, the Worker
ingress, the storage executor, the authority issuer, the command-line client,
and the console assets. They are never upgraded in one instant. This module
specifies how two components agree on what they may send each other, how a
receiver treats a message, and what a rollout must respect so that at no
moment a component is sent work it cannot read.

## Advertisements and negotiation

Each component advertises, in its authenticated capability reply, the protocol
versions it speaks, by protocol family, and the named capabilities it has
(`Advert`). An operation belongs to one family and needs some capabilities
(`Operation`). `negotiate` is the issuer's decision for one operation: the
highest version of the operation's family that both sides speak, provided the
peer advertises every capability the operation needs. Otherwise the operation
is not issued. A capability the peer did not advertise is never assumed.

The decision is per operation. A peer that stops speaking one family loses the
operations of that family and no others.

## Reading a message

A receiver holds a closed schema for each family and version it supports:
the members it requires and the members it permits. `parse` rejects a version
it has no schema for, any member the schema does not list, and any required
member that is missing. It never falls back to another version. A plan
therefore keeps the meaning of the version it was issued under for as long as
it lives.

## The required member of a destructive request

A request that deletes carries a version condition: delete this key only if
the provider still holds this upload. The member is required, and is written
as an explicit null when no version is recorded. An executor from before the
member existed has a closed schema without it, so it rejects every request a
current issuer sends. An executor that knows the member rejects a request
without it, replays an existing terminal receipt without touching the
provider, and performs a fresh delete only with a recorded version.
`omitted_null_weakens` shows what happens if the issuer omits the member when
it is null: the old executor accepts the request and deletes unconditionally.

## Rollouts

A deployment is the set of releases with a registered running component. It
changes one component at a time. Each component writes a registration row
before it serves and removes it when it stops; the issuer reads the rows in
the transaction that issues a plan, under the registry's guard row, which
`join` also updates.

* A plan is issued only at a version every registered release accepts. A new
  release therefore issues nothing an old release rejects until the old
  release has no registration left.
* A release may join only if it is within one release of every registered
  release, and only if it accepts the version of every plan still in flight.
  Plans expire quickly, so the wait is short.

With releases numbered in order and every adjacent pair sharing a version
(`Releases.Window`), the registered releases always share a version, and no
plan in flight is ever unreadable by a registered component.

## Theorems

* `speaks_without_same`, `speaks_without_other`: withdrawing a family empties
  it and leaves every other family as it was.
* `highest_mem`, `highest_ge`: `highest` returns the largest element.
* `mem_speaks`: the versions a component speaks in a family are those it
  advertises for it.
* `negotiate_agreed`: an agreed version is spoken by both sides, and the peer
  advertises every capability the operation needs.
* `negotiate_complete`: when both sides speak a version and the peer has the
  capabilities, a version at least that high is agreed.
* `withdrawn_family_fails_closed`: when a peer stops speaking a family, no
  operation of that family is issued.
* `other_families_unaffected`: and every other operation is decided as before.
* `parse_accepted`: a message is read only under its own version, by a
  receiver that has that version's schema, with every member known and every
  required member present.
* `legacy_rejects_issued`: an executor without the version member rejects
  every delete a current issuer sends.
* `conditional_delete_carries_version`: an executor with the member deletes
  only under the version condition the request carries, and only when it has
  no receipt.
* `conditional_never_unconditional`: it never deletes unconditionally.
* `receipt_replays`: a completed action is replayed whatever its condition.
* `fresh_delete_requires_version`: a fresh delete with a null condition is
  rejected.
* `omitted_null_weakens`: an issuer that omits a null condition has its
  request executed unconditionally by the old executor.
* `check_sound`, `check_complete`: `check` accepts exactly the allowed
  rollout steps.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the rollout invariant.
* `delivery_understood`: every delivered plan had a version its receiver
  accepts.
* `inflight_understood`: every plan in flight is accepted by every registered
  release.
* `never_empty`: with every adjacent pair of releases sharing a version, the
  registered releases always share one.
* `plans_drain`, `rollout_can_proceed`: plans in flight can always expire, so
  an adjacent release can always join.
* `staircase_window`: the example releases satisfy the window rule.
* `skipping_release_refused`, `skipping_release_empties`: joining two releases
  ahead is refused, and without the window guard it leaves no common version.
* `join_before_expiry_strands_plan`: without the in-flight guard, a plan is
  delivered to a release that cannot read it.
-/

namespace Hub.Lifecycle.Versions

/-! ## Advertisements and negotiation -/

/-- What one component advertises to a peer. -/
structure Advert (φ κ : Type) where
  /-- The protocol versions it speaks, each with its family. -/
  versions : List (φ × Nat)
  /-- The named capabilities it has. -/
  capabilities : List κ

/-- An operation an issuer may ask a peer to perform. -/
structure Operation (φ κ : Type) where
  /-- The protocol family the operation's messages belong to. -/
  family : φ
  /-- The capabilities the peer must have advertised. -/
  needs : List κ

/-- The versions a component speaks in one family. -/
def Advert.speaks {φ κ : Type} [DecidableEq φ] (a : Advert φ κ) (family : φ) : List Nat :=
  (a.versions.filter (·.1 = family)).map (·.2)

/-- The advertisement with one family withdrawn. -/
def Advert.without {φ κ : Type} [DecidableEq φ] (a : Advert φ κ) (family : φ) : Advert φ κ :=
  { a with versions := a.versions.filter (·.1 ≠ family) }

/-- The versions of a family both sides speak, in the issuer's order. -/
def common {φ κ : Type} [DecidableEq φ] (issuer peer : Advert φ κ) (family : φ) : List Nat :=
  (issuer.speaks family).filter (· ∈ peer.speaks family)

/-- The largest element of a list. -/
def highest : List Nat → Option Nat
  | [] => none
  | v :: rest =>
    match highest rest with
    | some u => some (max v u)
    | none => some v

/-- The issuer's decision for one operation. -/
inductive Outcome (κ : Type) where
  /-- Issue the operation at this version. -/
  | agreed (version : Nat)
  /-- Do not issue: the two sides share no version of the family. -/
  | noCommonVersion
  /-- Do not issue: the peer did not advertise this capability. -/
  | missingCapability (name : κ)
  deriving DecidableEq, Repr

/-- Decides whether an operation may be issued to a peer and at which
version. A missing capability is reported before a missing version. -/
def negotiate {φ κ : Type} [DecidableEq φ] [DecidableEq κ] (issuer peer : Advert φ κ)
    (op : Operation φ κ) : Outcome κ :=
  match op.needs.find? (· ∉ peer.capabilities) with
  | some name => .missingCapability name
  | none =>
    match highest (common issuer peer op.family) with
    | some version => .agreed version
    | none => .noCommonVersion

/-- `highest` returns an element of the list. -/
theorem highest_mem : ∀ {l : List Nat} {v : Nat}, highest l = some v → v ∈ l := by
  intro l
  induction l with
  | nil => intro v h; cases h
  | cons x xs ih =>
    intro v h
    simp only [highest] at h
    split at h
    · rename_i u hu
      cases h
      rw [Nat.max_def]
      split
      · exact List.mem_cons_of_mem _ (ih hu)
      · exact List.mem_cons.mpr (.inl rfl)
    · cases h
      exact List.mem_cons.mpr (.inl rfl)

/-- `highest` returns an element no smaller than any other. -/
theorem highest_ge : ∀ {l : List Nat} {v : Nat}, v ∈ l → ∃ u, highest l = some u ∧ v ≤ u := by
  intro l
  induction l with
  | nil => intro v h; cases h
  | cons x xs ih =>
    intro v h
    simp only [highest]
    rcases List.mem_cons.mp h with rfl | h
    · split
      · exact ⟨_, rfl, Nat.le_max_left _ _⟩
      · exact ⟨_, rfl, Nat.le_refl _⟩
    · obtain ⟨u, hu, le⟩ := ih h
      rw [hu]
      exact ⟨_, rfl, Nat.le_trans le (Nat.le_max_right _ _)⟩

/-- The versions a component speaks in a family are those it advertises. -/
theorem mem_speaks {φ κ : Type} [DecidableEq φ] {a : Advert φ κ} {family : φ} {v : Nat} :
    v ∈ a.speaks family ↔ (family, v) ∈ a.versions := by
  simp only [Advert.speaks, List.mem_map, List.mem_filter, decide_eq_true_eq]
  constructor
  · rintro ⟨⟨g, u⟩, ⟨hm, rfl⟩, rfl⟩; exact hm
  · intro h; exact ⟨(family, v), ⟨h, rfl⟩, rfl⟩

/-- An agreed version is spoken by both sides, and the peer advertises every
capability the operation needs. Work is issued only in the intersection. -/
theorem negotiate_agreed {φ κ : Type} [DecidableEq φ] [DecidableEq κ] {issuer peer : Advert φ κ}
    {op : Operation φ κ} {v : Nat} (h : negotiate issuer peer op = .agreed v) :
    (op.family, v) ∈ issuer.versions ∧ (op.family, v) ∈ peer.versions ∧
      ∀ c ∈ op.needs, c ∈ peer.capabilities := by
  simp only [negotiate] at h
  split at h
  · cases h
  · rename_i hfind
    split at h
    · rename_i u hu
      cases h
      have hm := highest_mem hu
      simp only [common, List.mem_filter, decide_eq_true_eq] at hm
      refine ⟨mem_speaks.mp hm.1, mem_speaks.mp hm.2, fun c hc => ?_⟩
      have := List.find?_eq_none.mp hfind c hc
      simpa using this
    · cases h

/-- When both sides speak a version of the operation's family and the peer
has every capability it needs, the operation is issued, at a version at least
that high. -/
theorem negotiate_complete {φ κ : Type} [DecidableEq φ] [DecidableEq κ] {issuer peer : Advert φ κ}
    {op : Operation φ κ} {v : Nat} (mine : (op.family, v) ∈ issuer.versions)
    (theirs : (op.family, v) ∈ peer.versions) (capable : ∀ c ∈ op.needs, c ∈ peer.capabilities) :
    ∃ u, negotiate issuer peer op = .agreed u ∧ v ≤ u := by
  have hfind : op.needs.find? (· ∉ peer.capabilities) = none :=
    List.find?_eq_none.mpr fun c hc => by simpa using capable c hc
  have hv : v ∈ common issuer peer op.family := by
    simp only [common, List.mem_filter, decide_eq_true_eq]
    exact ⟨mem_speaks.mpr mine, mem_speaks.mpr theirs⟩
  obtain ⟨u, hu, le⟩ := highest_ge hv
  exact ⟨u, by simp only [negotiate, hfind, hu], le⟩

/-- Withdrawing a family leaves nothing spoken in it. -/
theorem speaks_without_same {φ κ : Type} [DecidableEq φ] (a : Advert φ κ) (family : φ) :
    (a.without family).speaks family = [] := by
  simp only [Advert.speaks, Advert.without, List.map_eq_nil_iff, List.filter_eq_nil_iff,
    List.mem_filter, decide_eq_true_eq]
  intro x hx
  exact hx.2

/-- Withdrawing a family leaves every other family as it was. -/
theorem speaks_without_other {φ κ : Type} [DecidableEq φ] (a : Advert φ κ) {family other : φ}
    (h : other ≠ family) : (a.without family).speaks other = a.speaks other := by
  simp only [Advert.speaks, Advert.without, List.filter_filter]
  congr 1
  apply List.filter_congr
  intro x _
  cases h1 : decide (x.1 = other) <;> cases h2 : decide (x.1 ≠ family) <;> simp_all

/-- When a peer stops speaking a family, no operation of that family is
issued to it: the affected operation fails closed. -/
theorem withdrawn_family_fails_closed {φ κ : Type} [DecidableEq φ] [DecidableEq κ]
    (issuer peer : Advert φ κ) (op : Operation φ κ) (v : Nat) :
    negotiate issuer (peer.without op.family) op ≠ .agreed v := by
  intro h
  have := (negotiate_agreed h).2.1
  have gone := speaks_without_same peer op.family
  rw [← mem_speaks, gone] at this
  cases this

/-- When a peer stops speaking a family, every operation of another family is
decided exactly as before: nothing else fails. -/
theorem other_families_unaffected {φ κ : Type} [DecidableEq φ] [DecidableEq κ]
    (issuer peer : Advert φ κ) (op : Operation φ κ) {family : φ} (h : op.family ≠ family) :
    negotiate issuer (peer.without family) op = negotiate issuer peer op := by
  simp only [negotiate, common, speaks_without_other peer h]
  rfl

/-! ## Reading a message -/

/-- A message as it arrives: its family, the version it was issued under, and
the names of the members present. -/
structure Message (φ ν : Type) where
  /-- The protocol family. -/
  family : φ
  /-- The version the issuer wrote. -/
  version : Nat
  /-- The members present, including those whose value is null. -/
  members : List ν

/-- The closed schema of one version of one family. -/
structure Schema (ν : Type) where
  /-- Members that must be present, possibly as null. -/
  required : List ν
  /-- Members that may be present. -/
  permitted : List ν

/-- What a receiver does with a message. -/
inductive Reading (ν : Type) where
  /-- Read it under this version. -/
  | accepted (version : Nat)
  /-- Reject: no schema for this family and version. -/
  | unknownVersion
  /-- Reject: a member the schema does not list. -/
  | unknownMember (name : ν)
  /-- Reject: a required member is missing. -/
  | missingMember (name : ν)
  deriving DecidableEq, Repr

/-- Reads a message under the schema of exactly its own version, or rejects. -/
def parse {φ ν : Type} [DecidableEq ν] (schemas : φ → Nat → Option (Schema ν))
    (m : Message φ ν) : Reading ν :=
  match schemas m.family m.version with
  | none => .unknownVersion
  | some schema =>
    match m.members.find? (fun name => name ∉ schema.required ∧ name ∉ schema.permitted) with
    | some name => .unknownMember name
    | none =>
      match schema.required.find? (· ∉ m.members) with
      | some name => .missingMember name
      | none => .accepted m.version

/-- A message is read only under the version it was issued with, by a receiver
that has that version's schema, with every member known to the schema and
every required member present. -/
theorem parse_accepted {φ ν : Type} [DecidableEq ν] {schemas : φ → Nat → Option (Schema ν)}
    {m : Message φ ν} {v : Nat} (h : parse schemas m = .accepted v) :
    v = m.version ∧ ∃ schema, schemas m.family m.version = some schema ∧
      (∀ name ∈ m.members, name ∈ schema.required ∨ name ∈ schema.permitted) ∧
      ∀ name ∈ schema.required, name ∈ m.members := by
  simp only [parse] at h
  split at h
  · cases h
  · rename_i schema hs
    split at h
    · cases h
    · rename_i known
      split at h
      · cases h
      · rename_i present
        cases h
        refine ⟨rfl, schema, hs, fun name hn => ?_, fun name hn => ?_⟩
        · have := List.find?_eq_none.mp known name hn
          simp only [decide_eq_true_eq, not_and, Decidable.not_not] at this
          by_cases hr : name ∈ schema.required
          · exact .inl hr
          · exact .inr (this hr)
        · have := List.find?_eq_none.mp present name hn
          simpa using this

/-! ## The required member of a destructive request -/

/-- The version-condition member of a delete request, as it appears on the
wire. -/
inductive Condition where
  /-- The member is not present. -/
  | absent
  /-- The member is present and null: no version is recorded. -/
  | null
  /-- The member is present: delete only this upload. -/
  | version (v : Nat)
  deriving DecidableEq, Repr

/-- A request to delete one key. -/
structure DeleteRequest where
  /-- The key to delete. -/
  key : Nat
  /-- The version-condition member. -/
  condition : Condition
  deriving DecidableEq, Repr

/-- The two executor releases a mixed deployment can hold. -/
inductive Executor where
  /-- An executor from before the version member existed. Its closed schema
  does not list the member, and its delete is unconditional. -/
  | legacy
  /-- An executor whose schema requires the member. -/
  | conditional
  deriving DecidableEq, Repr

/-- What an executor does with a delete request. -/
inductive Effect where
  /-- Nothing: the request is rejected. -/
  | rejected
  /-- Nothing at the provider: the existing terminal receipt is returned. -/
  | replayed
  /-- The key is deleted whatever upload it holds. -/
  | deleteAny (key : Nat)
  /-- The key is deleted only if it still holds this upload. -/
  | deleteIfVersion (key : Nat) (v : Nat)
  deriving DecidableEq, Repr

/-- An executor's handling of a delete request. `receipt` says whether the
executor already holds a terminal receipt for the action. -/
def execute (executor : Executor) (receipt : Bool) (request : DeleteRequest) : Effect :=
  match executor, request.condition with
  | .legacy, .absent => if receipt then .replayed else .deleteAny request.key
  | .legacy, _ => .rejected
  | .conditional, .absent => .rejected
  | .conditional, .null => if receipt then .replayed else .rejected
  | .conditional, .version v => if receipt then .replayed else .deleteIfVersion request.key v

/-- The request a current issuer sends: the member is always present, as an
explicit null when no version is recorded. -/
def issueDelete (key : Nat) (recorded : Option Nat) : DeleteRequest :=
  { key, condition := match recorded with
      | some v => .version v
      | none => .null }

/-- The request of an issuer that treats the member as optional and omits it
when no version is recorded. -/
def issueDeleteOmitting (key : Nat) (recorded : Option Nat) : DeleteRequest :=
  { key, condition := match recorded with
      | some v => .version v
      | none => .absent }

/-- An executor without the version member rejects every delete a current
issuer sends, with or without a recorded version, with or without a receipt.
An older executor never performs a delete on behalf of a newer issuer. -/
theorem legacy_rejects_issued (receipt : Bool) (key : Nat) (recorded : Option Nat) :
    execute .legacy receipt (issueDelete key recorded) = .rejected := by
  cases recorded <;> rfl

/-- An executor with the member deletes only the upload the request names, and
only when it holds no receipt. -/
theorem conditional_delete_carries_version {receipt : Bool} {request : DeleteRequest}
    {key v : Nat} (h : execute .conditional receipt request = .deleteIfVersion key v) :
    request.condition = .version v ∧ request.key = key ∧ receipt = false := by
  obtain ⟨k, c⟩ := request
  cases c <;> cases receipt <;> simp [execute] at h ⊢
  exact ⟨h.2, h.1⟩

/-- An executor with the member never deletes unconditionally. -/
theorem conditional_never_unconditional (receipt : Bool) (request : DeleteRequest) (key : Nat) :
    execute .conditional receipt request ≠ .deleteAny key := by
  obtain ⟨k, c⟩ := request
  cases c <;> cases receipt <;> simp [execute]

/-- An action that already has a terminal receipt is replayed, whatever
condition the request carries, so completed actions recorded before versions
existed stay recoverable without a second provider effect. -/
theorem receipt_replays (key : Nat) (recorded : Option Nat) :
    execute .conditional true (issueDelete key recorded) = .replayed := by
  cases recorded <;> rfl

/-- A fresh delete with no recorded version is rejected. -/
theorem fresh_delete_requires_version (key : Nat) :
    execute .conditional false (issueDelete key none) = .rejected := rfl

/-- If the issuer omits the member when it is null, the old executor accepts
the request and deletes the key whatever upload it holds: the weakened
request the required member exists to prevent. -/
theorem omitted_null_weakens (key : Nat) :
    execute .legacy false (issueDeleteOmitting key none) = .deleteAny key := rfl

/-! ## Rollouts -/

/-- The versions each release accepts. Releases are numbered in order. -/
structure Releases where
  /-- The versions release `n` accepts. -/
  accepts : Nat → List Nat

/-- The compatibility-window rule: every release shares a version with the
next one. -/
def Releases.Window (rel : Releases) : Prop :=
  ∀ n, ∃ v, v ∈ rel.accepts n ∧ v ∈ rel.accepts (n + 1)

/-- A deployment in the middle of a rollout. -/
structure State where
  /-- The release of each registered component, one entry per component. -/
  registered : List Nat
  /-- The version of each issued plan that has not expired. -/
  inflight : List Nat
  /-- Every delivery so far: the receiver's release and the plan's version.
  Kept to state the theorems. -/
  delivered : List (Nat × Nat)
  deriving DecidableEq, Repr

/-- No component and no plan. -/
def State.initial : State := { registered := [], inflight := [], delivered := [] }

/-- One step of a rollout. -/
inductive Event where
  /-- A component of this release registers and starts. -/
  | join (release : Nat)
  /-- A component of this release stops and its registration is removed. -/
  | leave (release : Nat)
  /-- An issuer issues a plan at this version. -/
  | issue (version : Nat)
  /-- A plan of this version reaches a component of this release. -/
  | deliver (release : Nat) (version : Nat)
  /-- A plan of this version expires. -/
  | expire (version : Nat)
  deriving DecidableEq, Repr

/-- When a rollout step may happen. `join` and `issue` both compare and
update the registry's guard row, so each sees the other's effect. -/
def Allowed (rel : Releases) (s : State) : Event → Prop
  | .join n =>
    (∀ m ∈ s.registered, m ≤ n + 1 ∧ n ≤ m + 1) ∧ ∀ v ∈ s.inflight, v ∈ rel.accepts n
  | .leave n => n ∈ s.registered
  | .issue v => s.registered ≠ [] ∧ ∀ m ∈ s.registered, v ∈ rel.accepts m
  | .deliver n v => n ∈ s.registered ∧ v ∈ s.inflight
  | .expire v => v ∈ s.inflight

/-- What a rollout step does. -/
def apply (s : State) : Event → State
  | .join n => { s with registered := n :: s.registered }
  | .leave n => { s with registered := s.registered.erase n }
  | .issue v => { s with inflight := v :: s.inflight }
  | .deliver n v => { s with delivered := (n, v) :: s.delivered }
  | .expire v => { s with inflight := s.inflight.erase v }

/-- Any allowed rollout step. -/
abbrev Step (rel : Releases) : State → State → Prop := StepOf (Allowed rel) apply

/-- Why a rollout step is refused. -/
inductive Refusal where
  /-- Join: the release is more than one release from a registered one. -/
  | outsideWindow
  /-- Join: a plan in flight has a version the release does not accept. -/
  | planInFlight
  /-- Leave or deliver: no component of this release is registered. -/
  | notRegistered
  /-- Issue: no component is registered. -/
  | noComponent
  /-- Issue: a registered release does not accept the version. -/
  | notCommon
  /-- Deliver or expire: no plan of this version is in flight. -/
  | noSuchPlan
  deriving DecidableEq, Repr

/-- Decides whether a rollout step is allowed and says why not. -/
def check (rel : Releases) (s : State) : Event → Option Refusal
  | .join n =>
    firstFailure
      [(decide (∀ m ∈ s.registered, m ≤ n + 1 ∧ n ≤ m + 1), .outsideWindow),
       (decide (∀ v ∈ s.inflight, v ∈ rel.accepts n), .planInFlight)]
  | .leave n => firstFailure [(decide (n ∈ s.registered), .notRegistered)]
  | .issue v =>
    firstFailure
      [(decide (s.registered ≠ []), .noComponent),
       (decide (∀ m ∈ s.registered, v ∈ rel.accepts m), .notCommon)]
  | .deliver n v =>
    firstFailure
      [(decide (n ∈ s.registered), .notRegistered), (decide (v ∈ s.inflight), .noSuchPlan)]
  | .expire v => firstFailure [(decide (v ∈ s.inflight), .noSuchPlan)]

/-- A step the check accepts is allowed. -/
theorem check_sound {rel : Releases} {s : State} {e : Event} (accepted : check rel s e = none) :
    Allowed rel s e := by
  cases e <;> simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
  · exact ⟨accepted.1, accepted.2.1⟩
  · exact accepted.1
  · exact ⟨accepted.1, accepted.2.1⟩
  · exact ⟨accepted.1, accepted.2.1⟩
  · exact accepted.1

/-- An allowed step is accepted. -/
theorem check_complete {rel : Releases} {s : State} {e : Event} (allowed : Allowed rel s e) :
    check rel s e = none := by
  have empty : firstFailure ([] : List (Bool × Refusal)) = none := rfl
  cases e <;> simp only [check, firstFailure_cons, decide_eq_true_eq]
  · exact ⟨allowed.1, allowed.2, empty⟩
  · exact ⟨allowed, empty⟩
  · exact ⟨allowed.1, allowed.2, empty⟩
  · exact ⟨allowed.1, allowed.2, empty⟩
  · exact ⟨allowed, empty⟩

/-- The rollout invariant. -/
structure Inv (rel : Releases) (s : State) : Prop where
  /-- Any two registered releases are at most one release apart. -/
  window : ∀ m ∈ s.registered, ∀ n ∈ s.registered, m ≤ n + 1
  /-- Every plan in flight is accepted by every registered release. -/
  inflight : ∀ v ∈ s.inflight, ∀ m ∈ s.registered, v ∈ rel.accepts m
  /-- Every delivered plan had a version its receiver accepts. -/
  delivered : ∀ d ∈ s.delivered, d.2 ∈ rel.accepts d.1

/-- The invariant holds with no component and no plan. -/
theorem Inv.initial (rel : Releases) : Inv rel State.initial :=
  ⟨(fun _ h => nomatch h), (fun _ h => nomatch h), (fun _ h => nomatch h)⟩

/-- Every rollout step preserves the invariant. -/
theorem Inv.step {rel : Releases} {s t : State} (inv : Inv rel s) (step : Step rel s t) :
    Inv rel t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | join n =>
    refine ⟨fun m hm k hk => ?_, fun v hv m hm => ?_, inv.delivered⟩
    · rcases List.mem_cons.mp hm with hm | hm
      · rcases List.mem_cons.mp hk with hk | hk
        · rw [hm, hk]; exact Nat.le_succ _
        · rw [hm]; exact (allowed.1 k hk).2
      · rcases List.mem_cons.mp hk with hk | hk
        · rw [hk]; exact (allowed.1 m hm).1
        · exact inv.window m hm k hk
    · rcases List.mem_cons.mp hm with rfl | hm
      · exact allowed.2 v hv
      · exact inv.inflight v hv m hm
  | leave n =>
    exact ⟨fun m hm k hk => inv.window m (List.mem_of_mem_erase hm) k (List.mem_of_mem_erase hk),
      fun v hv m hm => inv.inflight v hv m (List.mem_of_mem_erase hm), inv.delivered⟩
  | issue v =>
    refine ⟨inv.window, fun u hu m hm => ?_, inv.delivered⟩
    rcases List.mem_cons.mp hu with rfl | hu
    · exact allowed.2 m hm
    · exact inv.inflight u hu m hm
  | deliver n v =>
    refine ⟨inv.window, inv.inflight, fun d hd => ?_⟩
    rcases List.mem_cons.mp hd with rfl | hd
    · exact inv.inflight v allowed.2 n allowed.1
    · exact inv.delivered d hd
  | expire v =>
    exact ⟨inv.window, fun u hu m hm => inv.inflight u (List.mem_of_mem_erase hu) m hm,
      inv.delivered⟩

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {rel : Releases} {s : State} (reach : Star (Step rel) State.initial s) :
    Inv rel s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach (Inv.initial rel)

/-- Every delivered plan had a version its receiver accepts: with `parse`,
which reads a message only under its own version, no component ever reads a
plan under a version other than the one it was issued with. -/
theorem delivery_understood {rel : Releases} {s : State}
    (reach : Star (Step rel) State.initial s) {release version : Nat}
    (mem : (release, version) ∈ s.delivered) : version ∈ rel.accepts release :=
  (Inv.reach reach).delivered _ mem

/-- Every plan in flight is accepted by every registered release: a rollout
step never leaves an issued plan unreadable by a component that may receive
it. -/
theorem inflight_understood {rel : Releases} {s : State}
    (reach : Star (Step rel) State.initial s) {version release : Nat}
    (plan : version ∈ s.inflight) (component : release ∈ s.registered) :
    version ∈ rel.accepts release :=
  (Inv.reach reach).inflight version plan release component

/-- With every adjacent pair of releases sharing a version, a rollout never
has an instant at which the registered releases share none: some version can
always be issued. -/
theorem never_empty {rel : Releases} (window : rel.Window) {s : State}
    (reach : Star (Step rel) State.initial s) (some_ : s.registered ≠ []) :
    ∃ v, Allowed rel s (.issue v) := by
  have inv := Inv.reach reach
  cases hreg : s.registered with
  | nil => exact absurd hreg some_
  | cons m0 rest =>
    have hm0 : m0 ∈ s.registered := by rw [hreg]; exact List.mem_cons.mpr (.inl rfl)
    by_cases below : ∃ m ∈ s.registered, m + 1 = m0
    · obtain ⟨m1, hm1, rfl⟩ := below
      obtain ⟨v, v1, v2⟩ := window m1
      refine ⟨v, some_, fun m hm => ?_⟩
      have a := inv.window m hm m1 hm1
      have b := inv.window (m1 + 1) hm0 m hm
      have : m = m1 ∨ m = m1 + 1 := by omega
      rcases this with rfl | rfl
      · exact v1
      · exact v2
    · obtain ⟨v, v1, v2⟩ := window m0
      refine ⟨v, some_, fun m hm => ?_⟩
      have a := inv.window m hm m0 hm0
      have b := inv.window m0 hm0 m hm
      have c : m + 1 ≠ m0 := fun e => below ⟨m, hm, e⟩
      have : m = m0 ∨ m = m0 + 1 := by omega
      rcases this with rfl | rfl
      · exact v1
      · exact v2

/-- Every plan in flight can expire, leaving the registrations as they are. -/
theorem plans_drain (rel : Releases) :
    ∀ (n : Nat) (s : State), s.inflight.length ≤ n →
      ∃ t, Star (Step rel) s t ∧ t.inflight = [] ∧ t.registered = s.registered := by
  intro n
  induction n with
  | zero =>
    intro s h
    exact ⟨s, .refl s, List.eq_nil_of_length_eq_zero (Nat.le_zero.mp h), rfl⟩
  | succ n ih =>
    intro s h
    cases hin : s.inflight with
    | nil => exact ⟨s, .refl s, hin, rfl⟩
    | cons v rest =>
      have mem : v ∈ s.inflight := by rw [hin]; exact List.mem_cons.mpr (.inl rfl)
      have short : (apply s (.expire v)).inflight.length ≤ n := by
        show (s.inflight.erase v).length ≤ n
        rw [hin, List.erase_cons_head]
        rw [hin] at h
        simp only [List.length_cons] at h
        omega
      obtain ⟨t, run, a, b⟩ := ih _ short
      exact ⟨t, Star.head ⟨.expire v, mem, rfl⟩ run, a, b⟩

/-- A release within one release of every registered one can always join:
the plans in flight expire and nothing else stands in its way. A rollout is
never stuck waiting on a plan. -/
theorem rollout_can_proceed (rel : Releases) (s : State) (n : Nat)
    (adjacent : ∀ m ∈ s.registered, m ≤ n + 1 ∧ n ≤ m + 1) :
    CanReach (Step rel) (fun t => n ∈ t.registered) s := by
  obtain ⟨t, run, empty, same⟩ := plans_drain rel _ s (Nat.le_refl _)
  have allowed : Allowed rel t (.join n) :=
    ⟨by rw [same]; exact adjacent, by rw [empty]; exact fun _ h => nomatch h⟩
  exact ⟨apply t (.join n), run.tail ⟨_, allowed, rfl⟩, List.mem_cons.mpr (.inl rfl)⟩

/-! ## Why each rollout rule is there -/

/-- Three releases: the first accepts version 1, the second versions 1 and 2,
every later one version 2. -/
def staircase : Releases :=
  { accepts := fun n => if n = 0 then [1] else if n = 1 then [1, 2] else [2] }

/-- The example releases satisfy the window rule. -/
theorem staircase_window : staircase.Window := by
  intro n
  match n with
  | 0 => exact ⟨1, by decide, by decide⟩
  | 1 => exact ⟨2, by decide, by decide⟩
  | n + 2 => exact ⟨2, by simp [staircase], by simp [staircase]⟩

/-- Joining two releases ahead of a registered one is refused. -/
theorem skipping_release_refused :
    check staircase (apply State.initial (.join 0)) (.join 2) = some .outsideWindow := by
  decide

/-- Without the window guard a release two ahead joins, and the registered
releases share no version: nothing can be issued. -/
theorem skipping_release_empties :
    ∀ v, ¬ ∀ m ∈ (apply (apply State.initial (.join 0)) (.join 2)).registered,
      v ∈ staircase.accepts m := by
  intro v h
  have h0 := h 0 (by decide)
  have h2 := h 2 (by decide)
  simp [staircase] at h0 h2
  omega

/-- The rollout with the in-flight guard on `join` removed. -/
def loosePermit (rel : Releases) (s : State) : Event → Bool
  | .join n => decide (∀ m ∈ s.registered, m ≤ n + 1 ∧ n ≤ m + 1)
  | e => (check rel s e).isNone

/-- Without the in-flight guard, a release joins while a plan it cannot read
is still in flight, and the plan is delivered to it. -/
theorem join_before_expiry_strands_plan :
    ∃ t, Star (StepOf (fun s e => loosePermit staircase s e = true) apply) State.initial t ∧
      ∃ d ∈ t.delivered, d.2 ∉ staircase.accepts d.1 :=
  ⟨run apply State.initial [.join 1, .issue 1, .join 2, .deliver 2 1],
    run_star (fun _ _ h => h) (by decide), by decide⟩

end Hub.Lifecycle.Versions
