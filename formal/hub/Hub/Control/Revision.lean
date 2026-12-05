import Hub.Base
import Hub.Sql.Guard

/-!
# Revisioned topology resources: state and steps

Bindings and their credential generations, routes and their configurations,
gateways, endpoints, scope grants, placement policies, and network policies
all have the same shape: a stable resource whose desired state is a sequence
of immutable *revisions*, one of which is the *head*. This module specifies
that shape once. `Hub.Control.RevisionInvariant` proves its properties. Each
kind instantiates it with its own content type.

```text
 kind                     revision               building   published  revoked
 -----------------------  ---------------------  ---------  ---------  --------
 binding credential       credential generation  pending    valid      retired
 binding write capability write revision         probing    pinned     retired
 route                    route configuration    staged     current    retired
 gateway, endpoint        desired generation     staged     active     retired
 scope grant              grant generation       -          active     revoked
 placement policy         policy revision        building   published  -
 network policy           policy revision        staged     active     retired
```

## The shape

* A **revision** is immutable content (`contents`) with a state (`revs`): `building`, then
  `published` or `failed`; a published revision may later be `revoked`.
  Revision numbers of one resource come from a counter and are never reused.
* The **head** is the resource's row: which revision is desired, a version
  that every head move increments, the controller's latest observation,
  and whether the resource is enabled.
* A **dependent** is a row elsewhere that needs one exact published revision
  to stay as it is: an authority or write ticket that references a credential
  generation, a deletion job, a plan, a placement that writes through a
  binding revision, and the pin an enabled route holds on the grant
  generation that lets it reach its backend.

## Design decisions

**Every head move is one checked transaction.** `publish` compares the head's
version, requires the revision to be `building` and newer than the current
head, marks it `published`, moves the head, increments the version, and
erases the observation. Every statement's affected row count is checked, so
either all of that happens or none of it. The revision's state and the head
therefore never disagree (`head_is_published`,
`published_not_beyond_head`). A batch whose head update may match no row
while the rest commits leaves a published revision that the head never
reached; `Hub.Control.Counterexample` replays it.

**Rotation overlaps.** Publishing a new revision leaves the previous one
`published`. Old and new coexist until the old one's dependents are gone
(`rotation_coexists`). Rotation never waits for dependents and never breaks
them.

**A referenced revision cannot be revoked or deleted.** A dependent row
carries a foreign key to the revision that includes the revision's state,
constrained to `published`. The database then refuses both to insert a
dependent on a revision that is not published and to change the state of, or
delete, a revision that a dependent references. The model's reading is the
invariant `dependents_published`, and `referenced_not_removable` is the
refusal. The head is protected the same way (`head_not_removable`).

**Desired and observed are distinct, and an observation is of one exact
head.** A controller's observation names the revision it observed and is
accepted only for the current head; every head move erases it
(`observation_of_head`). `effective` is the derived fact that the resource is
enabled and its current head has been observed ready. It is computed on
read, never stored, so a head move makes the resource not effective until
the new head is observed.

**Enabling requires readiness, and a route's pin.** `enable` requires the
head to have been observed ready. For a kind that reaches through a grant
(`needsPin`), the same checked transaction inserts the pin on a published
grant generation. An enabled route therefore always holds a pin on a
published grant generation (`enabled_route_has_pin`), and that generation
cannot be revoked while the route is enabled.

**Route URL reservations are permanent and unique.** A route's public URL is
reserved by inserting its digest under a unique key. Nothing deletes a
reservation (`url_owner_forever`). Uniqueness across keyring versions is a
unique key on a version-independent digest, not an anti-join: an anti-join
against another transaction's uncommitted insert is not safe
(`Hub.Sql.WriteSkew.writeSkew_reached`), a unique key is
(`Hub.Sql.WriteSkew.uniqueKey_at_most_one`).

**Superseded revisions are pruned.** A revision that is not the head, has no
dependents, and is not being built can be deleted
(`unreferenced_can_be_pruned`); a build that was abandoned is failed and then
deleted (`building_can_be_removed`). Pruning never removes the head or a
referenced revision.

## What backs each guard

`guards` lists them. Head comparisons are predicates on the head row the
statement updates. Revision states are predicates on the revision row
updated. "No dependent references this revision" is the composite foreign
key, which the database enforces against concurrent inserts by locking the
referenced row. Revision numbers and URL digests are unique keys.

## Theorems

* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
-/

namespace Hub.Control.Revision

/-! ## State -/

/-- Where a revision is in its life. -/
inductive RevState where
  /-- Staged; being built or validated. Not usable. -/
  | building
  /-- Usable. The head is always a published revision; a published revision
  that is not the head is superseded and coexists with it. -/
  | published
  /-- The build failed. Terminal. -/
  | failed
  /-- Withdrawn after being published. Terminal. -/
  | revoked
  deriving DecidableEq, Repr

/-- A controller's observation of a resource. -/
structure Observation where
  /-- The revision the controller observed. -/
  revision : Nat
  /-- Whether it found that revision ready to serve. -/
  ready : Bool
  deriving DecidableEq, Repr

/-- A resource's head row. -/
structure Head where
  /-- The desired revision, once one is published. -/
  revision : Option Nat
  /-- The head's version: incremented by every head move, compared by every
  writer. -/
  version : Nat
  /-- The next revision number. -/
  next : Nat
  /-- The latest observation of the current head, if any. -/
  observed : Option Observation
  /-- Whether the resource is enabled. -/
  enabled : Bool
  /-- Whether enabling this kind of resource takes a pin on a grant
  generation. True of routes. Fixed at creation. -/
  needsPin : Bool
  deriving DecidableEq, Repr

/-- A row that needs one exact published revision. -/
structure Dependent (κ : Type) where
  /-- The row that depends. -/
  holder : κ
  /-- The resource depended on. -/
  target : κ
  /-- The revision of it depended on. -/
  revision : Nat
  /-- Whether this is the pin of an enabled route, released by disabling the
  route, or another dependent, released by its own lifecycle. -/
  route : Bool
  deriving DecidableEq, Repr

/-- The revisioned resources of one deployment. -/
structure State (κ χ υ : Type) where
  /-- Head rows, by resource. -/
  heads : Map κ Head
  /-- The state of each revision, by resource and revision number. -/
  revs : Map (κ × Nat) RevState
  /-- The content of each revision. Written when the revision is staged and
  never changed. -/
  contents : Map (κ × Nat) χ
  /-- The dependents, newest first. -/
  deps : List (Dependent κ)
  /-- URL reservations: the resource each reserved URL belongs to. -/
  urls : Map υ κ

/-- Nothing defined. -/
def State.initial {κ χ υ : Type} : State κ χ υ :=
  { heads := Map.empty, revs := Map.empty, contents := Map.empty, deps := [], urls := Map.empty }

/-- One step of the control plane, a controller, or a reaper. Each is one
checked transaction. -/
inductive Event (κ χ υ : Type) where
  /-- Create a resource with no revisions. -/
  | define (resource : κ) (needsPin : Bool)
  /-- Stage a new revision under the next revision number. -/
  | stage (resource : κ) (content : χ)
  /-- Record that a staged revision's build failed. -/
  | fail (resource : κ) (revision : Nat)
  /-- Publish a staged revision and move the head to it, comparing the head
  version. -/
  | publish (resource : κ) (revision : Nat) (expected : Nat)
  /-- A controller reports what it observed of a revision. -/
  | observe (resource : κ) (revision : Nat) (ready : Bool)
  /-- Enable the resource, taking a pin when its kind needs one. -/
  | enable (resource : κ) (pin : Option (κ × Nat))
  /-- Disable the resource and release its pin. -/
  | disable (resource : κ)
  /-- A dependent row starts referencing a published revision. -/
  | attach (holder : κ) (target : κ) (revision : Nat)
  /-- A dependent row goes away. -/
  | detach (holder : κ) (target : κ) (revision : Nat)
  /-- Withdraw a published revision that is not the head and has no
  dependents. -/
  | revoke (resource : κ) (revision : Nat)
  /-- Delete a revision that is not the head, has no dependents, and is not
  being built. -/
  | prune (resource : κ) (revision : Nat)
  /-- Reserve a URL for a resource. -/
  | reserveUrl (url : υ) (resource : κ)

variable {κ χ υ : Type} [DecidableEq κ] [DecidableEq υ]

/-! ## Guards -/

/-- The state of a revision, if it exists. -/
def State.stateOf (s : State κ χ υ) (resource : κ) (revision : Nat) : Option RevState :=
  s.revs (resource, revision)

/-- The head revision of a resource, if it has one. -/
def State.headOf (s : State κ χ υ) (resource : κ) : Option Nat :=
  (s.heads resource).bind (·.revision)

/-- Whether any dependent references a revision. -/
def State.referenced (s : State κ χ υ) (resource : κ) (revision : Nat) : Bool :=
  s.deps.any fun d => decide (d.target = resource) && decide (d.revision = revision)

/-- Whether a revision number is newer than the head's. -/
def Head.before (h : Head) (revision : Nat) : Bool :=
  match h.revision with
  | none => true
  | some m => decide (m < revision)

/-- Whether the current head has been observed ready. -/
def Head.ready (h : Head) : Bool :=
  match h.revision, h.observed with
  | some n, some o => decide (o.revision = n) && o.ready
  | _, _ => false

/-- Whether a resource is serving its desired state: it is enabled and its
current head has been observed ready. Computed on read, never stored. -/
def State.effective (s : State κ χ υ) (resource : κ) : Bool :=
  match s.heads resource with
  | some h => h.enabled && h.ready
  | none => false

/-- Whether an enable's pin is right for the kind: a pin on a published
revision when the kind needs one, and none otherwise. -/
def pinOk (s : State κ χ υ) (h : Head) (pin : Option (κ × Nat)) : Bool :=
  match h.needsPin, pin with
  | true, some (target, revision) => decide (s.stateOf target revision = some .published)
  | false, none => true
  | _, _ => false

/-- Whether a revision may be deleted as far as its own state goes: it exists
and is not being built. -/
def settledRev (s : State κ χ υ) (resource : κ) (revision : Nat) : Bool :=
  match s.stateOf resource revision with
  | some .building => false
  | some _ => true
  | none => false

/-- When a step may happen.

* `define`: the resource does not exist.
* `stage`: the resource exists.
* `fail`: the revision is building.
* `publish`: the head's version is the expected one, the revision is
  building, and it is newer than the head.
* `observe`: the revision is the current head.
* `enable`: the resource is disabled, its head has been observed ready, and
  the pin is right for its kind.
* `disable`: the resource is enabled.
* `attach`: the revision is published.
* `detach`: the dependent exists and is not a route's pin.
* `revoke`: the revision is published, is not the head, and has no
  dependents.
* `prune`: the revision exists and is not building, is not the head, and has
  no dependents.
* `reserveUrl`: the URL is not reserved and the resource exists. -/
def Allowed (s : State κ χ υ) : Event κ χ υ → Prop
  | .define resource _ => s.heads resource = none
  | .stage resource _ => (s.heads resource).isSome = true
  | .fail resource revision => s.stateOf resource revision = some .building
  | .publish resource revision expected =>
    match s.heads resource with
    | none => False
    | some h =>
      h.version = expected ∧ s.stateOf resource revision = some .building ∧
        h.before revision = true
  | .observe resource revision _ => s.headOf resource = some revision
  | .enable resource pin =>
    match s.heads resource with
    | none => False
    | some h => h.enabled = false ∧ h.ready = true ∧ pinOk s h pin = true
  | .disable resource =>
    match s.heads resource with
    | none => False
    | some h => h.enabled = true
  | .attach _ target revision => s.stateOf target revision = some .published
  | .detach holder target revision => ⟨holder, target, revision, false⟩ ∈ s.deps
  | .revoke resource revision =>
    s.stateOf resource revision = some .published ∧ s.headOf resource ≠ some revision ∧
      s.referenced resource revision = false
  | .prune resource revision =>
    settledRev s resource revision = true ∧ s.headOf resource ≠ some revision ∧
      s.referenced resource revision = false
  | .reserveUrl url resource => s.urls url = none ∧ (s.heads resource).isSome = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State κ χ υ) (e : Event κ χ υ) : Decidable (Allowed s e) := by
  cases e <;> simp only [Allowed] <;> first
    | infer_instance
    | (split <;> infer_instance)

/-! ## Effects -/

/-- What a step does. -/
def apply (s : State κ χ υ) : Event κ χ υ → State κ χ υ
  | .define resource needsPin =>
    { s with
      heads := s.heads.set resource
        { revision := none, version := 0, next := 1, observed := none, enabled := false,
          needsPin := needsPin } }
  | .stage resource content =>
    match s.heads resource with
    | none => s
    | some h =>
      { s with
        heads := s.heads.set resource { h with next := h.next + 1 }
        revs := s.revs.set (resource, h.next) .building
        contents := s.contents.set (resource, h.next) content }
  | .fail resource revision => { s with revs := s.revs.set (resource, revision) .failed }
  | .publish resource revision _ =>
    match s.heads resource with
    | none => s
    | some h =>
      { s with
        heads := s.heads.set resource
          { h with revision := some revision, version := h.version + 1, observed := none }
        revs := s.revs.set (resource, revision) .published }
  | .observe resource revision ready =>
    match s.heads resource with
    | none => s
    | some h => { s with heads := s.heads.set resource { h with observed := some ⟨revision, ready⟩ } }
  | .enable resource pin =>
    match s.heads resource with
    | none => s
    | some h =>
      { s with
        heads := s.heads.set resource { h with enabled := true }
        deps :=
          match pin with
          | some (target, revision) => ⟨resource, target, revision, true⟩ :: s.deps
          | none => s.deps }
  | .disable resource =>
    match s.heads resource with
    | none => s
    | some h =>
      { s with
        heads := s.heads.set resource { h with enabled := false }
        deps := s.deps.filter fun d => !(decide (d.holder = resource) && d.route) }
  | .attach holder target revision =>
    { s with deps := ⟨holder, target, revision, false⟩ :: s.deps }
  | .detach holder target revision =>
    { s with deps := s.deps.erase ⟨holder, target, revision, false⟩ }
  | .revoke resource revision => { s with revs := s.revs.set (resource, revision) .revoked }
  | .prune resource revision =>
    { s with
      revs := s.revs.erase (resource, revision)
      contents := s.contents.erase (resource, revision) }
  | .reserveUrl url resource => { s with urls := s.urls.set url resource }

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (s t : State κ χ υ) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Define: the resource exists. -/
  | resourceExists
  /-- The resource does not exist. -/
  | noSuchResource
  /-- The revision does not exist. -/
  | noSuchRevision
  /-- Fail or publish: the revision is not building. -/
  | notBuilding
  /-- Publish: the head's version is not the expected one. -/
  | staleHead
  /-- Publish: the revision is not newer than the head. It was staged before
  the current head was published. -/
  | supersededBuild
  /-- Observe: the revision is not the current head. -/
  | notHead
  /-- Enable: the resource is already enabled. -/
  | alreadyEnabled
  /-- Enable: the current head has not been observed ready. -/
  | notReady
  /-- Enable: the kind needs a pin on a published revision and the request
  has none, or has one it should not. -/
  | pinRequired
  /-- Disable: the resource is not enabled. -/
  | notEnabled
  /-- Attach, revoke: the revision is not published. -/
  | notPublished
  /-- Detach: no such dependent. -/
  | noSuchDependent
  /-- Revoke or prune: the revision is the head. -/
  | isHead
  /-- Revoke or prune: a dependent references the revision. -/
  | stillReferenced
  /-- Prune: the revision is still building. -/
  | stillBuilding
  /-- Reserve: the URL is reserved. -/
  | urlReserved
  deriving DecidableEq, Repr

/-- The reason a revision is not in the wanted state. -/
def stateReason (s : State κ χ υ) (resource : κ) (revision : Nat) (otherwise : Refusal) :
    Refusal :=
  if (s.heads resource).isSome = false then .noSuchResource
  else if s.stateOf resource revision = none then .noSuchRevision
  else otherwise

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State κ χ υ) : Event κ χ υ → Refusal
  | .define _ _ => .resourceExists
  | .stage _ _ => .noSuchResource
  | .fail resource revision => stateReason s resource revision .notBuilding
  | .publish resource revision expected =>
    match s.heads resource with
    | none => .noSuchResource
    | some h =>
      if h.version ≠ expected then .staleHead
      else if s.stateOf resource revision ≠ some .building then
        stateReason s resource revision .notBuilding
      else .supersededBuild
  | .observe resource _ _ => if (s.heads resource).isSome then .notHead else .noSuchResource
  | .enable resource _ =>
    match s.heads resource with
    | none => .noSuchResource
    | some h => if h.enabled then .alreadyEnabled else if h.ready then .pinRequired else .notReady
  | .disable resource => if (s.heads resource).isSome then .notEnabled else .noSuchResource
  | .attach _ target revision => stateReason s target revision .notPublished
  | .detach _ _ _ => .noSuchDependent
  | .revoke resource revision =>
    if s.stateOf resource revision ≠ some .published then
      stateReason s resource revision .notPublished
    else if s.headOf resource = some revision then .isHead
    else .stillReferenced
  | .prune resource revision =>
    if settledRev s resource revision = false then stateReason s resource revision .stillBuilding
    else if s.headOf resource = some revision then .isHead
    else .stillReferenced
  | .reserveUrl url _ => if s.urls url = none then .noSuchResource else .urlReserved

/-- Decides whether a step is allowed, and says why not. -/
def check (s : State κ χ υ) (e : Event κ χ υ) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

omit [DecidableEq υ] in
/-- A step the check accepts is allowed. -/
theorem check_sound {s : State κ χ υ} {e : Event κ χ υ} (accepted : check s e = .ok ()) :
    Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

omit [DecidableEq υ] in
/-- An allowed step is accepted. -/
theorem check_complete {s : State κ χ υ} {e : Event κ χ υ} (allowed : Allowed s e) :
    check s e = .ok () := by
  simp [check, allowed]

/-- Replays steps, recording for each whether it was accepted. A refused step
changes nothing and the replay continues. -/
def trace (s : State κ χ υ) : List (Event κ χ υ) → List (Except Refusal Unit) × State κ χ υ
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (.ok () :: (trace (apply s e) rest).1, (trace (apply s e) rest).2)
    | .error why => (.error why :: (trace s rest).1, (trace s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List (Event κ χ υ)) (s : State κ χ υ), Star Step s (trace s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

/-! ## What backs each guard -/

open Hub.Sql in
/-- The guards of the revision transactions. -/
def guards : List GuardDecl :=
  [ { transition := "define", guard := "the resource does not exist",
      backing := .uniqueKey, row := "head row (stable id)" },
    { transition := "stage", guard := "the revision number is new",
      backing := .uniqueKey, row := "revision row (resource, revision), numbered from head.next" },
    { transition := "fail", guard := "the revision is building",
      backing := .compareAndSwap, row := "revision.state" },
    { transition := "publish", guard := "the head's version is the expected one",
      backing := .compareAndSwap, row := "head.resource_version" },
    { transition := "publish", guard := "the revision is building",
      backing := .compareAndSwap, row := "revision.state" },
    { transition := "publish", guard := "the revision is newer than the head",
      backing := .compareAndSwap, row := "head.revision" },
    { transition := "observe", guard := "the revision is the current head",
      backing := .compareAndSwap, row := "head.revision, in the row the observation is written to" },
    { transition := "enable", guard := "disabled, and the head was observed ready",
      backing := .compareAndSwap, row := "head (enabled, revision, observed)" },
    { transition := "enable", guard := "the pinned grant generation is published",
      backing := .lockedRow, row := "foreign key (grant, generation, state = 'active') of the pin" },
    { transition := "disable", guard := "the resource is enabled",
      backing := .compareAndSwap, row := "head.enabled" },
    { transition := "attach", guard := "the revision is published",
      backing := .lockedRow, row := "foreign key (resource, revision, state) of the dependent" },
    { transition := "detach", guard := "the dependent exists",
      backing := .compareAndSwap, row := "dependent row (deleted)" },
    { transition := "revoke", guard := "the revision is published and is not the head",
      backing := .compareAndSwap, row := "revision.state; head.revision locked by the batch" },
    { transition := "revoke", guard := "no dependent references the revision",
      backing := .sharedGuardRow, row := "the revision row, which every dependent's insert locks" },
    { transition := "prune", guard := "the revision is settled and is not the head",
      backing := .compareAndSwap, row := "revision row (deleted); head.revision locked" },
    { transition := "prune", guard := "no dependent references the revision",
      backing := .sharedGuardRow, row := "the revision row, which every dependent's insert locks" },
    { transition := "reserveUrl", guard := "the URL is not reserved",
      backing := .uniqueKey, row := "route_url_reservations (version-independent digest)" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Control.Revision
