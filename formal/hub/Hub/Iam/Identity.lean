import Hub.Iam.Gate
import Hub.Iam.Reparent
import Hub.Iam.Minting
import Hub.Sql.Guard

/-!
# The identity machine

`Hub.Iam.Gate`, `Hub.Iam.Owners`, `Hub.Iam.Refresh`, `Hub.Iam.Sessions`,
`Hub.Iam.Devices`, and `Hub.Iam.Artifacts` each specify one table and its
rules. They share rows: a membership is what the last-owner rule protects and
what the gate reads; a refresh family, a session, and a device grant are each
backed by a credential the gate checks; deleting a principal touches all of
them. This module is the one machine over all of those rows. Its steps are
the identity transactions as the service performs them, and
`Hub.Iam.IdentityInvariant` and `Hub.Iam.IdentitySafety` prove the properties
that need more than one table.

## The state

* `core` is the gate's state (`Hub.Iam.Gate.State`): principals with
  incarnations, memberships, credentials, scopes with closures, and
  organization lifecycle. There is one membership table. The last-owner rule
  is stated over it, and the gate reads it.
* `human` says which principals are users. Only a user counts as an owner.
* `families`, `sessions`, `devices`, and `artifacts` are the other identity
  tables, reduced to what joins them to the core: which credential backs a
  family or a session, which incarnation of which principal approved a device
  grant or is named by an artifact. Lifetimes, generations, and CSRF binding
  stay in the modules that own them.
* `issued` is the counter every identifier is drawn from.
* `audit` is the identity audit log.

## The steps

Every step is one transaction. Its effect on the core is a short list of
steps of the gate's own machine (`coreEvents`), so whatever is proved of every
reachable state of `Hub.Iam.Gate` and `Hub.Iam.Reparent` holds of `core` in
every reachable state here (`Hub.Iam.Identity.core_run`).

The joins a step performs in the same transaction:

* **Creating an organization** inserts its scope and its founder's owner
  membership together.
* **A membership write** (`grant`, `revoke`, accepting an invitation, deleting
  a principal) is refused if it would leave an organization that has a human
  owner without one. The check is on the rows as they will be after the
  write (`keeps`).
* **Issuing a credential** names the principal that mints it. The step is
  allowed only if the minter controls the owner's credentials and both hold
  every stored permission at the credential's scope
  (`mintable`, which is `Hub.Iam.Minting.mayMint` on the memberships this
  transaction reads). The check and the insert are one transaction;
  `Hub.Iam.Joined.stale_check_mints_beyond_minter` shows what a check made
  earlier admits.
* **Revoking a refresh family** revokes the credential that backs it.
  **Revoking a credential** revokes every family it backs and deletes every
  session it backs. **Signing out** revokes the session's credential.
* **Deleting a principal** deletes its memberships (in the core), its
  sessions, the device grants it approved, and the artifacts that name it,
  and revokes the families its credentials back. Its credentials are refused
  from that state on because their incarnation is no longer current.
* **Delivering a device grant** issues the credential and the refresh family
  of the new login to the incarnation that approved, and only while that
  incarnation is current.
* **Consuming an artifact** performs its effect (a membership for an
  invitation, a session for a sign-in link) only for the incarnation it was
  issued to, and an invitation only into a scope whose organization is
  active.
* **Every step appends one audit record**, numbered by its position.

## Design decisions

**Identifiers come from one counter.** Every credential, family, session,
device code, and artifact key is `issued + 1` or `issued + 2` and the counter
only grows, so a dead identifier stays dead. `Hub.Iam.Gate` requires the same
of credentials (an identifier larger than every one issued before), and the
counter here stays at or above the gate's. Under the weaker rule "no row has
this identifier" a pruned identifier can be issued again, and a bearer minted
from the pruned credential then resolves to the new one
(`Hub.Iam.Identity.reissued_id_admits_old_bearer`).

**Every credential kind reaches the gate.** A bearer names its credential. A
bearer minted by a refresh rotation is honored only while its family is not
revoked, and then through the family's credential. A session's request goes
through the session's credential. `admit` resolves the credential and calls
the gate; there is no second authorization path, so a property of the gate (a
soft-deleted organization authorizes nothing) is a property of every kind.

## What backs each guard

`guards` lists them. The owner check reads membership rows the transaction
does not write; it is backed by the organization's guard version, which every
membership write compares and advances (`Hub.Iam.Owners`). Cascades are
statements of the same transaction keyed by the row being revoked or deleted.

## Theorems

* `guards_backed`: every guard is backed.
* `check_iff`, `run_reaches`: the executable check decides the guard, and a
  replay takes only steps of the protocol.
* `admit_sound`: an admitted request resolved to a credential the gate
  admitted in the same state.
* `audit_one_per_step`: a step appends exactly one record, naming the step.
* `audit_step_length`, `audit_monotone`: the log grows by one per step.
* `audit_append_only`: after any run the earlier log is a suffix of the log.
* `silent_run_changes_nothing`: a run that adds no audit record changed
  nothing.
* `refused_writes_nothing`: a refused step writes no record and changes
  nothing.
-/

namespace Hub.Iam.Identity

open Hub.Iam.Gate (Denial Request)

/-! ## Rows -/

/-- A refresh family and the credential that backs it. -/
structure Family where
  /-- The family's identifier. -/
  id : Nat
  /-- The credential every bearer minted by the family names. -/
  token : Nat
  /-- Whether the family is revoked. -/
  revoked : Bool
  deriving DecidableEq, Repr

/-- A browser session and the credential that backs it. -/
structure Session where
  /-- The session's identifier. -/
  id : Nat
  /-- The user signed in. -/
  user : Nat
  /-- The incarnation of the user the session was created for. -/
  incarnation : Nat
  /-- The credential the session's requests are checked through. -/
  token : Nat
  deriving DecidableEq, Repr

/-- A device grant: pending until approved, then waiting to be delivered. -/
structure Device where
  /-- The device code. -/
  code : Nat
  /-- The principal and incarnation that approved, once approved. -/
  approver : Option (Nat × Nat)
  deriving DecidableEq, Repr

/-- A single-use artifact bound to a principal: an invitation or a sign-in
link. -/
structure Artifact where
  /-- The artifact's key. -/
  key : Nat
  /-- The principal it is for. -/
  principal : Nat
  /-- The incarnation of that principal it was issued to. -/
  incarnation : Nat
  /-- The membership an invitation confers; a sign-in link has none. -/
  invite : Option (Scope × Role)
  deriving DecidableEq, Repr

/-- One identity transaction. -/
inductive Event where
  /-- Create a principal; `human` says whether it is a user. -/
  | createPrincipal (id : Nat) (human : Bool)
  /-- Delete a principal and everything it holds. -/
  | deletePrincipal (id : Nat)
  /-- Create an organization with `founder` as its owner. -/
  | createOrg (org founder : Nat)
  /-- Give a principal a role at a scope, replacing any role it held there. -/
  | grant (principal : Nat) (scope : Scope) (role : Role)
  /-- Remove a principal's role at a scope. -/
  | revoke (principal : Nat) (scope : Scope)
  /-- Soft-delete an organization, by the deleting replica's clock. -/
  | softDeleteOrg (org : Nat) (clock : Nat)
  /-- Restore a soft-deleted organization. -/
  | restoreOrg (org : Nat)
  /-- Purge a soft-deleted organization, by the purging replica's clock. -/
  | purgeOrg (org : Nat) (clock : Nat)
  /-- Create a project, registry, or cache beneath an existing scope. -/
  | addScope (scope parent : Scope)
  /-- Move a scope under another parent. -/
  | moveScope (scope parent : Scope)
  /-- `minter` issues a credential to `owner`, bound to `scope` and storing
  `perms`. -/
  | issueToken (minter owner : Nat) (scope : Scope) (perms : List Permission)
  /-- Revoke a credential, the families it backs, and the sessions it backs. -/
  | revokeToken (id : Nat)
  /-- Delete the row of a credential that can no longer authorize. -/
  | pruneToken (id : Nat)
  /-- Start a refresh family backed by a credential. -/
  | startFamily (token : Nat)
  /-- Revoke a refresh family and the credential that backs it: logout of a
  CLI login, or reuse of a consumed refresh credential. -/
  | revokeFamily (family : Nat)
  /-- Delete the row of a revoked family. -/
  | pruneFamily (family : Nat)
  /-- Create a session for a user whose sign-in was just proven. -/
  | login (user : Nat)
  /-- End a session and revoke its credential. -/
  | logout (session : Nat)
  /-- Start a device grant. -/
  | startDevice
  /-- A signed-in user approves a device grant. -/
  | approveDevice (code approver : Nat)
  /-- Deliver an approved device grant: issue its credential and family. -/
  | deliverDevice (code : Nat) (scope : Scope) (perms : List Permission)
  /-- Deny, expire, or prune a device grant. -/
  | cancelDevice (code : Nat)
  /-- Issue an invitation (`invite` given) or a sign-in link to a principal. -/
  | issueArtifact (principal : Nat) (invite : Option (Scope × Role))
  /-- Consume an artifact and perform its effect. -/
  | consumeArtifact (key : Nat)
  /-- Cancel, expire, or prune an artifact. -/
  | dropArtifact (key : Nat)
  deriving DecidableEq, Repr

/-- One audit record. -/
structure Record where
  /-- The record's position in the log, from zero. -/
  seq : Nat
  /-- The transaction it records. -/
  event : Event
  deriving DecidableEq, Repr

/-- Every identity table. -/
structure State where
  /-- The rows the gate reads. -/
  core : Gate.State
  /-- Whether a principal identifier belongs to a user. -/
  human : Nat → Bool
  /-- The last identifier issued. -/
  issued : Nat
  /-- The refresh families. -/
  families : List Family
  /-- The sessions. -/
  sessions : List Session
  /-- The device grants not yet delivered or cancelled. -/
  devices : List Device
  /-- The artifacts not yet consumed or dropped. -/
  artifacts : List Artifact
  /-- The audit log, newest first. -/
  audit : List Record

/-- A new instance. -/
def State.initial : State :=
  { core := Gate.State.initial, human := fun _ => false, issued := 0, families := [],
    sessions := [], devices := [], artifacts := [], audit := [] }

/-- The family with the given identifier. -/
def familyOf (s : State) (id : Nat) : Option Family :=
  s.families.find? fun row => decide (row.id = id)

/-- The session with the given identifier. -/
def sessionOf (s : State) (id : Nat) : Option Session :=
  s.sessions.find? fun row => decide (row.id = id)

/-- The device grant with the given code. -/
def deviceOf (s : State) (code : Nat) : Option Device :=
  s.devices.find? fun row => decide (row.code = code)

/-- The artifact with the given key. -/
def artifactOf (s : State) (key : Nat) : Option Artifact :=
  s.artifacts.find? fun row => decide (row.key = key)

/-- A principal's current incarnation; zero is never issued. -/
def incarnationOf (s : State) (principal : Nat) : Nat :=
  (s.core.principals principal).getD 0

/-- The scope of an organization. -/
def orgScope (org : Nat) : Scope :=
  .resource .org org

/-- Whether a scope is an organization's. -/
def isOrg : Scope → Bool
  | .resource .org _ => true
  | _ => false

/-! ## The effect on the core -/

/-- One step of the core: a step of the gate's machine or a move. -/
inductive CoreEvent where
  /-- A step of `Hub.Iam.Gate`. -/
  | gate (e : Gate.Event)
  /-- A move of `Hub.Iam.Reparent`. -/
  | move (scope parent : Scope)
  deriving DecidableEq, Repr

/-- What one core step does. -/
def applyCore (tm : Timing) (core : Gate.State) : CoreEvent → Gate.State
  | .gate e => Gate.apply tm core e
  | .move scope parent => Reparent.move core scope parent

/-- The core steps that revoke a credential, or none when it has no row. -/
def revoking (s : State) (token : Nat) : List CoreEvent :=
  if (Gate.tokenOf s.core token).isSome then [.gate (.revokeToken token)] else []

/-- The core steps of a transaction, in order. -/
def coreEvents (s : State) : Event → List CoreEvent
  | .createPrincipal id _ => [.gate (.createPrincipal id)]
  | .deletePrincipal id => [.gate (.deletePrincipal id)]
  | .createOrg org founder =>
    [.gate (.createOrg org (orgScope org)), .gate (.grant founder (orgScope org) .owner)]
  | .grant principal scope role => [.gate (.grant principal scope role)]
  | .revoke principal scope => [.gate (.revoke principal scope)]
  | .softDeleteOrg org clock => [.gate (.softDeleteOrg org clock)]
  | .restoreOrg org => [.gate (.restoreOrg org)]
  | .purgeOrg org clock => [.gate (.purgeOrg org clock)]
  | .addScope scope parent => [.gate (.addScope scope parent)]
  | .moveScope scope parent => [.move scope parent]
  | .issueToken _ owner scope perms => [.gate (.issueToken (s.issued + 1) owner scope perms)]
  | .revokeToken id => [.gate (.revokeToken id)]
  | .pruneToken id => [.gate (.pruneToken id)]
  | .revokeFamily family =>
    match familyOf s family with
    | some row => revoking s row.token
    | none => []
  | .login user => [.gate (.issueToken (s.issued + 1) user .instance Permission.all)]
  | .logout session =>
    match sessionOf s session with
    | some row => revoking s row.token
    | none => []
  | .deliverDevice code scope perms =>
    match deviceOf s code with
    | some ⟨_, some (approver, _)⟩ => [.gate (.issueToken (s.issued + 1) approver scope perms)]
    | _ => []
  | .consumeArtifact key =>
    match artifactOf s key with
    | some row =>
      match row.invite with
      | some (scope, role) => [.gate (.grant row.principal scope role)]
      | none => [.gate (.issueToken (s.issued + 1) row.principal .instance Permission.all)]
    | none => []
  | .startFamily _ | .pruneFamily _ | .startDevice | .approveDevice _ _ | .cancelDevice _
  | .issueArtifact _ _ | .dropArtifact _ => []

/-- The core after a transaction. -/
def coreAfter (tm : Timing) (s : State) (e : Event) : Gate.State :=
  (coreEvents s e).foldl (applyCore tm) s.core

/-! ## The effect on the other tables -/

/-- How many identifiers a transaction draws. When it draws two, the first
names the credential and the second the row that credential backs. -/
def minted (s : State) : Event → Nat
  | .issueToken _ _ _ _ | .startFamily _ | .startDevice | .issueArtifact _ _ => 1
  | .login _ | .deliverDevice _ _ _ => 2
  | .consumeArtifact key =>
    match artifactOf s key with
    | some ⟨_, _, _, none⟩ => 2
    | _ => 0
  | _ => 0

/-- The identifiers of the credentials a principal owns. -/
def tokensOwned (s : State) (principal : Nat) : List Nat :=
  (s.core.tokens.filter fun token => decide (token.owner = principal)).map (·.id)

/-- The families with those selected by `hit` revoked. -/
def revokeWhere (hit : Family → Bool) (families : List Family) : List Family :=
  families.map fun row => if hit row then { row with revoked := true } else row

/-- The family table after a transaction. -/
def familiesAfter (s : State) : Event → List Family
  | .startFamily token => s.families ++ [⟨s.issued + 1, token, false⟩]
  | .deliverDevice code _ _ =>
    match deviceOf s code with
    | some ⟨_, some _⟩ => s.families ++ [⟨s.issued + 2, s.issued + 1, false⟩]
    | _ => s.families
  | .revokeFamily family => revokeWhere (fun row => decide (row.id = family)) s.families
  | .revokeToken id => revokeWhere (fun row => decide (row.token = id)) s.families
  | .deletePrincipal id =>
    revokeWhere (fun row => (tokensOwned s id).contains row.token) s.families
  | .pruneFamily family => s.families.filter fun row => decide (row.id ≠ family)
  | _ => s.families

/-- The session table after a transaction. -/
def sessionsAfter (s : State) : Event → List Session
  | .login user => s.sessions ++ [⟨s.issued + 2, user, incarnationOf s user, s.issued + 1⟩]
  | .consumeArtifact key =>
    match artifactOf s key with
    | some ⟨_, principal, _, none⟩ =>
      s.sessions ++ [⟨s.issued + 2, principal, incarnationOf s principal, s.issued + 1⟩]
    | _ => s.sessions
  | .logout session => s.sessions.filter fun row => decide (row.id ≠ session)
  | .revokeToken id => s.sessions.filter fun row => decide (row.token ≠ id)
  | .deletePrincipal id => s.sessions.filter fun row => decide (row.user ≠ id)
  | _ => s.sessions

/-- The device table after a transaction. -/
def devicesAfter (s : State) : Event → List Device
  | .startDevice => s.devices ++ [⟨s.issued + 1, none⟩]
  | .approveDevice code approver =>
    s.devices.map fun row =>
      if row.code = code then { row with approver := some (approver, incarnationOf s approver) }
      else row
  | .deliverDevice code _ _ => s.devices.filter fun row => decide (row.code ≠ code)
  | .cancelDevice code => s.devices.filter fun row => decide (row.code ≠ code)
  | .deletePrincipal id =>
    s.devices.filter fun row => row.approver.all fun by_ => decide (by_.1 ≠ id)
  | _ => s.devices

/-- The artifact table after a transaction. -/
def artifactsAfter (s : State) : Event → List Artifact
  | .issueArtifact principal invite =>
    s.artifacts ++ [⟨s.issued + 1, principal, incarnationOf s principal, invite⟩]
  | .consumeArtifact key => s.artifacts.filter fun row => decide (row.key ≠ key)
  | .dropArtifact key => s.artifacts.filter fun row => decide (row.key ≠ key)
  | .deletePrincipal id => s.artifacts.filter fun row => decide (row.principal ≠ id)
  | _ => s.artifacts

/-- Which principals are users after a transaction. -/
def humanAfter (s : State) : Event → Nat → Bool
  | .createPrincipal id human => fun other => if other = id then human else s.human other
  | _ => s.human

/-- What a transaction does. -/
def apply (tm : Timing) (s : State) (e : Event) : State :=
  { core := coreAfter tm s e
    human := humanAfter s e
    issued := s.issued + minted s e
    families := familiesAfter s e
    sessions := sessionsAfter s e
    devices := devicesAfter s e
    artifacts := artifactsAfter s e
    audit := ⟨s.audit.length, e⟩ :: s.audit }

/-! ## Guards -/

/-- Whether a scope has a live human owner: a membership with the owner role,
held by a user, recorded for that user's current incarnation. -/
def ownerAt (human : Nat → Bool) (core : Gate.State) (scope : Scope) : Bool :=
  core.memberships.any fun m =>
    decide (m.scope = scope) && decide (m.role = .owner) && human m.principal &&
      decide (core.principals m.principal = some m.incarnation)

/-- Whether a write keeps an organization owned: at an organization's scope
that has a live human owner before the write, one remains after it. -/
def keeps (human : Nat → Bool) (before after : Gate.State) (scope : Scope) : Bool :=
  !isOrg scope || !ownerAt human before scope || ownerAt human after scope

/-- Whether an approved device grant can be delivered: the incarnation that
approved it is still current. -/
def deliverable (s : State) (code : Nat) : Bool :=
  match deviceOf s code with
  | some ⟨_, some (approver, incarnation)⟩ =>
    decide (s.core.principals approver = some incarnation)
  | _ => false

/-- Whether an artifact can be consumed: it names the current incarnation of
its principal; an invitation leads into a scope whose organization is active
and keeps that organization owned; a sign-in link is for a user. -/
def consumable (tm : Timing) (s : State) (key : Nat) : Bool :=
  match artifactOf s key with
  | some row =>
    decide (s.core.principals row.principal = some row.incarnation) &&
      match row.invite with
      | some (scope, _) =>
        (Gate.contextOf s.core scope).isSome &&
          keeps s.human s.core (coreAfter tm s (.consumeArtifact key)) scope
      | none => s.human row.principal
  | none => false

/-- How the owner of a credential relates to the principal minting it: the
minter itself, a service account, or another user. -/
def whom (s : State) (minter owner : Nat) : Minting.Owner :=
  if owner = minter then .self else if s.human owner then .otherUser else .serviceAccount

/-- Whether `minter` may mint, for `owner`, a credential bound to `scope` that
stores `perms`, in this state: the scope exists and its organization is
active, the minter is a live principal, and `Hub.Iam.Minting.mayMint` holds
of the minter's and the owner's current memberships at that scope. -/
def mintable (s : State) (minter owner : Nat) (scope : Scope) (perms : List Permission) : Bool :=
  match Gate.contextOf s.core scope with
  | some ctx =>
    (s.core.principals minter).isSome &&
      Minting.mayMint (Gate.grantsOf s.core minter (incarnationOf s minter))
        (Gate.grantsOf s.core owner (incarnationOf s owner)) (whom s minter owner) ctx perms
  | none => false

/-- When a transaction may happen. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .createPrincipal id _ => s.core.principals id = none
  | .deletePrincipal id =>
    (s.core.principals id).isSome = true ∧
      ∀ m ∈ s.core.memberships, m.principal = id →
        keeps s.human s.core (coreAfter tm s (.deletePrincipal id)) m.scope = true
  | .createOrg org founder =>
    s.core.orgs org = none ∧ Gate.rowOf s.core (orgScope org) = none ∧
      (s.core.principals founder).isSome = true ∧ s.human founder = true
  | .grant principal scope role =>
    (s.core.principals principal).isSome = true ∧ (Gate.rowOf s.core scope).isSome = true ∧
      keeps s.human s.core (coreAfter tm s (.grant principal scope role)) scope = true
  | .revoke principal scope =>
    Gate.Allowed s.core (.revoke principal scope) ∧
      keeps s.human s.core (coreAfter tm s (.revoke principal scope)) scope = true
  | .softDeleteOrg org clock => Gate.Allowed s.core (.softDeleteOrg org clock)
  | .restoreOrg org => Gate.Allowed s.core (.restoreOrg org)
  | .purgeOrg org clock => Gate.Allowed s.core (.purgeOrg org clock)
  | .addScope scope parent =>
    Gate.Allowed s.core (.addScope scope parent) ∧ Reparent.movable scope = true
  | .moveScope scope parent => Reparent.mayMove s.core scope parent = true
  | .issueToken minter owner scope perms =>
    (s.core.principals owner).isSome = true ∧ mintable s minter owner scope perms = true
  | .revokeToken id => Gate.Allowed s.core (.revokeToken id)
  | .pruneToken id => Gate.Allowed s.core (.pruneToken id)
  | .startFamily token => ∃ row ∈ s.core.tokens, row.id = token ∧ row.revoked = false
  | .revokeFamily family => (familyOf s family).isSome = true
  | .pruneFamily family =>
    (familyOf s family).isSome = true ∧ ∀ row ∈ s.families, row.id = family → row.revoked = true
  | .login user => (s.core.principals user).isSome = true ∧ s.human user = true
  | .logout session => (sessionOf s session).isSome = true
  | .startDevice => True
  | .approveDevice code approver =>
    (∃ row ∈ s.devices, row.code = code) ∧
      (∀ row ∈ s.devices, row.code = code → row.approver = none) ∧
      (s.core.principals approver).isSome = true ∧ s.human approver = true
  | .deliverDevice code _ _ => deliverable s code = true
  | .cancelDevice code => (deviceOf s code).isSome = true
  | .issueArtifact principal invite =>
    (s.core.principals principal).isSome = true ∧
      (invite.all fun to => (Gate.rowOf s.core to.1).isSome) = true
  | .consumeArtifact key => consumable tm s key = true
  | .dropArtifact key => (artifactOf s key).isSome = true

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- The guards of the identity transactions and what backs each. -/
def guards : List Sql.GuardDecl :=
  [{ transition := "createPrincipal", guard := "the identifier is free",
     backing := .uniqueKey, row := "principals.id" },
   { transition := "deletePrincipal", guard := "every organization keeps a human owner",
     backing := .sharedGuardRow, row := "the guard version of each organization the principal belongs to" },
   { transition := "createOrg", guard := "the organization and its scope are new",
     backing := .uniqueKey, row := "orgs.id, authorization_scopes.scope_key" },
   { transition := "createOrg", guard := "the founder is a live user",
     backing := .lockedRow, row := "the founder's principal row" },
   { transition := "grant", guard := "the principal is live",
     backing := .lockedRow, row := "the principal row, whose incarnation the membership records" },
   { transition := "grant", guard := "the organization keeps a human owner",
     backing := .sharedGuardRow, row := "the organization's guard version" },
   { transition := "revoke", guard := "the organization keeps a human owner",
     backing := .sharedGuardRow, row := "the organization's guard version" },
   { transition := "softDeleteOrg, restoreOrg, purgeOrg", guard := "the organization's status",
     backing := .compareAndSwap, row := "orgs.deleted_at" },
   { transition := "addScope, moveScope", guard := "the parent exists and is not beneath the scope",
     backing := .lockedRow, row := "the parent's scope row" },
   { transition := "issueToken, login, deliverDevice", guard := "the owner's incarnation is current",
     backing := .lockedRow, row := "the owner's principal row" },
   { transition := "issueToken", guard := "the minter controls the owner's credentials and holds every stored permission, and so does the owner",
     backing := .sharedGuardRow, row := "the guard version of the organization the scope belongs to (the instance's guard row for a scope outside every organization), compared in the inserting statement and advanced by every membership write beneath it" },
   { transition := "issueToken", guard := "the scope exists and its organization is active",
     backing := .lockedRow, row := "the scope row joined to its organization row in the inserting statement" },
   { transition := "revokeToken, revokeFamily, logout", guard := "the row exists",
     backing := .compareAndSwap, row := "the credential, family, or session row" },
   { transition := "pruneToken, pruneFamily", guard := "the row can no longer authorize",
     backing := .compareAndSwap, row := "the row deleted, with its revoked flag in the predicate" },
   { transition := "approveDevice", guard := "the grant is pending",
     backing := .compareAndSwap, row := "device_grants.status" },
   { transition := "deliverDevice", guard := "the grant is approved and undelivered",
     backing := .compareAndSwap, row := "device_grants.status" },
   { transition := "consumeArtifact", guard := "the artifact is unconsumed",
     backing := .compareAndSwap, row := "the artifact row" },
   { transition := "consumeArtifact", guard := "the invited scope's organization is active",
     backing := .sharedGuardRow, row := "the organization's guard version" },
   { transition := "every transition", guard := "the audit sequence number is the next one",
     backing := .uniqueKey, row := "identity_audit.seq" }]

/-- Every guard is backed. -/
theorem guards_backed : Sql.allBacked guards = true := by
  decide

/-! ## Deciding a step -/

/-- Why a transaction is refused. -/
inductive Refusal where
  /-- A refusal of the gate's own machine, for a transaction that is one of
  its steps. -/
  | gate (why : Gate.Refusal)
  /-- A refused move. -/
  | move (why : Reparent.Refusal)
  /-- Create: the principal identifier is in use. -/
  | principalExists
  /-- No live principal has this identifier. -/
  | noSuchPrincipal
  /-- The principal is not a user. -/
  | notHuman
  /-- The write would leave an organization without a human owner. -/
  | lastOwner
  /-- Create: the organization or its scope exists. -/
  | orgExists
  /-- The scope does not exist. -/
  | noSuchScope
  /-- Add scope: only a project, registry, or cache is created this way. -/
  | wrongKind
  /-- Issue token: the scope is unavailable, or the minter does not control
  the owner's credentials, or a stored permission is not held by the minter
  or by the owner at the scope. -/
  | mintRefused
  /-- Start family: the credential does not exist or is revoked. -/
  | noSuchToken
  /-- No refresh family has this identifier. -/
  | noSuchFamily
  /-- Prune family: the family is not revoked. -/
  | familyLive
  /-- No session has this identifier. -/
  | noSuchSession
  /-- No device grant has this code. -/
  | noSuchDevice
  /-- Approve: the grant is already approved. -/
  | deviceNotPending
  /-- Deliver: the grant is not approved, or its approver is gone. -/
  | deviceNotDeliverable
  /-- No artifact has this key. -/
  | noSuchArtifact
  /-- Consume: the principal is gone, the scope's organization is not active,
  or the invitation would remove a last owner. -/
  | artifactUnusable
  deriving DecidableEq, Repr

/-- Whether a transaction is allowed can be computed. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> simp only [Allowed] <;> infer_instance

/-- The reason reported when a transaction is refused. -/
def reason (s : State) : Event → Refusal
  | .createPrincipal _ _ => .principalExists
  | .deletePrincipal id => firstFailure .lastOwner [((s.core.principals id).isSome, .noSuchPrincipal)]
  | .createOrg org founder =>
    firstFailure .notHuman
      [((s.core.orgs org).isNone && (Gate.rowOf s.core (orgScope org)).isNone, .orgExists),
       ((s.core.principals founder).isSome, .noSuchPrincipal)]
  | .grant principal scope _ =>
    firstFailure .lastOwner
      [((s.core.principals principal).isSome, .noSuchPrincipal),
       ((Gate.rowOf s.core scope).isSome, .noSuchScope)]
  | .revoke principal scope =>
    firstFailure .lastOwner
      [(decide (Gate.Allowed s.core (.revoke principal scope)), .gate .noSuchMembership)]
  | .softDeleteOrg org clock => .gate (Gate.reason s.core (.softDeleteOrg org clock))
  | .restoreOrg org => .gate (Gate.reason s.core (.restoreOrg org))
  | .purgeOrg org clock => .gate (Gate.reason s.core (.purgeOrg org clock))
  | .addScope scope parent =>
    firstFailure (.gate (Gate.reason s.core (.addScope scope parent)))
      [(Reparent.movable scope, .wrongKind)]
  | .moveScope scope parent =>
    match Reparent.check s.core scope parent with
    | .error why => .move why
    | .ok _ => .move .noSuchScope
  | .issueToken _ owner _ _ =>
    firstFailure .mintRefused [((s.core.principals owner).isSome, .noSuchPrincipal)]
  | .revokeToken id => .gate (Gate.reason s.core (.revokeToken id))
  | .pruneToken id => .gate (Gate.reason s.core (.pruneToken id))
  | .startFamily _ => .noSuchToken
  | .revokeFamily _ => .noSuchFamily
  | .pruneFamily family => firstFailure .familyLive [((familyOf s family).isSome, .noSuchFamily)]
  | .login user => firstFailure .notHuman [((s.core.principals user).isSome, .noSuchPrincipal)]
  | .logout _ => .noSuchSession
  | .startDevice => .noSuchDevice
  | .approveDevice code approver =>
    firstFailure .notHuman
      [((deviceOf s code).isSome, .noSuchDevice),
       (s.devices.all fun row => !decide (row.code = code) || row.approver.isNone,
        .deviceNotPending),
       ((s.core.principals approver).isSome, .noSuchPrincipal)]
  | .deliverDevice code _ _ =>
    firstFailure .deviceNotDeliverable [((deviceOf s code).isSome, .noSuchDevice)]
  | .cancelDevice _ => .noSuchDevice
  | .issueArtifact principal _ =>
    firstFailure .noSuchScope [((s.core.principals principal).isSome, .noSuchPrincipal)]
  | .consumeArtifact key =>
    firstFailure .artifactUnusable [((artifactOf s key).isSome, .noSuchArtifact)]
  | .dropArtifact _ => .noSuchArtifact

/-- Decides a transaction, naming a reason when it refuses. -/
def check (tm : Timing) (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed transactions. -/
theorem check_iff {tm : Timing} {s : State} {e : Event} :
    check tm s e = .ok () ↔ Allowed tm s e := by
  unfold check
  split <;> simp [*]

/-- Replays transactions from a state; a refused one changes nothing. -/
def run (tm : Timing) (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay (check tm) (apply tm) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (tm : Timing) (s : State) (events : List Event) :
    Star (Step tm) s (run tm s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

/-! ## Admission -/

/-- What a request presents. -/
inductive Credential where
  /-- A bearer naming its credential directly: an access token's bearer. -/
  | bearer (token : Nat)
  /-- A bearer minted by a rotation of a refresh family. -/
  | refreshed (family : Nat)
  /-- A browser session. -/
  | session (id : Nat)
  deriving DecidableEq, Repr

/-- One request, after its signature or cookie has been verified. -/
structure Ask where
  /-- What the request presents. -/
  credential : Credential
  /-- The claims of the bearer, or the claims the session's bearer was minted
  with. -/
  claims : Claims
  /-- When the bearer expires. -/
  expires : Nat
  /-- The gate's clock. -/
  clock : Nat
  /-- The permission the request needs. -/
  permission : Permission
  /-- The scope the request acts on. -/
  target : Scope
  deriving Repr

/-- The credential a request is checked through: the bearer's own, the
credential backing an unrevoked family, or the credential backing a session
that exists. -/
def backing (s : State) : Credential → Option Nat
  | .bearer token => some token
  | .refreshed family =>
    match familyOf s family with
    | some row => if row.revoked then none else some row.token
    | none => none
  | .session id => (sessionOf s id).map (·.token)

/-- The gate's request for a resolved credential. -/
def Ask.request (ask : Ask) (token : Nat) : Request :=
  { token := token, claims := ask.claims, expires := ask.expires, clock := ask.clock,
    permission := ask.permission, target := ask.target }

/-- The decision for a request of any credential kind: resolve the
credential, then ask the gate, all from one state. -/
def admit (s : State) (ask : Ask) : Except Denial Grant :=
  match backing s ask.credential with
  | some token => Gate.gate s.core (ask.request token)
  | none => .error .unknownCredential

/-- Whether a request is admitted. -/
def admits (s : State) (ask : Ask) : Bool :=
  match admit s ask with
  | .ok _ => true
  | .error _ => false

/-- An admitted request resolved to a credential, and the gate admitted that
credential's request in the same state. Everything `Hub.Iam.Gate.gate_sound`
says of the gate's admissions therefore holds of every credential kind. -/
theorem admit_sound {s : State} {ask : Ask} {grant : Grant} (admitted : admit s ask = .ok grant) :
    ∃ token, backing s ask.credential = some token ∧
      Gate.gate s.core (ask.request token) = .ok grant := by
  unfold admit at admitted
  split at admitted
  · next token resolved => exact ⟨token, resolved, admitted⟩
  · contradiction

/-! ## The audit log -/

/-- A step appends exactly one record, numbered by its position and naming
the transaction, and leaves every earlier record as it was. -/
theorem audit_one_per_step (tm : Timing) (s : State) (e : Event) :
    (apply tm s e).audit = ⟨s.audit.length, e⟩ :: s.audit :=
  rfl

/-- A step lengthens the log by one. -/
theorem audit_step_length {tm : Timing} {s t : State} (step : Step tm s t) :
    t.audit.length = s.audit.length + 1 := by
  obtain ⟨e, _, rfl⟩ := step
  rfl

/-- The log never shrinks. -/
theorem audit_monotone {tm : Timing} {s t : State} (run : Star (Step tm) s t) :
    s.audit.length ≤ t.audit.length := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih =>
    have := audit_step_length step
    omega

/-- The log is append-only: after any run, the log as it was is a suffix of
the log as it is. No step rewrites or removes a record. -/
theorem audit_append_only {tm : Timing} {s t : State} (run : Star (Step tm) s t) :
    ∃ added, t.audit = added ++ s.audit := by
  induction run with
  | refl => exact ⟨[], rfl⟩
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    obtain ⟨added, same⟩ := ih
    exact ⟨⟨_, e⟩ :: added, by rw [audit_one_per_step, same]; rfl⟩

/-- A run that added no audit record took no step: no identity mutation
happens without its record. -/
theorem silent_run_changes_nothing {tm : Timing} {s t : State} (run : Star (Step tm) s t)
    (silent : t.audit.length = s.audit.length) : t = s := by
  cases run with
  | refl => rfl
  | tail earlier step =>
    have grew := audit_step_length step
    have before := audit_monotone earlier
    omega

/-- A refused transaction writes no record and changes nothing. -/
theorem refused_writes_nothing {tm : Timing} {s : State} {e : Event} (refused : ¬ Allowed tm s e) :
    (attempt (check tm) (apply tm) s e).2 = s := by
  unfold attempt
  cases decided : check tm s e with
  | ok done => exact absurd (check_iff.mp decided) refused
  | error why => rfl

end Hub.Iam.Identity
