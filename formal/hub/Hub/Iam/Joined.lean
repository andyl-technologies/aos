import Hub.Machine
import Hub.Iam.Ceiling
import Hub.Iam.IdentityUsable
import Hub.Iam.Ending
import Hub.Iam.Devices
import Hub.Iam.Artifacts
import Hub.Iam.Owners

/-!
# The identity protocols, run together

`Hub.Iam.Identity` is the machine over every identity table: who exists, who
holds what, which credentials, families, sessions, device grants, and
artifacts there are, and what the gate admits. Other modules each specify
one protocol in full, with the state the identity machine leaves out: refresh
generations and lifetimes (`Hub.Iam.Refresh`), session lifetimes and the sudo
window (`Hub.Iam.Session`), device-grant phases and expiry (`Hub.Iam.Device`),
artifact bindings and expiry (`Hub.Iam.Artifacts`), access-token rotation
(`Hub.Iam.Tokens`), the owner guard version (`Hub.Iam.Owners`), and passkey
signature counters (`Hub.Iam.Passkey`).

This module runs them as one machine. A state holds all of their states, a
second artifact table for WebAuthn challenges, the user each passkey belongs
to, and, for each kind of row that the identity machine shares with a
protocol, a table linking the identity machine's identifier to the
protocol's own. A transaction is a set of steps, at most one of each
machine, committed together.

## What a joint transaction is

**Every part is allowed by its own machine.** A transaction commits only if
each step in it passes its own machine's guard in the state before
(`Allowed`). Nothing is weakened: the identity machine's last-owner check
and minting rule, the refresh machine's lifetimes, the device grant's expiry
all apply.

**Rows shared by two machines are written by both, in one transaction.**
`paired` is the list of which steps must travel together:

* A family row is created in the identity machine exactly when a refresh
  family is started, and the two are linked. Presenting a consumed refresh
  credential revokes the identity family in the same transaction
  (`familyRule`).
* A session row is created in the identity machine exactly when a browser
  session is started. Ending or pruning a browser session ends the linked
  identity session if it still exists (`sessionRule`).
* A device grant is approved in both machines together, and the protocol
  clamps the approval by the approver's memberships as the identity machine
  holds them, not by a list the request supplies. It is delivered only with
  a `poll` of the linked grant, for permissions that were approved and that
  the approver still holds at the delivered scope (`deviceRule`, `delivers`).
* An artifact is consumed in the identity machine only with a `consume` of
  the linked artifact (`artifactRule`).
* A credential is issued by a principal exactly when an access token is,
  storing the same permissions. Rotating an access token issues a credential
  for the same owner, scope, and permissions as the one it replaces, so a
  rotation is a mint and passes the minting rule again (`tokenRule`).
* The owner machine takes exactly the step an identity step owes it
  (`owed`): creating an organization, a role given or removed at an
  organization's scope, a lifecycle change, and the deletion of a principal.
  An identity provider's role mapping travels with the grant it makes, or
  with nothing when it is skipped. A transfer of ownership is two
  transactions here, the grant and then the revocation (`ownersRule`).
* A passkey registration or assertion consumes a WebAuthn challenge, and an
  assertion is the sign-in of the passkey's own user (`passkeyRule`).

**A row is ended on both sides in one transaction.** This is what makes the
product one machine rather than several that happen to share identifiers.

* When an identity step leaves an identity row unusable (a credential
  revoked, a principal deleted, an organization purged), the transaction
  ends every linked protocol row by that protocol's own step: families are
  revoked, sessions ended, device grants denied, artifacts cancelled, access
  tokens retired (`settle`). `apply` is `commit`, each machine's own step,
  followed by `settle`.
* A protocol may stop honouring a linked row only if the identity row is
  unusable after the transaction (`carried`). Rotating a family out by
  reuse, pruning an expired session, collecting a device grant, consuming an
  artifact, and retiring an access token are refused on their own.

`Hub.Iam.JoinedCoupling` proves the invariant these two rules maintain.

## Why this is a refinement

Each machine's state is a field of the joint state. A joint step changes the
identity, owner, passkey, and challenge fields by one allowed step of that
machine or not at all (`refines_identity`, `refines_owners`). It changes each
linked protocol's field by that protocol's own step followed by the ending
steps of the cascade, each of which is an allowed step of the protocol, so
by a run of zero or more of its steps (`refines_refresh`, ...,
`refines_tokens`, stated with `Hub.RefinesMany`). Either way every
invariant proved of one machine's runs holds of that field along every joint
run. The `*_inv` theorems below instantiate this.

## What an implementer must do

* Commit the parts of a joint transaction in one statement batch, including
  the statements that end dependent rows.
* Keep the link from each identity row to its protocol row (in practice they
  are one row; the model keeps two so that each machine's theorems apply
  unchanged).
* Clamp a device approval and a device delivery against memberships read in
  the same transaction.
* Treat an access-token rotation as a mint.

## Theorems

* `refines_identity`, `refines_owners`: a joint step is at most one step of
  the identity machine and of the owner machine.
* `refines_refresh`, `refines_sessions`, `refines_devices`,
  `refines_artifacts`, `refines_tokens`: a joint step is a run of steps of
  each protocol.
* `identity_inv`, `identity_bounded`, `refresh_inv`, `devices_inv`,
  `artifacts_inv`, `owners_inv`: each machine's invariant holds along every
  joint run.
* `every_org_owned`: in every joint state every organization of the identity
  machine has a live human owner.
* `check_iff`, `run_reaches`: the executable check decides the guard, and a
  replay takes only joint steps.
* `Allowed.rules`: the rules an allowed transaction satisfies, one by one.
* `apply_identity`: the identity machine's state after a transaction is its
  own step's.
-/

namespace Hub.Iam.Joined

/-- The states of the machines and the links between their rows. Each
link pairs an identity-machine identifier with the protocol's own. -/
structure State where
  /-- The identity machine. -/
  identity : Identity.State
  /-- Refresh families. -/
  refresh : Refresh.State
  /-- Browser sessions. -/
  sessions : Session.State
  /-- Device grants. -/
  devices : Device.State
  /-- Single-use artifacts. -/
  artifacts : Artifacts.State
  /-- Access tokens. -/
  tokens : Tokens.State
  /-- Organization owners and guard versions. -/
  owners : Owners.State
  /-- Identity family to refresh family. -/
  familyLinks : List (Nat × Nat)
  /-- Identity session to browser session. -/
  sessionLinks : List (Nat × Nat)
  /-- Identity device grant to device grant. -/
  deviceLinks : List (Nat × Nat)
  /-- Identity artifact to artifact. -/
  artifactLinks : List (Nat × Nat)
  /-- Identity credential to access token. -/
  tokenLinks : List (Nat × Nat)
  /-- Passkey signature counters. -/
  passkeys : Passkey.State
  /-- WebAuthn challenges: single-use artifacts a passkey ceremony consumes. -/
  challenges : Artifacts.State
  /-- Each passkey's user and the incarnation of the user it was registered
  to, newest first. -/
  passkeyOwners : List (Nat × Nat × Nat)

/-- A new instance. -/
def State.initial : State :=
  { identity := Identity.State.initial, refresh := Refresh.State.initial,
    sessions := Session.State.initial, devices := Device.State.initial,
    artifacts := Artifacts.State.initial, tokens := Tokens.State.initial,
    owners := Owners.State.initial, familyLinks := [], sessionLinks := [], deviceLinks := [],
    artifactLinks := [], tokenLinks := [], passkeys := Passkey.State.initial,
    challenges := Artifacts.State.initial, passkeyOwners := [] }

/-- One joint transaction: at most one step of each machine. -/
structure Event where
  /-- The identity machine's step. -/
  identity : Option Identity.Event := none
  /-- The refresh machine's step. -/
  refresh : Option Refresh.Event := none
  /-- The session machine's step. -/
  session : Option Session.Event := none
  /-- The device-grant machine's step. -/
  device : Option Device.Event := none
  /-- The artifact machine's step. -/
  artifact : Option Artifacts.Event := none
  /-- The access-token machine's step. -/
  token : Option Tokens.Event := none
  /-- The owner machine's step. -/
  owners : Option Owners.Event := none
  /-- The passkey machine's step. -/
  passkey : Option Passkey.Event := none
  /-- The step of the WebAuthn challenge table. -/
  challenge : Option Artifacts.Event := none
  /-- The user a passkey is being registered to. -/
  registrant : Option Nat := none
  /-- A passkey being removed from its user. -/
  forgets : Option Nat := none
  /-- The acting principal authorizing a direct membership grant or revocation. -/
  actor : Option Nat := none

/-! ## Which steps travel together -/

/-- The identifier of the family row an identity step creates, if it creates
one. -/
def newFamily (s : Identity.State) : Option Identity.Event → Option Nat
  | some (.startFamily _) => some (s.issued + 1)
  | some (.deliverDevice code _ _) =>
    match Identity.deviceOf s code with
    | some ⟨_, some _⟩ => some (s.issued + 2)
    | _ => none
  | _ => none

/-- The identifier of the session row an identity step creates, if it creates
one. -/
def newSession (s : Identity.State) : Option Identity.Event → Option Nat
  | some (.login _) => some (s.issued + 2)
  | some (.consumeArtifact key) =>
    match Identity.artifactOf s key with
    | some ⟨_, _, _, none⟩ => some (s.issued + 2)
    | _ => none
  | _ => none

/-- Families: one is started exactly when the identity step creates a family
row, and presenting a consumed credential carries the revocation of the
linked identity family. -/
def familyRule (tm : Timing) (j : State) (e : Event) : Bool :=
  match e.refresh with
  | some (.start _) => (newFamily j.identity e.identity).isSome
  | some (.present family generation clock) =>
    (newFamily j.identity e.identity).isNone &&
      match j.refresh.families family with
      | some row =>
        if Refresh.outcome tm row generation clock = .reuse then
          j.familyLinks.any fun link =>
            decide (link.2 = family) && decide (e.identity = some (.revokeFamily link.1))
        else true
      | none => true
  | _ => (newFamily j.identity e.identity).isNone

/-- Whether ending browser session `mid` carries the end of every linked
identity session that still exists. -/
def endsLinked (j : State) (e : Event) (mid : Nat) : Bool :=
  j.sessionLinks.all fun link =>
    decide (link.2 ≠ mid) || (Identity.sessionOf j.identity link.1).isNone ||
      decide (e.identity = some (.logout link.1))

/-- Sessions: one is started exactly when the identity step creates a session
row, and ending one ends the linked identity session. -/
def sessionRule (j : State) (e : Event) : Bool :=
  match e.session with
  | some (.login _ _ _) => (newSession j.identity e.identity).isSome
  | some (.logout mid) => (newSession j.identity e.identity).isNone && endsLinked j e mid
  | some (.prune mid _) => (newSession j.identity e.identity).isNone && endsLinked j e mid
  | _ => (newSession j.identity e.identity).isNone

/-- Whether a principal holds every one of `perms` at `scope` in this state,
on its current memberships. -/
def holds (s : Identity.State) (principal : Nat) (scope : Scope) (perms : List Permission) : Bool :=
  match Gate.contextOf s.core scope with
  | some ctx =>
    perms.all fun permission =>
      allow (Gate.grantsOf s.core principal (Identity.incarnationOf s principal)) permission ctx
  | none => false

/-- Whether a delivery of device grant `code`, linked to `mid`, may issue a
credential at `scope` storing `perms`: every permission was approved, and the
approver holds every one of them at that scope now. -/
def delivers (j : State) (code mid : Nat) (scope : Scope) (perms : List Permission) : Bool :=
  (match j.devices.devices mid with
    | some grant =>
      match grant.phase with
      | .approved granted => perms.all fun permission => granted.contains permission
      | _ => false
    | none => false) &&
    match Identity.deviceOf j.identity code with
    | some ⟨_, some (approver, _)⟩ => holds j.identity approver scope perms
    | _ => false

/-- Device grants: started together; approved together, with the approval
clamped by the approver's own memberships as the identity machine holds them;
and delivered only with a poll of the linked grant, for permissions that were
approved and that the approver still holds. -/
def deviceRule (j : State) (e : Event) : Bool :=
  match e.identity with
  | some .startDevice =>
    match e.device with
    | some (.start _ _) => true
    | _ => false
  | some (.approveDevice code approver) =>
    match e.device with
    | some (.approve mid grants ctx _) =>
      j.deviceLinks.contains (code, mid) &&
        decide (grants = Gate.grantsOf j.identity.core approver
          (Identity.incarnationOf j.identity approver)) &&
        decide (Gate.contextOf j.identity.core ctx.target = some ctx)
    | _ => false
  | some (.deliverDevice code scope perms) =>
    match e.device with
    | some (.poll mid _) => j.deviceLinks.contains (code, mid) && delivers j code mid scope perms
    | _ => false
  | _ =>
    match e.device with
    | some (.start _ _) => false
    | some (.approve _ _ _ _) => false
    | some (.poll _ _) => false
    | _ => true

/-- Artifacts: issued together, and consumed only with a consumption of the
linked artifact. -/
def artifactRule (j : State) (e : Event) : Bool :=
  match e.identity with
  | some (.issueArtifact _ _) =>
    match e.artifact with
    | some (.issue _ _ _) => true
    | _ => false
  | some (.consumeArtifact key) =>
    match e.artifact with
    | some (.consume mid _ _) => j.artifactLinks.contains (key, mid)
    | _ => false
  | _ =>
    match e.artifact with
    | some (.issue _ _ _) => false
    | some (.consume _ _ _) => false
    | _ => true

/-- Access tokens: a credential is issued by a principal exactly when an
access token is, storing the same permissions; and an access token is rotated
only with the issue of a credential for the same owner, scope, and
permissions as the credential linked to it. -/
def tokenRule (j : State) (e : Event) : Bool :=
  match e.token with
  | some (.issue stored _) =>
    match e.identity with
    | some (.issueToken _ _ _ perms) => decide (perms = stored)
    | _ => false
  | some (.rotate mid _) =>
    match e.identity with
    | some (.issueToken _ owner scope perms) =>
      j.tokenLinks.any fun link =>
        decide (link.2 = mid) &&
          match Gate.tokenOf j.identity.core link.1 with
          | some row =>
            decide (row.owner = owner) && decide (row.scope = scope) && decide (row.perms = perms)
          | none => false
    | _ => false
  | _ =>
    match e.identity with
    | some (.issueToken _ _ _ _) => false
    | _ => true

/-- The owner machine's step that an identity step must travel with, with
the guard version left out (the writer supplies the one it read): creating an
organization, a role given or removed at an organization's scope (by a grant,
a revocation, or an accepted invitation), a lifecycle change, and the
deletion of a principal, which removes its memberships in every
organization. Every other identity step travels with none. -/
def owed (s : Identity.State) : Option Identity.Event → Option Owners.Event
  | some (.createOrg org founder) => some (.createOrg org founder)
  | some (.grant principal (.resource .org org) role) =>
    some (.setRole org principal (s.human principal) role 0)
  | some (.revoke principal (.resource .org org)) =>
    some (.revoke org principal (s.human principal) 0)
  | some (.softDeleteOrg org _) => some (.softDelete org 0)
  | some (.restoreOrg org) => some (.restore org 0)
  | some (.purgeOrg org _) => some (.purge org)
  | some (.deletePrincipal id) => some (if s.human id then .deleteUser id else .deleteAccount id)
  | some (.consumeArtifact key) =>
    match Identity.artifactOf s key with
    | some ⟨_, principal, _, some (.resource .org org, role)⟩ =>
      some (.setRole org principal (s.human principal) role 0)
    | _ => none
  | _ => none

/-- An owner-machine step with its guard version left out. -/
def unguarded : Owners.Event → Owners.Event
  | .setRole org principal human role _ => .setRole org principal human role 0
  | .revoke org principal human _ => .revoke org principal human 0
  | .transfer org source recipient _ => .transfer org source recipient 0
  | .softDelete org _ => .softDelete org 0
  | .restore org _ => .restore org 0
  | other => other

/-- Whether an identity provider's role mapping would be applied: it leaves
the organization with a human owner. -/
def mappingApplies (o : Owners.State) (org user : Nat) (role : Role) : Bool :=
  o.orgs.all fun row =>
    !decide (row.id = org) || Owners.owned (Owners.assign true user role row.members)

/-- Owners: the owner machine takes exactly the step the identity step owes
it. An identity provider's role mapping is the one step the owner machine
decides alone: when it applies, it travels with the grant of that role to
that user; when it would remove the last owner, it changes no membership and
travels with no identity step. A transfer of ownership is two transactions
in the joined machine, the grant to the recipient and then the revocation of
the source. -/
def ownersRule (j : State) (e : Event) : Bool :=
  match e.owners with
  | some (.transfer _ _ _ _) => false
  | some (.loginMapping org user role) =>
    if mappingApplies j.owners org user role then
      decide (e.identity = some (.grant user (Identity.orgScope org) role)) &&
        j.identity.human user
    else decide (e.identity = none)
  | part => decide (part.map unguarded = owed j.identity e.identity)

/-- The user and incarnation a passkey is registered to, if it is registered
and has not been removed. -/
def passkeyOwner (j : State) (credential : Nat) : Option (Nat × Nat) :=
  (j.passkeyOwners.find? fun row => decide (row.1 = credential)).map (·.2)

/-- Whether the challenge step consumes a challenge. -/
def consumesChallenge (e : Event) : Bool :=
  match e.challenge with
  | some (.consume _ _ _) => true
  | _ => false

/-- Passkeys. Registering a passkey and asserting one each consume a
challenge in the same transaction, and a challenge is consumed by nothing
else. A registration names a live user. An assertion is by a passkey whose
user is live in the incarnation it was registered to, and is the sign-in of
that user: it travels with the identity machine's `login`. Only WebAuthn
challenges are kept in the challenge table. -/
def passkeyRule (j : State) (e : Event) : Bool :=
  (match e.challenge with
    | some (.issue kind _ _) => decide (kind = .webauthnChallenge)
    | _ => true) &&
    match e.passkey with
    | some (.register _ _) =>
      consumesChallenge e &&
        match e.registrant with
        | some user => (j.identity.core.principals user).isSome && j.identity.human user
        | none => false
    | some (.assert credential _) =>
      consumesChallenge e && e.registrant.isNone &&
        match passkeyOwner j credential with
        | some (user, incarnation) =>
          decide (j.identity.core.principals user = some incarnation) &&
            decide (e.identity = some (.login user))
        | none => false
    | none => !consumesChallenge e && e.registrant.isNone

/-- The passkey owners after a transaction: a registration records the
registrant's current incarnation, and a removal drops the passkey's row. -/
def ownersAfter (j : State) (e : Event) : List (Nat × Nat × Nat) :=
  let registered :=
    match e.passkey, e.registrant with
    | some (.register credential _), some user =>
      (credential, user, Identity.incarnationOf j.identity user) :: j.passkeyOwners
    | _, _ => j.passkeyOwners
  match e.forgets with
  | some credential => registered.filter fun row => decide (row.1 ≠ credential)
  | none => registered

/-- A link from the row an identity step creates to the row its protocol
creates, when both are created. -/
def linked (created : Option Nat) (starts : Bool) (next : Nat) (links : List (Nat × Nat)) :
    List (Nat × Nat) :=
  match created with
  | some id => if starts then (id, next) :: links else links
  | none => links

/-- The state after each machine takes its own step of a transaction and each
new pair of rows is linked, before the rows that depended on what the
identity step ended are themselves ended. -/
def commit (tm : Timing) (j : State) (e : Event) : State :=
  { identity := partApply (Identity.apply tm) j.identity e.identity
    refresh := partApply (Refresh.apply tm) j.refresh e.refresh
    sessions := partApply Session.apply j.sessions e.session
    devices := partApply (Device.apply tm) j.devices e.device
    artifacts := partApply (Artifacts.apply tm) j.artifacts e.artifact
    tokens := partApply (Tokens.apply tm) j.tokens e.token
    owners := partApply Owners.apply j.owners e.owners
    familyLinks :=
      linked (newFamily j.identity e.identity)
        (match e.refresh with
          | some (.start _) => true
          | _ => false)
        (j.refresh.opened + 1) j.familyLinks
    sessionLinks :=
      linked (newSession j.identity e.identity)
        (match e.session with
          | some (.login _ _ _) => true
          | _ => false)
        (j.sessions.issued + 1) j.sessionLinks
    deviceLinks :=
      linked
        (match e.identity with
          | some .startDevice => some (j.identity.issued + 1)
          | _ => none)
        (match e.device with
          | some (.start _ _) => true
          | _ => false)
        (j.devices.issued + 1) j.deviceLinks
    artifactLinks :=
      linked
        (match e.identity with
          | some (.issueArtifact _ _) => some (j.identity.issued + 1)
          | _ => none)
        (match e.artifact with
          | some (.issue _ _ _) => true
          | _ => false)
        (j.artifacts.issued + 1) j.artifactLinks
    tokenLinks :=
      linked
        (match e.identity with
          | some (.issueToken _ _ _ _) => some (j.identity.issued + 1)
          | _ => none)
        (match e.token with
          | some (.issue _ _) => true
          | some (.rotate _ _) => true
          | _ => false)
        (j.tokens.issued + 1) j.tokenLinks
    passkeys := partApply Passkey.apply j.passkeys e.passkey
    challenges := partApply (Artifacts.apply tm) j.challenges e.challenge
    passkeyOwners := ownersAfter j e }

/-- A protocol ends a linked row only together with the identity machine:
every linked family, session, device grant, artifact, and access token that
stood before the transaction's own steps and does not stand after them
belongs to an identity row that is not usable after them. Rotating a family
out by reuse, pruning an expired session, collecting a device grant,
consuming an artifact, and retiring an access token are all of this kind. -/
def carried (tm : Timing) (j : State) (e : Event) : Bool :=
  Linked.carried Refresh.standing j.refresh (commit tm j e).refresh
      (Identity.familyUsable (commit tm j e).identity) j.familyLinks &&
    Linked.carried Session.standing j.sessions (commit tm j e).sessions
      (Identity.sessionUsable (commit tm j e).identity) j.sessionLinks &&
    Linked.carried Device.standing j.devices (commit tm j e).devices
      (Identity.deviceOpen (commit tm j e).identity) j.deviceLinks &&
    Linked.carried Artifacts.standing j.artifacts (commit tm j e).artifacts
      (Identity.artifactOpen (commit tm j e).identity) j.artifactLinks &&
    Linked.carried Tokens.standing j.tokens (commit tm j e).tokens
      (Identity.tokenUsable (commit tm j e).identity.core) j.tokenLinks

/-- The role a principal currently holds at `scope` under its current
incarnation, if any. -/
def currentRole (s : Identity.State) (principal : Nat) (scope : Scope) : Option Role :=
  let inc := Identity.incarnationOf s principal
  (s.core.memberships.find? fun m =>
    decide (m.principal = principal) && decide (m.incarnation = inc) && decide (m.scope = scope)).map
    (·.role)

/-- Whether an event is an IdP login role-mapping rather than a direct
membership management write by an acting principal. -/
def isLoginMapping (e : Event) : Bool :=
  match e.owners with
  | some (.loginMapping _ _ _) => true
  | _ => false

/-- Ceiling rule (`Hub.Iam.Ceiling`): every direct membership grant or
revocation names an acting principal whose grants at the target scope satisfy
`Ceiling.mayManage` (holds `members.manage`, outranks the replaced and desired
roles, and holds every permission the desired role confers). -/
def ceilingRule (j : State) (e : Event) : Bool :=
  match e.identity with
  | some (.grant principal scope role) =>
    if isLoginMapping e then true
    else
      match e.actor, Gate.contextOf j.identity.core scope with
      | some actor, some ctx =>
        Ceiling.mayManage
          (Gate.grantsOf j.identity.core actor (Identity.incarnationOf j.identity actor))
          ctx (currentRole j.identity principal scope) (some role)
      | _, _ => false
  | some (.revoke principal scope) =>
    match e.actor, Gate.contextOf j.identity.core scope with
    | some actor, some ctx =>
      Ceiling.mayManage
        (Gate.grantsOf j.identity.core actor (Identity.incarnationOf j.identity actor))
        ctx (currentRole j.identity principal scope) none
    | _, _ => false
  | _ => true

/-- The rules about which rows are created and used together. On their own
they describe the product of the machines without the agreement between
their rows; `Hub.Iam.Joined.uncoupled_rotates_refused_family` shows what that
product admits. -/
def paired (tm : Timing) (j : State) (e : Event) : Bool :=
  familyRule tm j e && sessionRule j e && deviceRule j e && artifactRule j e && tokenRule j e &&
    ownersRule j e && passkeyRule j e && ceilingRule j e

/-- Every rule about which steps travel together. -/
def sync (tm : Timing) (j : State) (e : Event) : Bool :=
  paired tm j e && carried tm j e

/-- The state after every protocol row whose identity row is no longer usable
has been ended by its own protocol's step: families revoked, sessions ended,
device grants denied, artifacts cancelled, access tokens retired. This is the
cascade of an identity step that ends rows in bulk. -/
def settle (tm : Timing) (j : State) : State :=
  { j with
    refresh := Linked.settle (Refresh.finish tm) j.refresh
      (Linked.doomed (Identity.familyUsable j.identity) j.familyLinks)
    sessions := Linked.settle Session.finish j.sessions
      (Linked.doomed (Identity.sessionUsable j.identity) j.sessionLinks)
    devices := Linked.settle (Device.finish tm) j.devices
      (Linked.doomed (Identity.deviceOpen j.identity) j.deviceLinks)
    artifacts := Linked.settle (Artifacts.finish tm) j.artifacts
      (Linked.doomed (Identity.artifactOpen j.identity) j.artifactLinks)
    tokens := Linked.settle (Tokens.finish tm) j.tokens
      (Linked.doomed (Identity.tokenUsable j.identity.core) j.tokenLinks) }

/-! ## The machine -/

/-- When a joint transaction may commit: every part is allowed by its own
machine in the state before, and the parts that must travel together do. -/
structure Allowed (tm : Timing) (j : State) (e : Event) : Prop where
  /-- The identity step is allowed. -/
  identity : partAllowed (Identity.Allowed tm j.identity) e.identity
  /-- The refresh step is allowed. -/
  refresh : partAllowed (Refresh.Allowed tm j.refresh) e.refresh
  /-- The session step is allowed. -/
  session : partAllowed (Session.Allowed tm j.sessions) e.session
  /-- The device-grant step is allowed. -/
  device : partAllowed (Device.Allowed tm j.devices) e.device
  /-- The artifact step is allowed. -/
  artifact : partAllowed (Artifacts.Allowed tm j.artifacts) e.artifact
  /-- The access-token step is allowed. -/
  token : partAllowed (Tokens.Allowed tm j.tokens) e.token
  /-- The owner step is allowed. -/
  owners : partAllowed (Owners.Allowed j.owners) e.owners
  /-- The passkey step is allowed. -/
  passkey : partAllowed (Passkey.Allowed j.passkeys) e.passkey
  /-- The challenge step is allowed. -/
  challenge : partAllowed (Artifacts.Allowed tm j.challenges) e.challenge
  /-- The parts that must travel together do. -/
  synchronized : sync tm j e = true

/-- What a joint transaction does: each machine takes its step, each new pair
of rows is linked, and every protocol row whose identity row the transaction
ended is ended with it. -/
def apply (tm : Timing) (j : State) (e : Event) : State :=
  settle tm (commit tm j e)

/-- One joint transaction. -/
def Step (tm : Timing) (j t : State) : Prop :=
  ∃ e, Allowed tm j e ∧ t = apply tm j e

variable {tm : Timing}

/-! ## The joint machine refines each machine -/

/-- The joint machine refines the identity machine. -/
theorem refines_identity : Refines (Step tm) (Identity.Step tm) (·.identity) := by
  rintro j _ ⟨e, allowed, rfl⟩
  rcases part_refines (apply := Identity.apply tm) allowed.identity with ⟨step, ok, same⟩ | same
  · exact .inl ⟨step, ok, same⟩
  · exact .inr same

/-- The joint machine refines the refresh machine. -/
theorem refines_refresh : RefinesMany (Step tm) (Refresh.Step tm) (·.refresh) := by
  rintro j _ ⟨e, allowed, rfl⟩
  refine Star.trans ?_ (Linked.settle_run (Refresh.finish_run tm) _ _)
  rcases part_refines (apply := Refresh.apply tm) allowed.refresh with ⟨step, ok, same⟩ | same
  · exact .single ⟨step, ok, same⟩
  · have unchanged : (commit tm j e).refresh = j.refresh := same
    rw [unchanged]
    exact .refl _

/-- The joint machine refines the session machine. -/
theorem refines_sessions : RefinesMany (Step tm) (Session.Step tm) (·.sessions) := by
  rintro j _ ⟨e, allowed, rfl⟩
  refine Star.trans ?_ (Linked.settle_run (Session.finish_run tm) _ _)
  rcases part_refines (apply := Session.apply) allowed.session with ⟨step, ok, same⟩ | same
  · exact .single ⟨step, ok, same⟩
  · have unchanged : (commit tm j e).sessions = j.sessions := same
    rw [unchanged]
    exact .refl _

/-- The joint machine refines the device-grant machine. -/
theorem refines_devices : RefinesMany (Step tm) (Device.Step tm) (·.devices) := by
  rintro j _ ⟨e, allowed, rfl⟩
  refine Star.trans ?_ (Linked.settle_run (Device.finish_run tm) _ _)
  rcases part_refines (apply := Device.apply tm) allowed.device with ⟨step, ok, same⟩ | same
  · exact .single ⟨step, ok, same⟩
  · have unchanged : (commit tm j e).devices = j.devices := same
    rw [unchanged]
    exact .refl _

/-- The joint machine refines the artifact machine. -/
theorem refines_artifacts : RefinesMany (Step tm) (Artifacts.Step tm) (·.artifacts) := by
  rintro j _ ⟨e, allowed, rfl⟩
  refine Star.trans ?_ (Linked.settle_run (Artifacts.finish_run tm) _ _)
  rcases part_refines (apply := Artifacts.apply tm) allowed.artifact with ⟨step, ok, same⟩ | same
  · exact .single ⟨step, ok, same⟩
  · have unchanged : (commit tm j e).artifacts = j.artifacts := same
    rw [unchanged]
    exact .refl _

/-- The joint machine refines the access-token machine. -/
theorem refines_tokens : RefinesMany (Step tm) (Tokens.Step tm) (·.tokens) := by
  rintro j _ ⟨e, allowed, rfl⟩
  refine Star.trans ?_ (Linked.settle_run (Tokens.finish_run tm) _ _)
  rcases part_refines (apply := Tokens.apply tm) allowed.token with ⟨step, ok, same⟩ | same
  · exact .single ⟨step, ok, same⟩
  · have unchanged : (commit tm j e).tokens = j.tokens := same
    rw [unchanged]
    exact .refl _

/-- The joint machine refines the owner machine. -/
theorem refines_owners : Refines (Step tm) Owners.Step (·.owners) := by
  rintro j _ ⟨e, allowed, rfl⟩
  rcases part_refines (apply := Owners.apply) allowed.owners with ⟨step, ok, same⟩ | same
  · exact .inl ⟨step, ok, same⟩
  · exact .inr same

/-! ## Each machine's invariant holds of the joint machine -/

/-- The identity machine's invariant holds along every joint run. -/
theorem identity_inv {j : State} (run : Star (Step tm) State.initial j) :
    Identity.Inv j.identity :=
  Identity.Inv.reach Identity.Inv.initial (refines_identity.star run)

/-- Family rows of the identity machine stay within its counter along every
joint run. -/
theorem identity_bounded {j : State} (run : Star (Step tm) State.initial j) :
    Identity.Bounded j.identity :=
  Identity.Bounded.reach Identity.Inv.initial Identity.Bounded.initial (refines_identity.star run)

/-- In every joint state every organization of the identity machine has a
live human owner. -/
theorem every_org_owned {j : State} (run : Star (Step tm) State.initial j) {org : Nat}
    (exists_ : j.identity.core.orgs org ≠ none) :
    ∃ m ∈ j.identity.core.memberships, m.scope = Identity.orgScope org ∧ m.role = .owner ∧
      j.identity.human m.principal = true ∧
      j.identity.core.principals m.principal = some m.incarnation :=
  Identity.every_org_owned (refines_identity.star run) exists_

/-- The refresh machine's invariant holds along every joint run. -/
theorem refresh_inv {j : State} (run : Star (Step tm) State.initial j) : Refresh.Inv j.refresh :=
  Refresh.Inv.reach Refresh.Inv.initial (refines_refresh.star run)

/-- The device-grant machine's invariant holds along every joint run. -/
theorem devices_inv {j : State} (run : Star (Step tm) State.initial j) : Device.Inv j.devices :=
  Device.Inv.reach Device.Inv.initial (refines_devices.star run)

/-- The artifact machine's invariant holds along every joint run. -/
theorem artifacts_inv {j : State} (run : Star (Step tm) State.initial j) :
    Artifacts.Inv j.artifacts :=
  Artifacts.Inv.reach Artifacts.Inv.initial (refines_artifacts.star run)

/-- The owner machine's invariant holds along every joint run. -/
theorem owners_inv {j : State} (run : Star (Step tm) State.initial j) : Owners.Inv j.owners :=
  Owners.Inv.reach Owners.Inv.initial (refines_owners.star run)

/-! ## Deciding a joint transaction -/

/-- Why a joint transaction is refused. -/
inductive Refusal where
  /-- The identity machine refuses its step. -/
  | identity
  /-- The refresh machine refuses its step. -/
  | refresh
  /-- The session machine refuses its step. -/
  | session
  /-- The device-grant machine refuses its step. -/
  | device
  /-- The artifact machine refuses its step. -/
  | artifact
  /-- The access-token machine refuses its step. -/
  | token
  /-- The owner machine refuses its step. -/
  | owners
  /-- The passkey machine refuses its step. -/
  | passkey
  /-- The challenge table refuses its step. -/
  | challenge
  /-- A step that must travel with another is missing. -/
  | unsynchronized
  deriving DecidableEq, Repr

/-- Whether a joint transaction may commit can be computed. -/
instance (tm : Timing) (j : State) (e : Event) : Decidable (Allowed tm j e) :=
  decidable_of_iff
    (partAllowed (Identity.Allowed tm j.identity) e.identity ∧
      partAllowed (Refresh.Allowed tm j.refresh) e.refresh ∧
      partAllowed (Session.Allowed tm j.sessions) e.session ∧
      partAllowed (Device.Allowed tm j.devices) e.device ∧
      partAllowed (Artifacts.Allowed tm j.artifacts) e.artifact ∧
      partAllowed (Tokens.Allowed tm j.tokens) e.token ∧
      partAllowed (Owners.Allowed j.owners) e.owners ∧
      partAllowed (Passkey.Allowed j.passkeys) e.passkey ∧
      partAllowed (Artifacts.Allowed tm j.challenges) e.challenge ∧ sync tm j e = true)
    ⟨fun ⟨a, b, c, d, f, g, h, k, l, i⟩ => ⟨a, b, c, d, f, g, h, k, l, i⟩,
     fun ⟨a, b, c, d, f, g, h, k, l, i⟩ => ⟨a, b, c, d, f, g, h, k, l, i⟩⟩

/-- The reason reported when a joint transaction is refused: the first
machine that refuses, or that the parts do not travel together. -/
def reason (tm : Timing) (j : State) (e : Event) : Refusal :=
  firstFailure .unsynchronized
    [(decide (partAllowed (Identity.Allowed tm j.identity) e.identity), .identity),
     (decide (partAllowed (Refresh.Allowed tm j.refresh) e.refresh), .refresh),
     (decide (partAllowed (Session.Allowed tm j.sessions) e.session), .session),
     (decide (partAllowed (Device.Allowed tm j.devices) e.device), .device),
     (decide (partAllowed (Artifacts.Allowed tm j.artifacts) e.artifact), .artifact),
     (decide (partAllowed (Tokens.Allowed tm j.tokens) e.token), .token),
     (decide (partAllowed (Owners.Allowed j.owners) e.owners), .owners),
     (decide (partAllowed (Passkey.Allowed j.passkeys) e.passkey), .passkey),
     (decide (partAllowed (Artifacts.Allowed tm j.challenges) e.challenge), .challenge)]

/-- Decides a joint transaction, naming a reason when it refuses. -/
def check (tm : Timing) (j : State) (e : Event) : Except Refusal Unit :=
  if Allowed tm j e then .ok () else .error (reason tm j e)

/-- The check accepts exactly the allowed transactions. -/
theorem check_iff {j : State} {e : Event} : check tm j e = .ok () ↔ Allowed tm j e := by
  unfold check
  split <;> simp [*]

/-- Replays joint transactions; a refused one changes nothing. -/
def run (tm : Timing) (j : State) (events : List Event) : List (Option Refusal) × State :=
  replay (check tm) (apply tm) j events

/-- A replay takes only joint steps. -/
theorem run_reaches (tm : Timing) (j : State) (events : List Event) :
    Star (Step tm) j (run tm j events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) j events

/-! ## What an allowed transaction satisfies -/

/-- The rules an allowed transaction satisfies, one by one. -/
theorem Allowed.rules {j : State} {e : Event} (allowed : Allowed tm j e) :
    familyRule tm j e = true ∧ sessionRule j e = true ∧ deviceRule j e = true ∧
      artifactRule j e = true ∧ tokenRule j e = true ∧ ownersRule j e = true ∧
      carried tm j e = true ∧ passkeyRule j e = true := by
  have rule := allowed.synchronized
  simp only [sync, paired, Bool.and_eq_true] at rule
  exact ⟨rule.1.1.1.1.1.1.1.1, rule.1.1.1.1.1.1.1.2, rule.1.1.1.1.1.1.2, rule.1.1.1.1.1.2,
    rule.1.1.1.1.2, rule.1.1.1.2, rule.2, rule.1.1.2⟩

/-- Every allowed joint transaction satisfies the membership-management ceiling. -/
theorem Allowed.ceiling {j : State} {e : Event} (allowed : Allowed tm j e) :
    ceilingRule j e = true := by
  have rule := allowed.synchronized
  simp only [sync, paired, Bool.and_eq_true] at rule
  exact rule.1.2

/-- A direct membership grant or revocation in the composite IAM machine never
creates authority: whatever `principal` can do at a context `targetCtx` whose
ancestor closure contains the written scope's ancestors after the step, either
`principal` or the acting principal `actor` could already do before. -/
theorem membership_step_no_new_authority {j : State} {e : Event} (allowed : Allowed tm j e)
    {target : Nat} {scope : Scope} {role : Role}
    (isGrant : e.identity = some (.grant target scope role))
    (direct : isLoginMapping e = false) :
    ∃ actor ctx,
      e.actor = some actor ∧
        Gate.contextOf j.identity.core scope = some ctx ∧
        Ceiling.mayManage
          (Gate.grantsOf j.identity.core actor (Identity.incarnationOf j.identity actor))
          ctx (currentRole j.identity target scope) (some role) = true ∧
        ∀ (principal : Nat) (permission : Permission) (targetCtx : Context),
          (∀ s ∈ ctx.ancestors, s ∈ targetCtx.ancestors) →
          allow
            (Gate.grantsOf (apply tm j e).identity.core principal
              (Identity.incarnationOf (apply tm j e).identity principal))
            permission targetCtx = true →
          allow
            (Gate.grantsOf j.identity.core principal (Identity.incarnationOf j.identity principal))
            permission targetCtx = true ∨
            allow
              (Gate.grantsOf j.identity.core actor (Identity.incarnationOf j.identity actor))
              permission targetCtx = true := by
  have ceil := allowed.ceiling
  simp only [ceilingRule, isGrant, direct, Bool.false_eq_true, ↓reduceIte] at ceil
  cases hactor : e.actor with
  | none => simp [hactor] at ceil
  | some actor =>
    cases hctx : Gate.contextOf j.identity.core scope with
    | none => simp [hactor, hctx] at ceil
    | some ctx =>
      simp only [hactor, hctx] at ceil
      refine ⟨actor, ctx, rfl, rfl, ceil, ?_⟩
      intro principal permission targetCtx sub after
      have idEq :
          (apply tm j e).identity = Identity.apply tm j.identity (.grant target scope role) := by
        simp [apply, settle, commit, partApply, isGrant]
      rw [idEq] at after
      have incEq :
          Identity.incarnationOf (Identity.apply tm j.identity (.grant target scope role)) principal =
            Identity.incarnationOf j.identity principal := rfl
      rw [incEq] at after
      obtain ⟨grant, held, covered, conferred⟩ := allow_iff.mp after
      have held' :
          grant ∈
            Gate.grantsOf j.identity.core principal (Identity.incarnationOf j.identity principal) ∨
          grant = (scope, role) := by
        simp only [Identity.apply, Identity.coreAfter, Identity.coreEvents, Identity.applyCore,
          List.foldl, Gate.apply, Gate.grantsOf, Gate.others, List.filter_append, List.map_append,
          List.mem_append, List.mem_map, List.mem_filter, Bool.and_eq_true, decide_eq_true_eq] at held
        rcases held with ⟨m, ⟨⟨inOld, _⟩, mine⟩, rfl⟩ | ⟨m, ⟨inNew, _⟩, rfl⟩
        · exact .inl (by
            simp only [Gate.grantsOf, List.mem_map, List.mem_filter, Bool.and_eq_true,
              decide_eq_true_eq]
            exact ⟨m, ⟨inOld, mine⟩, rfl⟩)
        · simp only [List.mem_singleton] at inNew
          subst inNew
          exact .inr rfl
      rcases held' with old | rfl
      · exact .inl (allow_iff.mpr ⟨grant, old, covered, conferred⟩)
      · have actorHoldsAtScope :
            allow
              (Gate.grantsOf j.identity.core actor (Identity.incarnationOf j.identity actor))
              permission ctx = true := by
          have parts := Ceiling.mayManage_iff.mp ceil
          have contained := parts.2.2.2 role rfl
          simp only [Ceiling.contains, List.all_eq_true] at contained
          exact contained permission conferred
        exact .inr (allow_inherits sub actorHoldsAtScope)

/-- The identity machine's state after a transaction is its own step's. -/
theorem apply_identity (tm : Timing) (j : State) (e : Event) :
    (apply tm j e).identity = partApply (Identity.apply tm) j.identity e.identity :=
  rfl

end Hub.Iam.Joined
