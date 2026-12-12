import Hub.Iam.Kernel
import Hub.Iam.Ceiling
import Hub.Machine
import Hub.Iam.Timing

/-!
# The request gate

The authorization kernel is a pure function. The gate is what feeds it: for
each request it loads the bearer's backing credential, the owner of that
credential, the target's ancestor closure, and the owner's memberships, and
then asks the kernel. Those rows change while requests are in flight:
memberships are granted and revoked, principals are deleted and their numeric
identifiers reused, organizations are soft-deleted, restored, and purged. This
module specifies the gate against that changing state.

## The protocol

**One consistent read.** The gate decides from a single snapshot of the
database: `gate s request` is a function of one state `s`. An implementation
obtains that with one statement, or one read-only transaction at snapshot
isolation, that returns the credential row, the owner's current incarnation,
the target's closure with its organization's status, and the owner's
memberships together. A gate that loads those in separate reads decides from
a state that never existed; `split_read_admits_recycled` is a run in which
such a gate admits a request that no single state authorizes.

**Incarnations.** Numeric principal identifiers are reused. Each time a
principal is created it receives an incarnation number never issued before
(`State.minted + 1`). A credential records the incarnation of the owner it
was issued to, and so does a membership. The gate honors a credential only
while the owner's current incarnation equals the recorded one, and counts
only memberships recorded for that incarnation. A credential that survives
its owner's deletion therefore never authorizes the next principal to receive
the identifier (`recycled_id_never_inherits`), and a new principal starts with
no memberships even if rows of the old one were left behind
(`recreated_principal_starts_empty`).

**Liveness, not signature alone.** A bearer whose signature and expiry are
valid is still refused when its backing credential is revoked, when its owner
is gone, or when the target's organization is not active. Every gate that
guards an effect makes these checks; `signature_only_admits_revoked` shows
what a gate that checks only the signature and expiry admits.

**Organizations.** A soft-deleted organization authorizes nothing from the
moment the soft delete commits: the gate cannot load a context for any scope
inside it (`deleted_org_denies`). The soft delete records a purge time one
grace window ahead on the deleting replica's clock. The organization can be
restored until it is purged, and purged once a replica's clock reaches the
purge time. Purging removes the organization's scopes and every membership
and credential bound to them.

## What backs each guard

* `createPrincipal`, `createOrg`, `addScope`: the unique key on the identifier
  being created.
* `issueToken`: the identifier is larger than every identifier issued before
  (`State.lastToken`), a compare-and-swap on the counter row the issuing
  statement advances. A used identifier is therefore never issued again, even
  after its row is pruned; `Hub.Iam.Identifiers` proves it and shows what the
  weaker rule "no row has this identifier" admits.
* `grant`: the insert selects from the principal's row, so it commits only if
  the principal is live, and records the incarnation read in that statement.
* `softDeleteOrg`, `restoreOrg`, `purgeOrg`: a compare-and-swap on the
  organization row's status. `Hub.Iam.Owners` adds the owner guard that the
  same transaction compares.
* `pruneToken`: the delete's own predicate on the credential row and its
  owner's incarnation.

Clocks affect only when a purge may happen. No safety theorem here assumes
anything about clocks.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `gate_sound`: an admitted request was authorized by the kernel in the state
  the gate read, on a live credential of a live owner, before the bearer
  expired.
* `admit_from_membership`: the grant an admission reports is a membership
  row of the credential's owner, recorded for the owner's current
  incarnation.
* `Inv.initial`, `Inv.step`, `Inv.reach`: no incarnation in the state is newer than the
  counter incarnations are drawn from.
* `lacks_after_revoke`, `lacks_step`, `lacks_run`: once a membership is
  revoked it stays absent until it is granted again.
* `revoked_grant_never_admits`: no admission rests on a membership that is
  absent.
* `dead_step`, `dead_run`: an incarnation that is not current never becomes
  current again.
* `deleted_principal_dead`: deleting a principal kills its incarnation.
* `dead_denies`: a credential of a dead incarnation is refused.
* `recycled_id_never_inherits`: a credential of a deleted principal never
  authorizes anything again, whoever receives the identifier.
* `recreated_principal_starts_empty`: a new principal has no memberships.
* `deleted_org_denies`: nothing inside an organization that is not active is
  authorized.
* `unknown_credential_denied`: a pruned credential is refused.
* `prune_only_dead`: pruning removes only credentials the gate already
  refuses.
* `deleted_org_can_be_purged`, `deleted_org_can_be_restored`: a soft-deleted
  organization always has both exits.
* `token_can_be_removed`: every credential can be revoked and pruned.
* `split_read_admits_recycled`: a gate that reads credential provenance and
  memberships at different times admits a request that the one-read gate
  refuses in every state of the run.
* `signature_only_admits_revoked`: a gate that checks only the bearer's
  expiry admits a bearer whose credential was revoked.
-/

namespace Hub.Iam.Gate

/-! ## State -/

/-- A role held by a principal at a scope. -/
structure Membership where
  /-- The principal's numeric identifier. -/
  principal : Nat
  /-- The incarnation of the principal the role was given to. -/
  incarnation : Nat
  /-- The scope the role is held at. -/
  scope : Scope
  /-- The role. -/
  role : Role
  deriving DecidableEq, Repr

/-- A long-lived credential: an access token, or the token identity behind a
session or a CLI login. -/
structure Token where
  /-- The credential's identifier, carried by every bearer minted from it. -/
  id : Nat
  /-- The owner's numeric identifier. -/
  owner : Nat
  /-- The incarnation of the owner the credential was issued to. -/
  incarnation : Nat
  /-- The scope the credential is bound to. -/
  scope : Scope
  /-- The permissions stored with the credential. -/
  perms : List Permission
  /-- Whether the credential has been revoked, retired, or has expired. -/
  revoked : Bool
  deriving DecidableEq, Repr

/-- The lifecycle status of an organization. A purged organization has none. -/
inductive OrgStatus where
  /-- In service. -/
  | active
  /-- Soft-deleted; it may be purged once a clock reaches `purgeAfter`. -/
  | deleted (purgeAfter : Nat)
  deriving DecidableEq, Repr

/-- An authorization scope with its ancestor closure. -/
structure ScopeRow where
  /-- The scope. -/
  scope : Scope
  /-- The scope itself, then each ancestor, ending with the instance. -/
  ancestors : List Scope
  /-- The organization the scope belongs to, if any. -/
  org : Option Nat
  deriving DecidableEq, Repr

/-- The rows the gate reads. -/
structure State where
  /-- Each live principal's current incarnation. -/
  principals : Map Nat Nat
  /-- The last incarnation number issued. -/
  minted : Nat
  /-- The memberships. -/
  memberships : List Membership
  /-- The credentials. -/
  tokens : List Token
  /-- The largest credential identifier issued so far. Identifiers are issued
  in increasing order, so one that has been used is never used again. -/
  lastToken : Nat
  /-- The authorization scopes. -/
  scopes : List ScopeRow
  /-- Each organization's status. -/
  orgs : Map Nat OrgStatus

/-- The state of a new instance: only the instance scope exists. -/
def State.initial : State :=
  { principals := Map.empty, minted := 0, memberships := [], tokens := [], lastToken := 0,
    scopes := [⟨.instance, [.instance], none⟩], orgs := Map.empty }

/-- The credential with the given identifier. -/
def tokenOf (s : State) (id : Nat) : Option Token :=
  s.tokens.find? fun token => decide (token.id = id)

/-- The row of a scope. -/
def rowOf (s : State) (scope : Scope) : Option ScopeRow :=
  s.scopes.find? fun row => decide (row.scope = scope)

/-- The target's context, if the scope exists and its organization, if it
has one, is active. -/
def contextOf (s : State) (target : Scope) : Option Context :=
  match rowOf s target with
  | none => none
  | some row =>
    match row.org with
    | none => some ⟨target, row.ancestors⟩
    | some org => if s.orgs org = some .active then some ⟨target, row.ancestors⟩ else none

/-- The grants recorded for one incarnation of a principal. -/
def grantsOf (s : State) (principal incarnation : Nat) : List Grant :=
  (s.memberships.filter fun m =>
    decide (m.principal = principal) && decide (m.incarnation = incarnation)).map
    fun m => (m.scope, m.role)

/-- The purge time of a soft-deleted organization. -/
def purgeAfter (s : State) (org : Nat) : Option Nat :=
  match s.orgs org with
  | some (.deleted after) => some after
  | _ => none

/-! ## The gate -/

/-- One request as the gate sees it, after the bearer's signature has been
verified. -/
structure Request where
  /-- The identifier of the credential the bearer was minted from. -/
  token : Nat
  /-- The bearer's own claims. -/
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

/-- Why the gate refuses. -/
inductive Denial where
  /-- The bearer has expired by the gate's clock. -/
  | bearerExpired
  /-- No credential has the identifier the bearer names. -/
  | unknownCredential
  /-- The credential is revoked. -/
  | credentialRevoked
  /-- The credential's owner is deleted, or the identifier now belongs to a
  different incarnation. -/
  | ownerGone
  /-- The target scope does not exist or its organization is not active. -/
  | targetUnavailable
  /-- The kernel denies: the claims, the stored permissions, or the owner's
  grants do not cover the request. -/
  | notAuthorized
  deriving DecidableEq, Repr

/-- The gate's decision from one state: the membership grant that justifies
the request, or the reason it is refused. -/
def gate (s : State) (r : Request) : Except Denial Grant :=
  if r.expires ≤ r.clock then .error .bearerExpired
  else
    match tokenOf s r.token with
    | none => .error .unknownCredential
    | some token =>
      if token.revoked = true then .error .credentialRevoked
      else if s.principals token.owner ≠ some token.incarnation then .error .ownerGone
      else
        match contextOf s r.target with
        | none => .error .targetUnavailable
        | some ctx =>
          if authorize (grantsOf s token.owner token.incarnation) token.perms r.claims
              r.permission ctx = true ∧ ctx.covers token.scope = true then
            match justification (grantsOf s token.owner token.incarnation) r.permission ctx with
            | some grant => .ok grant
            | none => .error .notAuthorized
          else .error .notAuthorized

/-- Whether the gate admits a request. -/
def admits (s : State) (r : Request) : Bool :=
  match gate s r with
  | .ok _ => true
  | .error _ => false

/-- An admitted request was authorized by the kernel in the state the gate
read: the bearer is unexpired, its credential exists and is not revoked, the
owner's current incarnation is the one the credential was issued to, the
target's context loaded, and the kernel's three-sided decision is yes on the
owner's current grants, with the credential's own scope covering the target. -/
theorem gate_sound {s : State} {r : Request} {grant : Grant} (admitted : gate s r = .ok grant) :
    ∃ token ctx, tokenOf s r.token = some token ∧ token.revoked = false ∧
      s.principals token.owner = some token.incarnation ∧
      contextOf s r.target = some ctx ∧ r.clock < r.expires ∧
      authorize (grantsOf s token.owner token.incarnation) token.perms r.claims r.permission
        ctx = true ∧
      ctx.covers token.scope = true ∧
      justification (grantsOf s token.owner token.incarnation) r.permission ctx = some grant := by
  unfold gate at admitted
  split at admitted
  · contradiction
  · next unexpired =>
    split at admitted
    · contradiction
    · next token found =>
      split at admitted
      · contradiction
      · next live =>
        split at admitted
        · contradiction
        · next current =>
          split at admitted
          · contradiction
          · next ctx loaded =>
            split at admitted
            · next decided =>
              split at admitted
              · next reason justified =>
                cases admitted
                exact ⟨token, ctx, found, by simpa using live, by simpa using current, loaded,
                  by omega, decided.1, decided.2, justified⟩
              · contradiction
            · contradiction

/-- The grant an admission reports is a membership row of the credential's
owner, recorded for the owner's current incarnation. -/
theorem admit_from_membership {s : State} {r : Request} {grant : Grant}
    (admitted : gate s r = .ok grant) :
    ∃ token m, tokenOf s r.token = some token ∧ m ∈ s.memberships ∧
      m.principal = token.owner ∧ m.incarnation = token.incarnation ∧
      s.principals token.owner = some m.incarnation ∧ (m.scope, m.role) = grant := by
  obtain ⟨token, ctx, found, _, current, _, _, _, _, justified⟩ := gate_sound admitted
  have held := (justification_sound justified).1
  simp only [grantsOf, List.mem_map, List.mem_filter, Bool.and_eq_true,
    decide_eq_true_eq] at held
  obtain ⟨m, ⟨mem, owner, incarnation⟩, same⟩ := held
  exact ⟨token, m, found, mem, owner, incarnation, by rw [incarnation]; exact current, same⟩

/-- A credential that is not in the table is refused. -/
theorem unknown_credential_denied {s : State} {r : Request} (absent : tokenOf s r.token = none) :
    admits s r = false := by
  cases decided : gate s r with
  | error why => simp [admits, decided]
  | ok grant =>
    obtain ⟨token, _, found, _⟩ := gate_sound decided
    rw [absent] at found
    contradiction

/-- Nothing inside an organization that is not active is authorized, whatever
credential and memberships the caller holds. -/
theorem deleted_org_denies {s : State} {r : Request} {row : ScopeRow} {org : Nat}
    (target : rowOf s r.target = some row) (inside : row.org = some org)
    (inactive : s.orgs org ≠ some .active) : admits s r = false := by
  cases decided : gate s r with
  | error why => simp [admits, decided]
  | ok grant =>
    obtain ⟨_, ctx, _, _, _, loaded, _⟩ := gate_sound decided
    simp [contextOf, target, inside, inactive] at loaded

/-! ## Steps -/

/-- One write to the rows the gate reads. -/
inductive Event where
  /-- Create a principal under a numeric identifier that is free, which may
  have belonged to a deleted principal. -/
  | createPrincipal (id : Nat)
  /-- Delete a principal and its memberships. Its credentials are left for
  pruning. -/
  | deletePrincipal (id : Nat)
  /-- Give a principal a role at a scope, replacing any role it held there. -/
  | grant (principal : Nat) (scope : Scope) (role : Role)
  /-- Remove a principal's role at a scope. -/
  | revoke (principal : Nat) (scope : Scope)
  /-- Issue a credential to a principal. -/
  | issueToken (id owner : Nat) (scope : Scope) (perms : List Permission)
  /-- Revoke a credential. -/
  | revokeToken (id : Nat)
  /-- Delete the row of a credential that can no longer authorize. -/
  | pruneToken (id : Nat)
  /-- Create an organization and its scope. -/
  | createOrg (org : Nat) (scope : Scope)
  /-- Create a scope beneath an existing one. -/
  | addScope (scope parent : Scope)
  /-- Soft-delete an organization, by the clock of the replica that does it. -/
  | softDeleteOrg (org : Nat) (clock : Nat)
  /-- Restore a soft-deleted organization. -/
  | restoreOrg (org : Nat)
  /-- Purge a soft-deleted organization, by the purging replica's clock. -/
  | purgeOrg (org : Nat) (clock : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .createPrincipal id => s.principals id = none
  | .deletePrincipal id => (s.principals id).isSome = true
  | .grant principal _ _ => (s.principals principal).isSome = true
  | .revoke principal scope => ∃ m ∈ s.memberships, m.principal = principal ∧ m.scope = scope
  | .issueToken id owner _ _ =>
    (s.principals owner).isSome = true ∧ s.lastToken < id
  | .revokeToken id => ∃ token ∈ s.tokens, token.id = id
  | .pruneToken id =>
    (∃ token ∈ s.tokens, token.id = id) ∧
      ∀ token ∈ s.tokens, token.id = id →
        token.revoked = true ∨ s.principals token.owner ≠ some token.incarnation
  | .createOrg org scope => s.orgs org = none ∧ rowOf s scope = none
  | .addScope scope parent => rowOf s scope = none ∧ (rowOf s parent).isSome = true
  | .softDeleteOrg org _ => s.orgs org = some .active
  | .restoreOrg org => (purgeAfter s org).isSome = true
  | .purgeOrg org clock => ∃ after, purgeAfter s org = some after ∧ after ≤ clock

/-- The memberships other than the one a principal holds at a scope. -/
def others (principal : Nat) (scope : Scope) (memberships : List Membership) :
    List Membership :=
  memberships.filter fun m => !(decide (m.principal = principal) && decide (m.scope = scope))

/-- The scopes that belong to an organization. -/
def scopesOf (s : State) (org : Nat) : List Scope :=
  (s.scopes.filter fun row => decide (row.org = some org)).map fun row => row.scope

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .createPrincipal id =>
    { s with principals := s.principals.set id (s.minted + 1), minted := s.minted + 1 }
  | .deletePrincipal id =>
    { s with
      principals := s.principals.erase id
      memberships := s.memberships.filter fun m => decide (m.principal ≠ id) }
  | .grant principal scope role =>
    { s with
      memberships := others principal scope s.memberships ++
        [⟨principal, (s.principals principal).getD 0, scope, role⟩] }
  | .revoke principal scope => { s with memberships := others principal scope s.memberships }
  | .issueToken id owner scope perms =>
    { s with
      tokens := s.tokens ++ [⟨id, owner, (s.principals owner).getD 0, scope, perms, false⟩]
      lastToken := id }
  | .revokeToken id =>
    { s with
      tokens := s.tokens.map fun token =>
        if token.id = id then { token with revoked := true } else token }
  | .pruneToken id => { s with tokens := s.tokens.filter fun token => decide (token.id ≠ id) }
  | .createOrg org scope =>
    { s with
      orgs := s.orgs.set org .active
      scopes := s.scopes ++ [⟨scope, [scope, .instance], some org⟩] }
  | .addScope scope parent =>
    match rowOf s parent with
    | some row => { s with scopes := s.scopes ++ [⟨scope, scope :: row.ancestors, row.org⟩] }
    | none => s
  | .softDeleteOrg org clock => { s with orgs := s.orgs.set org (.deleted (clock + tm.orgGrace)) }
  | .restoreOrg org => { s with orgs := s.orgs.set org .active }
  | .purgeOrg org _ =>
    { s with
      orgs := s.orgs.erase org
      scopes := s.scopes.filter fun row => decide (row.org ≠ some org)
      memberships := s.memberships.filter fun m => !(scopesOf s org).contains m.scope
      tokens := s.tokens.filter fun token => !(scopesOf s org).contains token.scope }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply tm s e

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Create: the principal identifier is in use. -/
  | principalExists
  /-- No live principal has this identifier. -/
  | noSuchPrincipal
  /-- Revoke: the principal holds no role at the scope. -/
  | noSuchMembership
  /-- Issue: the credential identifier is not larger than every one issued
  before. -/
  | tokenExists
  /-- No credential has this identifier. -/
  | noSuchToken
  /-- Prune: the credential can still authorize. -/
  | tokenLive
  /-- Create: the organization or its scope exists. -/
  | orgExists
  /-- Add scope: the scope exists. -/
  | scopeExists
  /-- Add scope: the parent scope does not exist. -/
  | noSuchScope
  /-- Soft delete: the organization is not active. -/
  | orgNotActive
  /-- Restore or purge: the organization is not soft-deleted. -/
  | orgNotDeleted
  /-- Purge: the grace window has not passed by this replica's clock. -/
  | graceNotOver
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e with
  | purgeOrg org clock =>
    simp only [Allowed]
    cases purgeAfter s org with
    | none => exact isFalse fun ⟨_, absent, _⟩ => by cases absent
    | some after =>
      exact decidable_of_iff (after ≤ clock)
        ⟨fun le => ⟨after, rfl, le⟩, fun ⟨_, same, le⟩ => by cases same; exact le⟩
  | _ => simp only [Allowed] <;> infer_instance

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .createPrincipal _ => .principalExists
  | .deletePrincipal _ => .noSuchPrincipal
  | .grant _ _ _ => .noSuchPrincipal
  | .revoke _ _ => .noSuchMembership
  | .issueToken _ owner _ _ =>
    firstFailure .tokenExists [((s.principals owner).isSome, .noSuchPrincipal)]
  | .revokeToken _ => .noSuchToken
  | .pruneToken id => firstFailure .tokenLive [((tokenOf s id).isSome, .noSuchToken)]
  | .createOrg _ _ => .orgExists
  | .addScope scope _ => firstFailure .noSuchScope [((rowOf s scope).isNone, .scopeExists)]
  | .softDeleteOrg _ _ => .orgNotActive
  | .restoreOrg _ => .orgNotDeleted
  | .purgeOrg org _ => firstFailure .graceNotOver [((purgeAfter s org).isSome, .orgNotDeleted)]

/-- Decides a step, naming a reason when it refuses. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = .ok () ↔ Allowed s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (tm : Timing) (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay check (apply tm) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (tm : Timing) (s : State) (events : List Event) :
    Star (Step tm) s (run tm s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

variable {tm : Timing}

/-! ## Incarnations are never reused -/

/-- What every reachable state satisfies: no incarnation recorded anywhere is
newer than the counter incarnations are drawn from. -/
structure Inv (s : State) : Prop where
  /-- No principal's current incarnation is newer than the counter. -/
  principalsFresh : ∀ id incarnation, s.principals id = some incarnation → incarnation ≤ s.minted
  /-- No membership's incarnation is newer than the counter. -/
  membershipsFresh : ∀ m ∈ s.memberships, m.incarnation ≤ s.minted

/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv State.initial :=
  ⟨by simp [State.initial], by simp [State.initial]⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | createPrincipal id =>
    refine ⟨fun other incarnation current => ?_, fun m held => ?_⟩
    · by_cases same : other = id
      · simp only [apply, same, Map.set_same, Option.some.injEq] at current
        exact Nat.le_of_eq current.symm
      · simp only [apply, Map.set_other _ _ same] at current
        exact Nat.le_succ_of_le (inv.principalsFresh other incarnation current)
    · exact Nat.le_succ_of_le (inv.membershipsFresh m held)
  | deletePrincipal id =>
    refine ⟨fun other incarnation current => ?_, fun m held => ?_⟩
    · by_cases same : other = id
      · simp [apply, same] at current
      · simp only [apply, Map.erase_other _ same] at current
        exact inv.principalsFresh other incarnation current
    · exact inv.membershipsFresh m (List.mem_filter.mp held).1
  | grant principal scope role =>
    refine ⟨inv.principalsFresh, fun m held => ?_⟩
    simp only [apply, List.mem_append, List.mem_singleton] at held
    rcases held with old | rfl
    · exact inv.membershipsFresh m (List.mem_filter.mp old).1
    · cases current : s.principals principal with
      | none => exact Nat.zero_le _
      | some incarnation => exact inv.principalsFresh principal incarnation current
  | revoke principal scope =>
    exact ⟨inv.principalsFresh, fun m held => inv.membershipsFresh m (List.mem_filter.mp held).1⟩
  | purgeOrg org clock =>
    exact ⟨inv.principalsFresh, fun m held => inv.membershipsFresh m (List.mem_filter.mp held).1⟩
  | addScope scope parent =>
    simp only [apply]
    split <;> exact ⟨inv.principalsFresh, inv.membershipsFresh⟩
  | issueToken id owner scope perms => exact ⟨inv.principalsFresh, inv.membershipsFresh⟩
  | revokeToken id => exact ⟨inv.principalsFresh, inv.membershipsFresh⟩
  | pruneToken id => exact ⟨inv.principalsFresh, inv.membershipsFresh⟩
  | createOrg org scope => exact ⟨inv.principalsFresh, inv.membershipsFresh⟩
  | softDeleteOrg org clock => exact ⟨inv.principalsFresh, inv.membershipsFresh⟩
  | restoreOrg org => exact ⟨inv.principalsFresh, inv.membershipsFresh⟩

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv s) (run : Star (Step tm) s t) : Inv t :=
  Star.invariant (inv := Inv) (step := Step tm) (fun _ _ held step => Inv.step held step) run inv

/-- An incarnation that has been issued and is not the principal's current
one. -/
def Dead (s : State) (owner incarnation : Nat) : Prop :=
  incarnation ≤ s.minted ∧ s.principals owner ≠ some incarnation

/-- A dead incarnation stays dead across any step: a new principal always
receives an incarnation newer than every one issued. -/
theorem dead_step {s : State} {e : Event} {owner incarnation : Nat}
    (dead : Dead s owner incarnation) : Dead (apply tm s e) owner incarnation := by
  cases e with
  | createPrincipal id =>
    refine ⟨Nat.le_succ_of_le dead.1, fun current => ?_⟩
    by_cases same : owner = id
    · simp only [apply, same, Map.set_same, Option.some.injEq] at current
      have := dead.1
      omega
    · simp only [apply, Map.set_other _ _ same] at current
      exact dead.2 current
  | deletePrincipal id =>
    refine ⟨dead.1, fun current => ?_⟩
    by_cases same : owner = id
    · simp [apply, same] at current
    · simp only [apply, Map.erase_other _ same] at current
      exact dead.2 current
  | addScope scope parent =>
    simp only [apply]
    split <;> exact dead
  | grant principal scope role => exact dead
  | revoke principal scope => exact dead
  | issueToken id holder scope perms => exact dead
  | revokeToken id => exact dead
  | pruneToken id => exact dead
  | createOrg org scope => exact dead
  | softDeleteOrg org clock => exact dead
  | restoreOrg org => exact dead
  | purgeOrg org clock => exact dead

/-- A dead incarnation stays dead across any run. -/
theorem dead_run {s t : State} {owner incarnation : Nat} (run : Star (Step tm) s t)
    (dead : Dead s owner incarnation) : Dead t owner incarnation := by
  induction run with
  | refl => exact dead
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    exact dead_step ih

/-- Deleting a principal kills its incarnation. -/
theorem deleted_principal_dead {s : State} (inv : Inv s) {id incarnation : Nat}
    (current : s.principals id = some incarnation) :
    Dead (apply tm s (.deletePrincipal id)) id incarnation :=
  ⟨inv.principalsFresh id incarnation current, by simp [apply]⟩

/-- A credential issued to a dead incarnation is refused. -/
theorem dead_denies {s : State} {r : Request} {token : Token}
    (found : tokenOf s r.token = some token) (dead : Dead s token.owner token.incarnation) :
    admits s r = false := by
  cases decided : gate s r with
  | error why => simp [admits, decided]
  | ok grant =>
    obtain ⟨other, _, same, _, current, _⟩ := gate_sound decided
    rw [found] at same
    cases same
    exact absurd current dead.2

/-- A credential of a deleted principal never authorizes anything again. In
every state after the deletion, whatever principal has since been created
under the same numeric identifier and whatever it has been granted, a request
on a credential issued to the deleted incarnation is refused. -/
theorem recycled_id_never_inherits {s t : State} (inv : Inv s) {id incarnation : Nat}
    (current : s.principals id = some incarnation)
    (later : Star (Step tm) (apply tm s (.deletePrincipal id)) t) {r : Request} {token : Token}
    (found : tokenOf t r.token = some token) (owner : token.owner = id)
    (issuedTo : token.incarnation = incarnation) : admits t r = false := by
  refine dead_denies found ?_
  rw [owner, issuedTo]
  exact dead_run later (deleted_principal_dead inv current)

/-- A principal created under any identifier starts with no memberships, even
if rows of an earlier principal with that identifier were left behind. -/
theorem recreated_principal_starts_empty {s : State} (inv : Inv s) (id : Nat) :
    grantsOf (apply tm s (.createPrincipal id)) id (s.minted + 1) = [] := by
  simp only [grantsOf, apply, List.map_eq_nil_iff, List.filter_eq_nil_iff, Bool.and_eq_true,
    decide_eq_true_eq]
  intro m held ⟨_, fresh⟩
  have := inv.membershipsFresh m held
  omega

/-! ## Revocation -/

/-- The principal holds no role at the scope. -/
def Lacks (s : State) (principal : Nat) (scope : Scope) : Prop :=
  ∀ m ∈ s.memberships, m.principal = principal → m.scope ≠ scope

/-- After a revocation commits, the principal holds no role at the scope. -/
theorem lacks_after_revoke (s : State) (principal : Nat) (scope : Scope) :
    Lacks (apply tm s (.revoke principal scope)) principal scope := by
  intro m held same
  simp only [apply, others, List.mem_filter, Bool.not_eq_true', Bool.and_eq_false_iff,
    decide_eq_false_iff_not] at held
  rcases held.2 with other | other
  · exact absurd same other
  · exact other

/-- Only a grant to that principal at that scope brings a revoked membership
back. -/
theorem lacks_step {s : State} {e : Event} {principal : Nat} {scope : Scope}
    (lacks : Lacks s principal scope) (notGranted : ∀ role, e ≠ .grant principal scope role) :
    Lacks (apply tm s e) principal scope := by
  cases e with
  | grant other where_ role =>
    intro m held same
    simp only [apply, List.mem_append, List.mem_singleton] at held
    rcases held with old | rfl
    · exact lacks m (List.mem_filter.mp old).1 same
    · intro there
      exact notGranted role (by simp only at same there; rw [same, there])
  | deletePrincipal id => exact fun m held => lacks m (List.mem_filter.mp held).1
  | revoke other where_ => exact fun m held => lacks m (List.mem_filter.mp held).1
  | purgeOrg org clock => exact fun m held => lacks m (List.mem_filter.mp held).1
  | addScope child parent =>
    simp only [apply]
    split <;> exact lacks
  | createPrincipal id => exact lacks
  | issueToken id owner where_ perms => exact lacks
  | revokeToken id => exact lacks
  | pruneToken id => exact lacks
  | createOrg org where_ => exact lacks
  | softDeleteOrg org clock => exact lacks
  | restoreOrg org => exact lacks

/-- A step that is not a grant to the given principal at the given scope. -/
def StepWithoutGrant (tm : Timing) (principal : Nat) (scope : Scope) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ (∀ role, e ≠ .grant principal scope role) ∧ t = apply tm s e

/-- A revoked membership stays absent for as long as it is not granted again. -/
theorem lacks_run {s t : State} {principal : Nat} {scope : Scope}
    (run : Star (StepWithoutGrant tm principal scope) s t) (lacks : Lacks s principal scope) :
    Lacks t principal scope := by
  induction run with
  | refl => exact lacks
  | tail _ step ih =>
    obtain ⟨e, _, notGranted, rfl⟩ := step
    exact lacks_step ih notGranted

/-- No admission rests on a membership that is absent: while the principal
holds no role at a scope, no request on any of its credentials is admitted
with a grant at that scope as the reason. With `lacks_after_revoke` and
`lacks_run`: after a revocation commits, no later gate admits on the revoked
grant. -/
theorem revoked_grant_never_admits {s : State} {r : Request} {grant : Grant} {token : Token}
    {scope : Scope} (lacks : Lacks s token.owner scope) (found : tokenOf s r.token = some token)
    (admitted : gate s r = .ok grant) : grant.1 ≠ scope := by
  obtain ⟨other, m, same, held, owner, _, _, rfl⟩ := admit_from_membership admitted
  rw [found] at same
  cases same
  exact lacks m held owner

/-! ## Retention and exits -/

/-- Pruning removes only credentials the gate already refuses: every pruned
row is revoked or belongs to an incarnation that is not current. -/
theorem prune_only_dead {s : State} {id : Nat} (allowed : Allowed s (.pruneToken id))
    {r : Request} (names : r.token = id) : admits s r = false := by
  cases decided : gate s r with
  | error why => simp [admits, decided]
  | ok grant =>
    obtain ⟨token, _, found, live, current, _⟩ := gate_sound decided
    have held := List.mem_of_find?_eq_some found
    have same : token.id = id := by
      have := List.find?_some found
      simpa [names] using this
    rcases allowed.2 token held same with revoked | gone
    · rw [live] at revoked
      contradiction
    · exact absurd current gone

/-- A soft-deleted organization can always be purged: the purge time is a
fixed number that some clock reading reaches. -/
theorem deleted_org_can_be_purged {s : State} {org after : Nat}
    (deleted : s.orgs org = some (.deleted after)) :
    CanReach (Step tm) (fun t => t.orgs org = none) s :=
  .after ⟨.purgeOrg org after, ⟨after, by simp [purgeAfter, deleted], Nat.le_refl _⟩, rfl⟩
    (.now (by simp [apply]))

/-- A soft-deleted organization can always be restored until it is purged. -/
theorem deleted_org_can_be_restored {s : State} {org after : Nat}
    (deleted : s.orgs org = some (.deleted after)) :
    CanReach (Step tm) (fun t => t.orgs org = some .active) s :=
  .after ⟨.restoreOrg org, by simp [Allowed, purgeAfter, deleted], rfl⟩ (.now (by simp [apply]))

/-- Every credential can be revoked and then pruned, so no credential row is
kept forever. -/
theorem token_can_be_removed {s : State} {token : Token} (held : token ∈ s.tokens) :
    CanReach (Step tm) (fun t => ∀ other ∈ t.tokens, other.id ≠ token.id) s := by
  refine .after ⟨.revokeToken token.id, ⟨token, held, rfl⟩, rfl⟩ ?_
  refine .after ⟨.pruneToken token.id, ⟨?_, ?_⟩, rfl⟩ (.now fun other mem => ?_)
  · exact ⟨{ token with revoked := true }, List.mem_map.mpr ⟨token, held, by simp⟩, rfl⟩
  · intro other mem same
    simp only [apply, List.mem_map] at mem
    obtain ⟨old, _, rfl⟩ := mem
    by_cases named : old.id = token.id
    · simp [named]
    · simp only [named, ite_false] at same
  · simpa using (List.mem_filter.mp mem).2

/-! ## Why the gate is one read -/

/-- The memberships of a numeric identifier, whichever incarnation they were
given to. This is what a membership table without incarnations returns. -/
def grantsById (s : State) (principal : Nat) : List Grant :=
  (s.memberships.filter fun m => decide (m.principal = principal)).map fun m => (m.scope, m.role)

/-- A gate that reads in two places: the credential and its owner's
incarnation from `first`, and the target's context and the owner's
memberships, looked up by numeric identifier, from `second`. -/
def splitGate (first second : State) (r : Request) : Bool :=
  match tokenOf first r.token with
  | none => false
  | some token =>
    !token.revoked && decide (first.principals token.owner = some token.incarnation) &&
      match contextOf second r.target with
      | none => false
      | some ctx => authorize (grantsById second token.owner) token.perms r.claims r.permission ctx

/-- Principal 7 exists and holds credential 1, which stores the publish
permission at the instance. Principal 7 has no memberships. -/
def issued : State :=
  apply Timing.standard (apply Timing.standard State.initial (.createPrincipal 7))
    (.issueToken 1 7 .instance [.publish])

/-- Principal 7 has been deleted. -/
def vacated : State := apply Timing.standard issued (.deletePrincipal 7)

/-- A different principal has been created under the identifier 7. -/
def reused : State := apply Timing.standard vacated (.createPrincipal 7)

/-- The new principal 7 has been made a maintainer of the instance. -/
def promoted : State := apply Timing.standard reused (.grant 7 .instance .maintainer)

/-- A publish request on credential 1. -/
def publishRequest : Request :=
  { token := 1, claims := ⟨some .instance, [.publish]⟩, expires := 100, clock := 0,
    permission := .publish, target := .instance }

/-- A gate that reads the credential before principal 7 is deleted and the
memberships after a new principal 7 has been granted a role admits the old
principal's credential with the new principal's authority. The one-read gate
refuses the request in every state of the run: first because the old
principal has no grant, then because it is gone, then because the credential
was issued to a different incarnation. -/
theorem split_read_admits_recycled :
    splitGate issued promoted publishRequest = true ∧
      admits issued publishRequest = false ∧ admits vacated publishRequest = false ∧
      admits reused publishRequest = false ∧ admits promoted publishRequest = false := by
  decide

/-- A gate that checks only the bearer: signature (assumed verified) and
expiry. -/
def signatureOnly (r : Request) : Bool :=
  decide (r.clock < r.expires)

/-- A bearer minted before its credential was revoked passes a
signature-and-expiry check until it expires. The gate refuses it as soon as
the revocation commits. -/
theorem signature_only_admits_revoked :
    signatureOnly publishRequest = true ∧
      admits (apply Timing.standard promoted (.revokeToken 1)) publishRequest = false := by
  decide

/-! ## Membership ceiling on the gate -/

/-- A membership grant in the gate that satisfies the membership-management
ceiling never creates authority: whatever `principal` can do at a context
`targetCtx` whose ancestor closure contains the written scope's ancestors after
the step, either `principal` or the acting principal `actor` could already do
before. -/
theorem membership_step_no_new_authority {tm : Timing} {s : State}
    {actor actorInc target : Nat} {scope : Scope} {role : Role}
    {currentRole : Option Role} {ctx : Context}
    (ceil : Ceiling.mayManage (grantsOf s actor actorInc) ctx currentRole (some role) = true)
    {principal inc : Nat} {permission : Permission} {targetCtx : Context}
    (sub : ∀ sc ∈ ctx.ancestors, sc ∈ targetCtx.ancestors)
    (after :
      allow (grantsOf (apply tm s (.grant target scope role)) principal inc) permission targetCtx =
        true) :
    allow (grantsOf s principal inc) permission targetCtx = true ∨
      allow (grantsOf s actor actorInc) permission targetCtx = true := by
  obtain ⟨grant, held, covered, conferred⟩ := allow_iff.mp after
  have held' : grant ∈ grantsOf s principal inc ∨ grant = (scope, role) := by
    simp only [apply, grantsOf, others, List.filter_append, List.map_append,
      List.mem_append, List.mem_map, List.mem_filter, Bool.and_eq_true, decide_eq_true_eq] at held
    rcases held with ⟨m, ⟨⟨inOld, _⟩, mine⟩, rfl⟩ | ⟨m, ⟨inNew, _⟩, rfl⟩
    · exact .inl (by
        simp only [grantsOf, List.mem_map, List.mem_filter, Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨m, ⟨inOld, mine⟩, rfl⟩)
    · simp only [List.mem_singleton] at inNew
      subst inNew
      exact .inr rfl
  rcases held' with old | rfl
  · exact .inl (allow_iff.mpr ⟨grant, old, covered, conferred⟩)
  · have actorHoldsAtScope :
        allow (grantsOf s actor actorInc) permission ctx = true := by
      have parts := Ceiling.mayManage_iff.mp ceil
      have contained := parts.2.2.2 role rfl
      simp only [Ceiling.contains, List.all_eq_true] at contained
      exact contained permission conferred
    exact .inr (allow_inherits sub actorHoldsAtScope)

end Hub.Iam.Gate
