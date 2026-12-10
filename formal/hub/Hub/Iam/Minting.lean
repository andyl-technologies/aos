import Hub.Iam.Kernel
import Hub.Sql.Guard

/-!
# Who may mint a credential, and with what

A credential stores a scope and a list of permissions, and belongs to an
owner. Whoever holds its secret acts with those permissions wherever the
owner's own grants still allow them. Two permissions control minting:
`tokens.self` lets a principal mint credentials it owns, and `tokens.manage`
lets it mint credentials for a service account. An admin holds
`tokens.manage` and does not hold `publish`, `channel.advance`, or
`keys.manage`; a maintainer service account holds those. The question this
module settles is whether `tokens.manage` lets the admin obtain them.

## The rule

`mayMint` allows minting a credential at a scope when all of these hold:

1. **Control.** The minter mints for itself and holds `tokens.self` at the
   scope, or mints for a service account and holds `tokens.manage` there. A
   credential owned by a user is minted by that user only.
2. **Within the minter.** The minter holds every permission the credential
   stores, at the credential's scope.
3. **Within the owner.** The owner holds every permission the credential
   stores, at the credential's scope.

The request gate already intersects a credential with its owner's current
grants at every use, so rule 3 only refuses at issue what could never be
used. Rule 2 is the one that matters: the minter receives the secret, so the
credential is authority the minter can exercise. With rule 2 a minted
credential confers nothing its minter could not already do at the moment of
minting (`minted_within_minter`), and `tokens.manage` is not a way around the
role table (`admin_cannot_mint_publish`).

Without rule 2, an admin mints a credential for a maintainer service account
with `publish` stored, and holds a secret that publishes
(`owner_only_rule_escalates`). The rule that checks only the owner's
authority looks sufficient, because the credential never exceeds its owner;
it fails because the holder is not the owner.

## What the rule does not cover

The bound is at the moment of minting. If the minter later loses a
permission, a credential it minted for a service account keeps it for as
long as the service account does: the credential is the service account's.
Removing a manager's access therefore includes retiring the credentials it
minted, which the audit record of each minting makes findable.

## What backs the guard

All three checks read memberships that another transaction can change, so
they are evaluated in the statement that inserts the credential, selecting
from the minter's and owner's membership rows. A check made when the request
is planned and repeated before the insert is still a read before a write.

## Theorems

* `guards_backed`: the guard is backed.
* `mayMint_iff`: the rule is exactly its three parts.
* `mint_within_minter`, `mint_within_owner`: every stored permission is held
  by the minter and by the owner at the credential's scope.
* `user_credential_only_by_owner`: nobody mints a credential for another
  user.
* `mint_refused_without_permission`: a minter that lacks a permission cannot
  mint a credential that stores it.
* `minted_within_minter`: whatever a minted credential authorizes, on any
  target beneath its scope, the minter was allowed to do there.
* `admin_cannot_mint_publish`: a principal whose grants are all admin grants
  mints no credential storing `publish`, `channel.advance`, or `keys.manage`.
* `owner_only_rule_escalates`: under the rule without part 2, an admin mints
  a publishing credential for a maintainer service account, and the
  credential publishes.
-/

namespace Hub.Iam.Minting

/-- Whom a credential is minted for, as the minter relates to it. -/
inductive Owner where
  /-- The minter itself. -/
  | self
  /-- A service account other than the minter. -/
  | serviceAccount
  /-- A user other than the minter. -/
  | otherUser
  deriving DecidableEq, Repr

/-- The permission that lets a minter mint for this owner, if any does. -/
def control : Owner → Option Permission
  | .self => some .tokensSelf
  | .serviceAccount => some .tokensManage
  | .otherUser => none

/-- Whether the minter holds the control permission for this owner at the
credential's scope. -/
def controls (minter : List Grant) (owner : Owner) (ctx : Context) : Bool :=
  match control owner with
  | some permission => allow minter permission ctx
  | none => false

/-- Whether a principal with grants `minter` may mint, for an owner with
grants `owner`, a credential at the scope of `ctx` that stores `perms`. When
the minter mints for itself the two grant lists are the same. -/
def mayMint (minter owner : List Grant) (whom : Owner) (ctx : Context)
    (perms : List Permission) : Bool :=
  controls minter whom ctx && perms.all (fun permission => allow minter permission ctx) &&
    perms.all fun permission => allow owner permission ctx

/-- The guard and what backs it. -/
def guards : List Sql.GuardDecl :=
  [{ transition := "mint", guard := "control, within the minter, within the owner",
     backing := .sharedGuardRow,
     row := "the minter's and the owner's membership rows, read in the inserting statement" }]

/-- The guard is backed. -/
theorem guards_backed : Sql.allBacked guards = true := by
  decide

/-- The rule is exactly its three parts. -/
theorem mayMint_iff {minter owner : List Grant} {whom : Owner} {ctx : Context}
    {perms : List Permission} :
    mayMint minter owner whom ctx perms = true ↔
      controls minter whom ctx = true ∧
        (∀ permission ∈ perms, allow minter permission ctx = true) ∧
        ∀ permission ∈ perms, allow owner permission ctx = true := by
  simp only [mayMint, Bool.and_eq_true, List.all_eq_true, and_assoc]

/-- Every permission a minted credential stores is held by its minter at the
credential's scope. -/
theorem mint_within_minter {minter owner : List Grant} {whom : Owner} {ctx : Context}
    {perms : List Permission} (may : mayMint minter owner whom ctx perms = true)
    {permission : Permission} (stored : permission ∈ perms) :
    allow minter permission ctx = true :=
  (mayMint_iff.mp may).2.1 permission stored

/-- Every permission a minted credential stores is held by its owner at the
credential's scope. -/
theorem mint_within_owner {minter owner : List Grant} {whom : Owner} {ctx : Context}
    {perms : List Permission} (may : mayMint minter owner whom ctx perms = true)
    {permission : Permission} (stored : permission ∈ perms) :
    allow owner permission ctx = true :=
  (mayMint_iff.mp may).2.2 permission stored

/-- Nobody mints a credential for another user, whatever they hold. -/
theorem user_credential_only_by_owner (minter owner : List Grant) (ctx : Context)
    (perms : List Permission) : mayMint minter owner .otherUser ctx perms = false := by
  simp [mayMint, controls, control]

/-- A minter that lacks a permission cannot mint a credential storing it. -/
theorem mint_refused_without_permission {minter : List Grant} {ctx : Context}
    {permission : Permission} (lacks : allow minter permission ctx = false) (owner : List Grant)
    (whom : Owner) {perms : List Permission} (stored : permission ∈ perms) :
    mayMint minter owner whom ctx perms = false := by
  cases decided : mayMint minter owner whom ctx perms with
  | false => rfl
  | true =>
    rw [mint_within_minter decided stored] at lacks
    contradiction

/-- Whatever a minted credential authorizes, on any target beneath its scope,
its minter was allowed to do there when it minted the credential. `beneath`
says the target lies under the credential's scope: the scope's closure is
part of the target's. `current` is the owner's grants when the credential is
used, which may differ from those at minting. -/
theorem minted_within_minter {minter owner current : List Grant} {whom : Owner}
    {ctx target : Context} {perms : List Permission}
    (may : mayMint minter owner whom ctx perms = true)
    (beneath : ∀ scope ∈ ctx.ancestors, scope ∈ target.ancestors) {claims : Claims}
    {permission : Permission} (admitted : authorize current perms claims permission target = true) :
    allow minter permission target = true :=
  allow_inherits beneath (mint_within_minter may (authorize_within_stored admitted))

/-- A principal whose every grant is an admin grant mints no credential that
stores `publish`, `channel.advance`, or `keys.manage`, for itself or for any
service account, at any scope. -/
theorem admin_cannot_mint_publish {minter : List Grant}
    (admin : ∀ grant ∈ minter, grant.2 = .admin) (owner : List Grant) (whom : Owner)
    (ctx : Context) {perms : List Permission} {permission : Permission}
    (release : permission = .publish ∨ permission = .channelAdvance ∨ permission = .keysManage)
    (stored : permission ∈ perms) : mayMint minter owner whom ctx perms = false := by
  apply mint_refused_without_permission (permission := permission) ?_ owner whom stored
  cases held : allow minter permission ctx with
  | false => rfl
  | true =>
    obtain ⟨grant, mem, _, conferred⟩ := allow_iff.mp held
    rw [admin grant mem] at conferred
    rcases release with rfl | rfl | rfl <;> simp [roleGrants] at conferred

/-! ## The rule without "within the minter" -/

/-- The weaker rule: control, and the owner holds what the credential
stores. -/
def mayMintOwnerOnly (minter owner : List Grant) (whom : Owner) (ctx : Context)
    (perms : List Permission) : Bool :=
  controls minter whom ctx && perms.all fun permission => allow owner permission ctx

/-- An organization. -/
def acme : Scope := .resource .org 1

/-- The organization as a target. -/
def atAcme : Context := { target := acme, ancestors := [acme, .instance] }

/-- An admin of the organization. -/
def adminGrants : List Grant := [(acme, .admin)]

/-- A service account that is a maintainer of the organization. -/
def robotGrants : List Grant := [(acme, .maintainer)]

/-- A bearer of a credential at the organization that names `publish`. -/
def publishClaims : Claims := ⟨some acme, [.publish]⟩

/-- Under the weaker rule the admin, who cannot publish, mints a credential
for the maintainer service account that stores `publish`; the credential
publishes, and the admin holds its secret. The rule of this module refuses
the minting, and still lets the admin mint a credential with what it holds. -/
theorem owner_only_rule_escalates :
    allow adminGrants .publish atAcme = false ∧
      mayMintOwnerOnly adminGrants robotGrants .serviceAccount atAcme [.publish] = true ∧
      authorize robotGrants [.publish] publishClaims .publish atAcme = true ∧
      mayMint adminGrants robotGrants .serviceAccount atAcme [.publish] = false ∧
      mayMint adminGrants robotGrants .serviceAccount atAcme [.read] = true := by
  decide

end Hub.Iam.Minting
