import Hub.Base

/-!
# The authorization kernel

Every authorization decision the Hub makes reduces to two pure functions of
values the caller has already loaded. Neither reads a database or a clock, so
both runtimes share them and a decision can be replayed from its inputs.

* `allow grants permission target` answers whether a principal holding
  `grants` may perform `permission` on `target`. A grant is a `(scope, role)`
  pair. The answer is yes exactly when some grant sits on a scope in the
  target's ancestor closure and its role confers the permission.
* `tokenAllows claims permission target` answers whether a bearer credential's
  own claims cover the request: its scope is in the target's ancestor closure
  and it names the permission explicitly.

## Design decisions

**Scopes are stable identities and carry no hierarchy.** A scope is the
instance root or a kind (organization, project, registry, cache) with a
128-bit identifier. Slugs and paths never appear, so renaming or reparenting a
resource changes no grant. Inheritance is data: the caller loads the target's
ancestor closure (`Context`) and the kernel only tests membership in it.

**There is no deny.** Authority at a target is the union of what every grant on
an ancestor confers. Adding a grant can only add access (`allow_mono`), and a
grant on a scope outside the closure contributes nothing
(`allow_outside_denied`). An implementer must not add a "most specific grant
wins" rule: it would make revoking a narrow grant *widen* access.

**Roles are a fixed table, not a ladder.** `roleGrants` is transcribed from
`role_grants` in `crates/hub/aos-hub-model/src/domain/iam.rs` and must stay
equal to it. `Role.rank` orders roles for the membership-management ceiling
only. Permission sets are not monotone in rank: a maintainer publishes,
advances channels, manages the key roster, and reviews assessment dispositions,
and an admin does none of those (`rank_does_not_order_grants`). Separation of
release authority from administrative authority rests on that, so it is proved
over the table.

**A credential attenuates; it never amplifies.** A bearer credential is
checked on three sides: the permissions stored with the credential, the
claims of the short-lived bearer minted from it, and the owner's *current*
grants. `authorize` is the conjunction, evaluated per permission. It follows
that a credential never confers more than its claims, more than its stored
permissions, or more than its owner could do directly.

**Losing one grant narrows a credential.** Because the conjunction is taken
per permission, a credential keeps every permission its owner still holds and
loses exactly the ones the owner lost (`authorize_survives_unrelated_loss`).
The alternative of comparing the bearer's permission set for equality with
the owner's currently effective set invalidates the whole bearer when any one
grant is lost; `exactMatch_drops_unrelated` exhibits a read denied because a
publish grant went away.

## What an implementer must do

* Load the ancestor closure of the target and validate it with
  `Context.wellFormed` before calling the kernel. A target whose closure
  cannot be loaded is denied.
* Treat a claims scope that is not in canonical form as absent
  (`Claims.scope = none`); the kernel then denies.
* Ignore permission names in claims that `Permission.parse` does not know.

## Scope keys

`Scope.parse` reads a stored key by structure: the word `instance`, or a kind
name, one colon, and exactly 32 lowercase hexadecimal digits. Nothing else
parses. `Hub.Iam.Canonical` proves that parsing and `Scope.name` are inverse,
so each scope has one key, and that a key in any other spelling authorizes
nothing.

## Theorems

* `Grant.allows_iff`, `allow_iff`: `allow` is true exactly when a grant on an
  ancestor confers the permission.
* `justification_sound`, `justification_isSome`: the grant the kernel reports
  as the reason is a real justification, and one is reported exactly when the
  answer is yes.
* `allow_nil`: no grants, no access.
* `allow_mono`, `allow_append`: adding grants never removes access.
* `allow_outside_denied`: grants on scopes outside the ancestor closure
  confer nothing.
* `allow_inherits`: access to a scope is access to everything beneath it.
* `owner_confers_all`, `owner_on_ancestor_allows`: an owner grant on an
  ancestor allows every permission.
* `viewer_observes_only`, `developer_observes_or_self_service`: viewers only
  observe; developers only observe, manage their own tokens, request assessment
  scans, or acknowledge assessment alerts.
* `developer_cannot_publish`, `admin_cannot_publish`,
  `admin_cannot_review_dispositions`, `admin_cannot_administer_iam`,
  `only_owner_administers_iam`, `only_owner_holds_cache_leases`, `publishers`,
  `disposition_reviewers`: the separations the design rests on.
* `viewer_sub_developer`, `developer_sub_maintainer`, `developer_sub_admin`,
  `every_role_sub_owner`: the inclusions that do hold between roles.
* `rank_does_not_order_grants`: a higher rank does not imply a larger
  permission set.
* `roleGrants_sizes`: the table has 41, 35, 17, 13, and 10 permissions.
* `Permission.parse_name`: every permission parses from its own wire name.
* `tokenAllows_iff`: what a bearer's claims cover.
* `authorize_within_claims`, `authorize_within_stored`,
  `authorize_within_grants`: a credential never confers more than its claims,
  its stored permissions, or its owner's current grants.
* `authorize_mono`: adding grants to the owner never removes access from the
  credential.
* `authorize_survives_unrelated_loss`: a credential keeps a permission for as
  long as its owner keeps a justification for it.
* `authorize_lost_with_grant`: a credential loses a permission when its owner
  does.
* `exactMatch_drops_unrelated`: under the equality rule, losing a publish
  grant denies an unrelated read.
-/

namespace Hub.Iam

/-! ## Scopes -/

/-- The kinds of resource that are authorization boundaries below the
instance. -/
inductive ScopeKind where
  /-- An organization: the tenant boundary. -/
  | org
  /-- A project inside an organization. -/
  | project
  /-- A registry. -/
  | registry
  /-- A binary cache. -/
  | cache
  deriving DecidableEq, Repr

/-- A stable authorization identity. It never encodes a slug, a path, or a
parent. -/
inductive Scope where
  /-- The instance root, an ancestor of every scope. -/
  | instance
  /-- A resource of the given kind with its 128-bit identifier. -/
  | resource (kind : ScopeKind) (id : Nat)
  deriving DecidableEq, Repr

/-- The wire name of a scope kind. -/
def ScopeKind.name : ScopeKind → String
  | .org => "org"
  | .project => "project"
  | .registry => "registry"
  | .cache => "cache"

/-- The scope kind with the given wire name. -/
def ScopeKind.parse (name : String) : Option ScopeKind :=
  [ScopeKind.org, .project, .registry, .cache].find? fun kind => kind.name == name

/-- The sixteen lowercase hexadecimal digits, in order of value. -/
def hexDigits : List Char :=
  ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f']

/-- The position of the first occurrence of a character in a list. -/
def position (c : Char) : List Char → Option Nat
  | [] => none
  | d :: rest => if c = d then some 0 else (position c rest).map (· + 1)

/-- The value of a lowercase hexadecimal digit. Uppercase digits have none:
one identity has one spelling. -/
def hexValue (c : Char) : Option Nat :=
  position c hexDigits

/-- The lowercase hexadecimal digit with the given value. -/
def hexDigit (value : Nat) : Char :=
  hexDigits.getD value '0'

/-- The number a string of lowercase hexadecimal digits denotes, least
significant digit first. -/
def hexNumber : List Char → Option Nat
  | [] => some 0
  | c :: rest =>
    match hexValue c, hexNumber rest with
    | some digit, some value => some (value * 16 + digit)
    | _, _ => none

/-- The `width` least significant hexadecimal digits of a number, least
significant first. -/
def hexDigitsOf : Nat → Nat → List Char
  | 0, _ => []
  | width + 1, value => hexDigit (value % 16) :: hexDigitsOf width (value / 16)

/-- The number a string of lowercase hexadecimal digits denotes. -/
def parseHex (digits : List Char) : Option Nat :=
  hexNumber digits.reverse

/-- The last `width` lowercase hexadecimal digits of a number, most
significant first. -/
def renderHex (width value : Nat) : List Char :=
  (hexDigitsOf width value).reverse

/-- Splits a key at its first colon into what precedes it and what follows. A
key without a colon does not split. -/
def splitColon : List Char → Option (List Char × List Char)
  | [] => none
  | c :: rest =>
    if c = ':' then some ([], rest)
    else (splitColon rest).map fun parts => (c :: parts.1, parts.2)

/-- The scope a key's characters name: see `Scope.parse`. -/
def Scope.parseChars (key : List Char) : Option Scope :=
  match splitColon key with
  | some (kind, id) =>
    if id.length = 32 then
      (ScopeKind.parse (String.ofList kind)).bind fun parsed =>
        (parseHex id).map (Scope.resource parsed)
    else none
  | none => none

/-- The scope a canonical key names. The grammar is closed:

```text
scope         := "instance"
               | "org:" lower_hex_32
               | "project:" lower_hex_32
               | "registry:" lower_hex_32
               | "cache:" lower_hex_32
lower_hex_32  := 32 lowercase hexadecimal digits
```

Slugs, uppercase digits, other lengths, and other prefixes name no scope. A
grant or a claim whose scope does not parse matches nothing. The key is split
at its first colon, so a key with a second colon names no scope: a colon is
not a hexadecimal digit. `Hub.Iam.Canonical` proves that `Scope.parse` and
`Scope.name` are inverse on canonical keys. -/
def Scope.parse (key : String) : Option Scope :=
  if key = "instance" then some .instance else Scope.parseChars key.toList

/-- The canonical key of a scope. -/
def Scope.name : Scope → String
  | .instance => "instance"
  | .resource kind id => kind.name ++ ":" ++ String.ofList (renderHex 32 id)

/-- A target scope with its ancestor closure, as loaded by the caller. -/
structure Context where
  /-- The resource the request acts on. -/
  target : Scope
  /-- The target itself, then each ancestor, ending with the instance. -/
  ancestors : List Scope
  deriving DecidableEq, Repr

/-- Whether a closure has the shape the loader must produce: it starts with
the target, ends with the instance, and names no scope twice. -/
def Context.wellFormed (ctx : Context) : Bool :=
  ctx.ancestors.head? == some ctx.target &&
    ctx.ancestors.getLast? == some Scope.instance &&
    decide ctx.ancestors.Nodup

/-- The context for a target and the closure loaded for it, or `none` when
the closure is not well formed. A request whose context cannot be built is
denied. -/
def Context.make (target : Scope) (ancestors : List Scope) : Option Context :=
  if (Context.mk target ancestors).wellFormed then some ⟨target, ancestors⟩ else none

/-- The context of the instance root. -/
def Context.root : Context :=
  { target := .instance, ancestors := [.instance] }

/-- Whether `scope` is the target or one of its ancestors. -/
def Context.covers (ctx : Context) (scope : Scope) : Bool :=
  ctx.ancestors.contains scope

/-! ## Roles and permissions -/

/-- A role, grantable at any scope. -/
inductive Role where
  /-- Everything, including IAM administration. -/
  | owner
  /-- Members, tokens, registries, delivery topology, storage, audit. -/
  | admin
  /-- Publish, advance channels, manage the key roster. -/
  | maintainer
  /-- Read, and manage one's own tokens. -/
  | developer
  /-- Read. -/
  | viewer
  deriving DecidableEq, Repr

/-- The rank used by the membership-management ceiling: an actor may change a
membership only if its own rank is at least the ranks involved. Rank says
nothing about permissions. -/
def Role.rank : Role → Nat
  | .owner => 4
  | .admin => 3
  | .maintainer => 2
  | .developer => 1
  | .viewer => 0

/-- The wire name of a role. -/
def Role.name : Role → String
  | .owner => "owner"
  | .admin => "admin"
  | .maintainer => "maintainer"
  | .developer => "developer"
  | .viewer => "viewer"

/-- Every role, highest rank first. -/
def Role.all : List Role := [.owner, .admin, .maintainer, .developer, .viewer]

/-- The role with the given wire name. -/
def Role.parse (name : String) : Option Role :=
  Role.all.find? fun role => role.name == name

/-- One capability a role may confer. -/
inductive Permission where
  /-- Read registry content and member lists. -/
  | read
  /-- Publish releases and tags. -/
  | publish
  /-- Advance or initialize channels. -/
  | channelAdvance
  /-- Manage the registry's key roster. -/
  | keysManage
  /-- Manage one's own access tokens. -/
  | tokensSelf
  /-- Manage other principals' tokens. -/
  | tokensManage
  /-- Manage memberships and role grants. -/
  | membersManage
  /-- Configure registries and their delivery topology. -/
  | registryConfigure
  /-- Manage bindings, buckets, and cache stores. -/
  | storageManage
  /-- Read storage-binding identity and redacted health. -/
  | bindingRead
  /-- Create, revise, and retire bindings. -/
  | bindingManage
  /-- Grant a binding to another scope. -/
  | bindingGrant
  /-- Read placement configuration and observations. -/
  | placementRead
  /-- Create, reconcile, promote, drain, or remove placements. -/
  | placementManage
  /-- Read placement-policy revisions. -/
  | placementPolicyRead
  /-- Create and publish placement-policy revisions. -/
  | placementPolicyManage
  /-- Read delivery-domain configuration and observations. -/
  | domainRead
  /-- Configure, verify, replace, or delete delivery domains. -/
  | domainManage
  /-- Read network-boundary identities and revisions. -/
  | networkPolicyRead
  /-- Create, probe, activate, retire, or delete network policies. -/
  | networkPolicyManage
  /-- Grant network-boundary revisions across scopes. -/
  | networkPolicyGrant
  /-- Read delivery-endpoint identities and generations. -/
  | endpointRead
  /-- Create, probe, reconcile, replace, or delete endpoints. -/
  | endpointManage
  /-- Grant delivery-endpoint generations across scopes. -/
  | endpointGrant
  /-- Read direct-delivery gateways and generations. -/
  | gatewayRead
  /-- Create, reconcile, enable, disable, replace, or delete gateways. -/
  | gatewayManage
  /-- Grant storage-gateway generations across scopes. -/
  | gatewayGrant
  /-- Read and explain routes. -/
  | routeRead
  /-- Create, probe, enable, disable, replace, or delete routes. -/
  | routeManage
  /-- Reconcile controller-observed surface write authority. -/
  | topologyReconcile
  /-- Manage registry-derived retention policy and manual roots. -/
  | cacheRetentionManage
  /-- Build and inspect destructive cache collection plans. -/
  | cacheGcPlan
  /-- Apply cache collection plans and administer deletion work. -/
  | cacheGcExecute
  /-- Manage only leases owned by the calling service account. -/
  | cacheLeaseSelf
  /-- Read package assessment inventories, status, scan receipts, alerts, schedules, and dispositions. -/
  | assessmentRead
  /-- Request, cancel, or retry package assessment scans. -/
  | assessmentScan
  /-- Manage recurring package assessment schedules. -/
  | assessmentScheduleManage
  /-- Acknowledge package assessment alert episodes. -/
  | assessmentAlertAcknowledge
  /-- Create or revoke reviewed package security dispositions. -/
  | assessmentDispositionReview
  /-- Read the audit log. -/
  | auditRead
  /-- Full IAM administration. -/
  | iamAdmin
  deriving DecidableEq, Repr

/-- The wire name of a permission. -/
def Permission.name : Permission → String
  | .read => "read"
  | .publish => "publish"
  | .channelAdvance => "channel.advance"
  | .keysManage => "keys.manage"
  | .tokensSelf => "tokens.self"
  | .tokensManage => "tokens.manage"
  | .membersManage => "members.manage"
  | .registryConfigure => "registry.configure"
  | .storageManage => "storage.manage"
  | .bindingRead => "binding.read"
  | .bindingManage => "binding.manage"
  | .bindingGrant => "binding.grant"
  | .placementRead => "placement.read"
  | .placementManage => "placement.manage"
  | .placementPolicyRead => "placement_policy.read"
  | .placementPolicyManage => "placement_policy.manage"
  | .domainRead => "domain.read"
  | .domainManage => "domain.manage"
  | .networkPolicyRead => "network_policy.read"
  | .networkPolicyManage => "network_policy.manage"
  | .networkPolicyGrant => "network_policy.grant"
  | .endpointRead => "endpoint.read"
  | .endpointManage => "endpoint.manage"
  | .endpointGrant => "endpoint.grant"
  | .gatewayRead => "gateway.read"
  | .gatewayManage => "gateway.manage"
  | .gatewayGrant => "gateway.grant"
  | .routeRead => "route.read"
  | .routeManage => "route.manage"
  | .topologyReconcile => "topology.reconcile"
  | .cacheRetentionManage => "cache.retention.manage"
  | .cacheGcPlan => "cache.gc.plan"
  | .cacheGcExecute => "cache.gc.execute"
  | .cacheLeaseSelf => "cache.lease.self"
  | .assessmentRead => "assessment.read"
  | .assessmentScan => "assessment.scan"
  | .assessmentScheduleManage => "assessment.schedule.manage"
  | .assessmentAlertAcknowledge => "assessment.alert.acknowledge"
  | .assessmentDispositionReview => "assessment.disposition.review"
  | .auditRead => "audit.read"
  | .iamAdmin => "iam.admin"

/-- Every permission, in the order of the role table. -/
def Permission.all : List Permission :=
  [.read, .publish, .channelAdvance, .keysManage, .tokensSelf, .tokensManage, .membersManage,
   .registryConfigure, .storageManage, .bindingRead, .bindingManage, .bindingGrant,
   .placementRead, .placementManage, .placementPolicyRead, .placementPolicyManage,
   .domainRead, .domainManage, .networkPolicyRead, .networkPolicyManage, .networkPolicyGrant,
   .endpointRead, .endpointManage, .endpointGrant, .gatewayRead, .gatewayManage, .gatewayGrant,
   .routeRead, .routeManage, .topologyReconcile, .cacheRetentionManage, .cacheGcPlan,
   .cacheGcExecute, .cacheLeaseSelf, .assessmentRead, .assessmentScan, .assessmentScheduleManage,
   .assessmentAlertAcknowledge, .assessmentDispositionReview, .auditRead, .iamAdmin]

/-- The permission with the given canonical wire name. Aliases and unknown
names have none. -/
def Permission.parse (name : String) : Option Permission :=
  Permission.all.find? fun permission => permission.name == name

/-- Whether a permission only observes: registry read, topology reads, and
assessment read. Every other permission changes something or exposes the audit
log. -/
def Permission.observes : Permission → Bool
  | .read | .bindingRead | .placementRead | .placementPolicyRead | .domainRead
  | .networkPolicyRead | .endpointRead | .gatewayRead | .routeRead | .assessmentRead => true
  | _ => false

/-- The permissions a role confers. This is the role table; it is transcribed
from `role_grants` and must stay equal to it. -/
def roleGrants : Role → List Permission
  | .owner => Permission.all
  | .admin =>
    [.read, .tokensSelf, .tokensManage, .membersManage, .registryConfigure, .storageManage,
     .bindingRead, .bindingManage, .bindingGrant, .placementRead, .placementManage,
     .placementPolicyRead, .placementPolicyManage, .domainRead, .domainManage,
     .networkPolicyRead, .networkPolicyManage, .networkPolicyGrant, .endpointRead,
     .endpointManage, .endpointGrant, .gatewayRead, .gatewayManage, .gatewayGrant,
     .routeRead, .routeManage, .topologyReconcile, .cacheRetentionManage, .cacheGcPlan,
     .cacheGcExecute, .assessmentRead, .assessmentScan, .assessmentScheduleManage,
     .assessmentAlertAcknowledge, .auditRead]
  | .maintainer =>
    [.read, .tokensSelf, .publish, .channelAdvance, .keysManage, .bindingRead, .placementRead,
     .placementPolicyRead, .domainRead, .networkPolicyRead, .endpointRead, .gatewayRead,
     .routeRead, .assessmentRead, .assessmentScan, .assessmentAlertAcknowledge,
     .assessmentDispositionReview]
  | .developer =>
    [.read, .tokensSelf, .bindingRead, .placementRead, .placementPolicyRead, .domainRead,
     .networkPolicyRead, .endpointRead, .gatewayRead, .routeRead, .assessmentRead,
     .assessmentScan, .assessmentAlertAcknowledge]
  | .viewer =>
    [.read, .bindingRead, .placementRead, .placementPolicyRead, .domainRead,
     .networkPolicyRead, .endpointRead, .gatewayRead, .routeRead, .assessmentRead]

/-- Whether a role confers a permission. -/
def confers (role : Role) (permission : Permission) : Bool :=
  (roleGrants role).contains permission

/-! ## The decision -/

/-- A role held at a scope. -/
abbrev Grant := Scope × Role

/-- Whether one grant justifies a request: its scope is in the target's
ancestor closure and its role confers the permission. -/
def Grant.allows (permission : Permission) (ctx : Context) (grant : Grant) : Bool :=
  ctx.covers grant.1 && confers grant.2 permission

/-- Whether a principal holding `grants` may perform `permission` on the
target of `ctx`. -/
def allow (grants : List Grant) (permission : Permission) (ctx : Context) : Bool :=
  grants.any (Grant.allows permission ctx)

/-- The first grant that justifies the request, if any. The audit trail
records it as the reason for the decision. -/
def justification (grants : List Grant) (permission : Permission) (ctx : Context) :
    Option Grant :=
  grants.find? (Grant.allows permission ctx)

/-- A request is justified when some grant sits on a scope in the target's
ancestor closure and its role confers the permission. -/
def Justified (grants : List Grant) (permission : Permission) (ctx : Context) : Prop :=
  ∃ grant ∈ grants, grant.1 ∈ ctx.ancestors ∧ permission ∈ roleGrants grant.2

/-- One grant justifies a request exactly when its scope is an ancestor and
its role confers the permission. -/
theorem Grant.allows_iff {permission : Permission} {ctx : Context} {grant : Grant} :
    grant.allows permission ctx = true ↔
      grant.1 ∈ ctx.ancestors ∧ permission ∈ roleGrants grant.2 := by
  simp [Grant.allows, Context.covers, confers]

/-- `allow` is true exactly when the request is justified. -/
theorem allow_iff {grants : List Grant} {permission : Permission} {ctx : Context} :
    allow grants permission ctx = true ↔ Justified grants permission ctx := by
  simp only [allow, List.any_eq_true, Justified, Grant.allows_iff]

/-- The grant reported as the reason is one of the principal's grants and
justifies the request. -/
theorem justification_sound {grants : List Grant} {permission : Permission} {ctx : Context}
    {grant : Grant} (found : justification grants permission ctx = some grant) :
    grant ∈ grants ∧ grant.1 ∈ ctx.ancestors ∧ permission ∈ roleGrants grant.2 :=
  ⟨List.mem_of_find?_eq_some found, Grant.allows_iff.mp (List.find?_some found)⟩

/-- A reason is reported exactly when the request is allowed. -/
theorem justification_isSome {grants : List Grant} {permission : Permission} {ctx : Context} :
    (justification grants permission ctx).isSome = allow grants permission ctx := by
  induction grants with
  | nil => rfl
  | cons grant rest ih =>
    cases decided : grant.allows permission ctx with
    | true => simp [justification, allow, decided]
    | false => simpa [justification, allow, decided] using ih

/-- A principal with no grants may do nothing. -/
theorem allow_nil (permission : Permission) (ctx : Context) :
    allow [] permission ctx = false := rfl

/-- The grants of two lists together allow what either allows. -/
theorem allow_append (first second : List Grant) (permission : Permission) (ctx : Context) :
    allow (first ++ second) permission ctx =
      (allow first permission ctx || allow second permission ctx) := by
  simp [allow]

/-- Adding grants never removes access: there is no deny. -/
theorem allow_mono {fewer more : List Grant} {permission : Permission} {ctx : Context}
    (subset : ∀ grant ∈ fewer, grant ∈ more) (allowed : allow fewer permission ctx = true) :
    allow more permission ctx = true := by
  obtain ⟨grant, held, justified⟩ := allow_iff.mp allowed
  exact allow_iff.mpr ⟨grant, subset grant held, justified⟩

/-- Grants on scopes outside the target's ancestor closure confer nothing: a
grant on a sibling subtree never leaks. -/
theorem allow_outside_denied {grants : List Grant} {permission : Permission} {ctx : Context}
    (outside : ∀ grant ∈ grants, grant.1 ∉ ctx.ancestors) :
    allow grants permission ctx = false := by
  cases decided : allow grants permission ctx with
  | false => rfl
  | true =>
    obtain ⟨grant, held, covered, _⟩ := allow_iff.mp decided
    exact absurd covered (outside grant held)

/-- Roles inherit downward: what is allowed on a scope is allowed on every
target whose ancestor closure contains that scope's closure. -/
theorem allow_inherits {grants : List Grant} {permission : Permission} {upper lower : Context}
    (beneath : ∀ scope ∈ upper.ancestors, scope ∈ lower.ancestors)
    (allowed : allow grants permission upper = true) : allow grants permission lower = true := by
  obtain ⟨grant, held, covered, conferred⟩ := allow_iff.mp allowed
  exact allow_iff.mpr ⟨grant, held, beneath _ covered, conferred⟩

/-! ## The role table -/

/-- The owner role confers every permission. -/
theorem owner_confers_all (permission : Permission) : confers .owner permission = true := by
  cases permission <;> decide

/-- An owner grant on any ancestor of the target allows every permission. -/
theorem owner_on_ancestor_allows {grants : List Grant} {ctx : Context} {scope : Scope}
    (held : (scope, Role.owner) ∈ grants) (covered : scope ∈ ctx.ancestors)
    (permission : Permission) : allow grants permission ctx = true := by
  refine allow_iff.mpr ⟨(scope, .owner), held, covered, ?_⟩
  have := owner_confers_all permission
  simpa [confers] using this

/-- A viewer can only observe. -/
theorem viewer_observes_only :
    ∀ permission ∈ roleGrants .viewer, permission.observes = true := by
  decide

/-- A developer can only observe, manage its own tokens, request assessment
scans, and acknowledge assessment alerts. -/
theorem developer_observes_or_self_service :
    ∀ permission ∈ roleGrants .developer,
      permission.observes = true ∨ permission = .tokensSelf ∨
        permission = .assessmentScan ∨ permission = .assessmentAlertAcknowledge := by
  decide

/-- A developer cannot publish, advance a channel, or manage keys. -/
theorem developer_cannot_publish :
    confers .developer .publish = false ∧ confers .developer .channelAdvance = false ∧
      confers .developer .keysManage = false := by
  decide

/-- An admin cannot publish, advance a channel, or manage keys: administrative
authority does not include release authority. -/
theorem admin_cannot_publish :
    confers .admin .publish = false ∧ confers .admin .channelAdvance = false ∧
      confers .admin .keysManage = false := by
  decide

/-- An admin cannot review package assessment dispositions: disposition review
stays separated with release authority. -/
theorem admin_cannot_review_dispositions :
    confers .admin .assessmentDispositionReview = false := by
  decide

/-- An admin cannot administer IAM. -/
theorem admin_cannot_administer_iam : confers .admin .iamAdmin = false := by
  decide

/-- Only the owner role administers IAM. -/
theorem only_owner_administers_iam (role : Role) :
    confers role .iamAdmin = true ↔ role = .owner := by
  cases role <;> decide

/-- Only the owner role holds the service-account cache-lease permission. -/
theorem only_owner_holds_cache_leases (role : Role) :
    confers role .cacheLeaseSelf = true ↔ role = .owner := by
  cases role <;> decide

/-- Exactly the owner and maintainer roles publish. -/
theorem publishers (role : Role) :
    confers role .publish = true ↔ role = .owner ∨ role = .maintainer := by
  cases role <;> decide

/-- Exactly the owner and maintainer roles review package assessment
dispositions. -/
theorem disposition_reviewers (role : Role) :
    confers role .assessmentDispositionReview = true ↔
      role = .owner ∨ role = .maintainer := by
  cases role <;> decide

/-- Everything a viewer may do, a developer may do. -/
theorem viewer_sub_developer :
    ∀ permission ∈ roleGrants .viewer, permission ∈ roleGrants .developer := by
  decide

/-- Everything a developer may do, a maintainer may do. -/
theorem developer_sub_maintainer :
    ∀ permission ∈ roleGrants .developer, permission ∈ roleGrants .maintainer := by
  decide

/-- Everything a developer may do, an admin may do. -/
theorem developer_sub_admin :
    ∀ permission ∈ roleGrants .developer, permission ∈ roleGrants .admin := by
  decide

/-- Everything any role may do, an owner may do. -/
theorem every_role_sub_owner (role : Role) :
    ∀ permission ∈ roleGrants role, permission ∈ roleGrants .owner := by
  intro permission _
  have := owner_confers_all permission
  simpa [confers] using this

/-- Rank does not order permission sets: an admin outranks a maintainer and
still lacks a permission the maintainer has. -/
theorem rank_does_not_order_grants :
    Role.maintainer.rank < Role.admin.rank ∧ confers .maintainer .publish = true ∧
      confers .admin .publish = false := by
  decide

/-- The sizes of the five permission sets. -/
theorem roleGrants_sizes :
    (roleGrants .owner).length = 41 ∧ (roleGrants .admin).length = 35 ∧
      (roleGrants .maintainer).length = 17 ∧ (roleGrants .developer).length = 13 ∧
      (roleGrants .viewer).length = 10 := by
  decide

/-- Every permission parses from its own wire name, so the names are distinct. -/
theorem Permission.parse_name (permission : Permission) :
    Permission.parse permission.name = some permission := by
  cases permission <;> decide

/-! ## Bearer credentials -/

/-- What a short-lived bearer says about itself. -/
structure Claims where
  /-- The scope the bearer is bound to, or `none` when the claim is not a
  canonical scope. -/
  scope : Option Scope
  /-- The permissions the bearer names. -/
  perms : List Permission
  deriving DecidableEq, Repr

/-- Whether a bearer's own claims cover the request: its scope is the target
or an ancestor, and it names the permission. -/
def tokenAllows (claims : Claims) (permission : Permission) (ctx : Context) : Bool :=
  match claims.scope with
  | none => false
  | some scope => ctx.covers scope && claims.perms.contains permission

/-- The whole credential decision for one permission: the bearer's claims
cover it, the credential it was minted from stores it, and the owner's
current grants allow it. -/
def authorize (grants : List Grant) (stored : List Permission) (claims : Claims)
    (permission : Permission) (ctx : Context) : Bool :=
  tokenAllows claims permission ctx && stored.contains permission &&
    allow grants permission ctx

/-- The permissions a credential currently confers on a target. -/
def effective (grants : List Grant) (stored : List Permission) (claims : Claims)
    (ctx : Context) : List Permission :=
  Permission.all.filter fun permission => authorize grants stored claims permission ctx

/-- A bearer's claims cover a request exactly when its scope is canonical and
an ancestor of the target and it names the permission. -/
theorem tokenAllows_iff {claims : Claims} {permission : Permission} {ctx : Context} :
    tokenAllows claims permission ctx = true ↔
      (∃ scope, claims.scope = some scope ∧ scope ∈ ctx.ancestors) ∧
        permission ∈ claims.perms := by
  cases bound : claims.scope with
  | none => simp [tokenAllows, bound]
  | some scope => simp [tokenAllows, bound, Context.covers]

/-- A credential never confers a permission its bearer does not claim, or on
a target its bearer's scope does not cover. -/
theorem authorize_within_claims {grants : List Grant} {stored : List Permission}
    {claims : Claims} {permission : Permission} {ctx : Context}
    (admitted : authorize grants stored claims permission ctx = true) :
    tokenAllows claims permission ctx = true := by
  simp only [authorize, Bool.and_eq_true] at admitted
  exact admitted.1.1

/-- A credential never confers a permission that is not stored with it. -/
theorem authorize_within_stored {grants : List Grant} {stored : List Permission}
    {claims : Claims} {permission : Permission} {ctx : Context}
    (admitted : authorize grants stored claims permission ctx = true) :
    permission ∈ stored := by
  simp only [authorize, Bool.and_eq_true] at admitted
  simpa using admitted.1.2

/-- A credential never confers more than its owner's current grants. -/
theorem authorize_within_grants {grants : List Grant} {stored : List Permission}
    {claims : Claims} {permission : Permission} {ctx : Context}
    (admitted : authorize grants stored claims permission ctx = true) :
    Justified grants permission ctx := by
  simp only [authorize, Bool.and_eq_true] at admitted
  exact allow_iff.mp admitted.2

/-- Adding grants to the owner never removes access from a credential. -/
theorem authorize_mono {fewer more : List Grant} {stored : List Permission} {claims : Claims}
    {permission : Permission} {ctx : Context} (subset : ∀ grant ∈ fewer, grant ∈ more)
    (admitted : authorize fewer stored claims permission ctx = true) :
    authorize more stored claims permission ctx = true := by
  simp only [authorize, Bool.and_eq_true] at admitted ⊢
  exact ⟨admitted.1, allow_mono subset admitted.2⟩

/-- A credential keeps a permission for as long as its owner keeps a
justification for it, whatever other grants the owner loses. -/
theorem authorize_survives_unrelated_loss {before after : List Grant}
    {stored : List Permission} {claims : Claims} {permission : Permission} {ctx : Context}
    (admitted : authorize before stored claims permission ctx = true)
    (kept : Justified after permission ctx) :
    authorize after stored claims permission ctx = true := by
  simp only [authorize, Bool.and_eq_true] at admitted ⊢
  exact ⟨admitted.1, allow_iff.mpr kept⟩

/-- A credential loses a permission as soon as its owner has no justification
for it. -/
theorem authorize_lost_with_grant {grants : List Grant} {stored : List Permission}
    {claims : Claims} {permission : Permission} {ctx : Context}
    (lost : ¬ Justified grants permission ctx) :
    authorize grants stored claims permission ctx = false := by
  cases decided : authorize grants stored claims permission ctx with
  | false => rfl
  | true => exact absurd (authorize_within_grants decided) lost

/-- The equality rule: a bearer is honored only while its permission set
equals the stored permissions its owner can still exercise. It is not the
specification; `exactMatch_drops_unrelated` shows why. -/
def exactMatch (grants : List Grant) (stored : List Permission) (claims : Claims)
    (permission : Permission) (ctx : Context) : Bool :=
  decide (claims.perms = stored.filter fun held => allow grants held ctx) &&
    tokenAllows claims permission ctx && allow grants permission ctx

/-- Under the equality rule, an owner who loses the grant that justified
publishing loses read through the same bearer too, although a grant that
justifies read remains. The specified rule keeps read. -/
theorem exactMatch_drops_unrelated :
    ∃ (before after : List Grant) (stored : List Permission) (claims : Claims),
      (∀ grant ∈ after, grant ∈ before) ∧
        Justified after .read Context.root ∧
        exactMatch before stored claims .read Context.root = true ∧
        exactMatch after stored claims .read Context.root = false ∧
        authorize after stored claims .read Context.root = true :=
  ⟨[(.instance, .viewer), (.instance, .maintainer)], [(.instance, .viewer)],
    [.read, .publish], ⟨some .instance, [.read, .publish]⟩,
    by decide, ⟨(.instance, .viewer), by decide, by decide, by decide⟩,
    by decide, by decide, by decide⟩

end Hub.Iam
