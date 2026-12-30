import Sandbox.Spec
import Sandbox.Authz

/-!
# Hierarchical nested sandboxes

A sandbox may spawn nested child sandboxes through a scoped per-sandbox proxy
managed by `aos-sandboxd`, while the host daemon's global `daemon.sock` stays
strictly host-only (`global_daemon_still_refuses_sandbox_peers`).

Every child creation is checked by `childAttenuated`, which enforces strict
monotone attenuation along every boundary:

* **Bounded depth and fan-out** (`child_attenuated_depth_strict`,
  `nesting_chain_bounded`): a parent with `maxDepth = 0` cannot spawn children,
  every child receives a strictly smaller `maxDepth`, and active direct children
  stay strictly below `maxChildren`.
* **Zero direct host authority** (`child_attenuated_host_authority_free`): a
  nested child may carry no `AttachSource.host` bind mounts, no
  `SecretSource.file` host files, no forwarded host `sockets`, and no
  `network.publish` host port listeners.
* **Non-escalating disclosure domains** (`child_attenuated_domain_non_escalating`):
  a `"public"` parent may only spawn `"public"` children; a `"private/<name>"`
  parent may spawn `"private/<name>"` or `"public"` children, never a different
  `"private/<other>"` domain.
* **Network attenuation** (`child_attenuated_no_publish`,
  `child_attenuated_dns_monotonic`, `withinTarget_cidr_contains`,
  `withinTarget_internet_cidr_sound`): child DNS requires parent DNS, host port
  publishing is forbidden, and every child egress rule must be covered by a
  parent allow rule.
* **Resource ceilings** (`child_attenuated_limits_monotonic`): child memory,
  CPU, and task limits never exceed the parent's, and cumulative child disk
  stays within the parent's `diskPool`.
* **Subtree scoping and cascade teardown** (`subtreeContains_self`,
  `subtreeContains_child`, `cascadeTeardownOrder_child_before_parent`,
  `cascadeTeardownOrder_no_ancestor_before_descendant`): a parent sees only its
  own subtree, and cascading teardown always orders descendants strictly before
  their ancestors.
-/

namespace Sandbox.Nesting

open Addr Spec

/-- Per-sandbox nesting limits controlling descendant depth, fan-out, aggregate
child disk usage, and attenuated build-broker access. -/
structure NestingPolicy where
  /-- Maximum remaining nesting depth; `0` disables child creation. -/
  maxDepth : Nat
  /-- Maximum number of simultaneously active direct children. -/
  maxChildren : Nat
  /-- Total disk quota pool (in bytes) shared across direct children. -/
  diskPool : Nat
  /-- Whether the sandbox is granted the attenuated `aos-build-broker` sockets. -/
  buildBroker : Bool := false
  deriving Repr, DecidableEq

/-! ## Disclosure domains -/

/-- A parsed Terrane disclosure domain (`public` or `private/<name>`). -/
inductive Domain where
  | publicDomain
  | privateDomain (name : String)
  deriving Repr, DecidableEq

/-- Parses a disclosure domain string (`"public"` or `"private/<name>"` where
`<name>` satisfies `Text.validName`). -/
def Domain.parse? (raw : String) : Option Domain :=
  if raw == "public" then some .publicDomain
  else
    match raw.toList with
    | 'p' :: 'r' :: 'i' :: 'v' :: 'a' :: 't' :: 'e' :: '/' :: rest =>
      if Text.validName rest then some (.privateDomain (String.ofList rest)) else none
    | _ => none

/-- Whether a parent in `parent` domain may spawn a child in `child` domain. -/
def Domain.allows (parent child : Domain) : Bool :=
  match parent, child with
  | .publicDomain, .publicDomain => true
  | .publicDomain, .privateDomain _ => false
  | .privateDomain _, .publicDomain => true
  | .privateDomain p, .privateDomain c => p == c

/-- Whether a parent with disclosure domain `parentDomain` may spawn a child
with `childDomain`. Malformed domains are always refused. -/
def domainAllowed (parentDomain childDomain : String) : Bool :=
  match Domain.parse? parentDomain, Domain.parse? childDomain with
  | some p, some c => p.allows c
  | _, _ => false

/-! ## Network attenuation -/

/-- Whether `childPort` is at least as restrictive as `parentPort`
(`none` permits every port). -/
def withinPort (parentPort childPort : Option Nat) : Bool :=
  match parentPort, childPort with
  | none, _ => true
  | some p, some c => p == c
  | some _, none => false

/-- Whether `childProto` is at least as restrictive as `parentProto`
(`none` permits both TCP and UDP). -/
def withinProto (parentProto childProto : Option Spec.Proto) : Bool :=
  match parentProto, childProto with
  | none, _ => true
  | some p, some c => p == c
  | some _, none => false

/-- Whether `childTarget` lies entirely within `parentTarget`.
An `internet` parent covers either `internet` or any valid CIDR disjoint from
every `Addr.reserved` range. -/
def withinTarget (parentTarget childTarget : Spec.Target) : Bool :=
  match parentTarget, childTarget with
  | .internet, .internet => true
  | .internet, .cidr cRange =>
    cRange.valid && !Addr.reserved.any fun r => cRange.within r || r.within cRange
  | .cidr pRange, .cidr cRange => pRange.valid && cRange.valid && cRange.within pRange
  | .sandbox pId, .sandbox cId => pId == cId
  | _, _ => false

/-- Whether one child allow rule lies within one parent allow rule. -/
def withinAllow (parentAllow childAllow : Spec.Allow) : Bool :=
  withinTarget parentAllow.target childAllow.target &&
    withinPort parentAllow.port childAllow.port &&
    withinProto parentAllow.proto childAllow.proto

/-- Lowercases ASCII letters in `t`. -/
def asciiLowerText (t : Text) : Text :=
  t.map fun c => if 'A' ≤ c && c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c

/-- Whether `host` has suffix `'.' :: suffix` with a non-empty leading label. -/
def hasDotSuffixText (host suffix : Text) : Bool :=
  let h := asciiLowerText host
  let s := '.' :: asciiLowerText suffix
  decide (s.length < h.length) && h.drop (h.length - s.length) == s

/-- Whether hostname allowlist pattern `parent` subsumes `child`. -/
def hostPatternCovers (parent child : Text) : Bool :=
  match parent, child with
  | '*' :: '.' :: ps, '*' :: '.' :: cs =>
    asciiLowerText ps == asciiLowerText cs || hasDotSuffixText cs ps
  | '*' :: '.' :: ps, cs => hasDotSuffixText cs ps
  | _, '*' :: '.' :: _ => false
  | ps, cs => asciiLowerText ps == asciiLowerText cs

theorem hostPatternCovers_refl (p : Text) : hostPatternCovers p p = true := by
  cases p with
  | nil => rfl
  | cons a rest =>
    cases rest with
    | nil => simp [hostPatternCovers]
    | cons b tail =>
      by_cases ha : a = '*'
      · by_cases hb : b = '.'
        · subst ha; subst hb; simp [hostPatternCovers]
        · simp [hostPatternCovers, ha, hb]
      · simp [hostPatternCovers, ha]

/-- Whether `child` hostname allowlist is monotonically attenuated from `parent`. -/
def hostAllowlistAttenuated (parent child : List Text) (childAllowEmpty : Bool) : Bool :=
  parent.isEmpty || childAllowEmpty ||
    (!child.isEmpty && child.all fun c => parent.any fun p => hostPatternCovers p c)

/-- Whether `childNet` is a valid attenuation of `parentNet`:
child DNS requires parent DNS, child host port publishing is empty, every
child allow rule lies within some parent allow rule, any parent hostname
allowlist is preserved or narrowed, and a `proxyOnly` parent cannot spawn a
direct-egress child with non-empty allow rules. -/
def networkAttenuated (parentNet childNet : Spec.Network) : Bool :=
  (!childNet.dns || parentNet.dns) &&
    childNet.publish.isEmpty &&
    childNet.allow.all (fun cRule => parentNet.allow.any fun pRule => withinAllow pRule cRule) &&
    hostAllowlistAttenuated parentNet.hostAllowlist childNet.hostAllowlist childNet.allow.isEmpty &&
    (!parentNet.proxyOnly || childNet.proxyOnly || childNet.allow.isEmpty)

/-! ## Host authority and child admission -/

/-- Whether an attachment carries no direct host filesystem authority. -/
def attachmentHostAuthorityFree (att : Spec.Attachment) : Bool :=
  match att.source with
  | .host _ => false
  | .export _ _ => true
  | .terrane _ _ _ _ => true

/-- Whether a secret carries no direct host file authority. -/
def secretHostAuthorityFree (sec : Spec.Secret) : Bool :=
  match sec.source with
  | .file _ => false
  | .supplied => true

/-- Whether a build cache carries no direct host seed directory authority. -/
def cacheHostAuthorityFree (cache : Spec.Cache) : Bool :=
  cache.seed.isNone

/-- Whether a child spec carries no direct host authority:
no `AttachSource.host`, no `SecretSource.file`, no `Cache.seed`, no forwarded
host `sockets`, and no published host ports. -/
def childHostAuthorityFree (spec : Spec.Spec) : Bool :=
  spec.attachments.all attachmentHostAuthorityFree &&
    spec.secrets.all secretHostAuthorityFree &&
    spec.caches.all cacheHostAuthorityFree &&
    spec.sockets.isEmpty &&
    spec.network.publish.isEmpty

/-- Whether a child attachment's disclosure domain (for Terrane attachments) is
permitted under `parentDomain`. -/
def attachmentDomainAllowed (parentDomain : String) (att : Spec.Attachment) : Bool :=
  match att.source with
  | .terrane _ domain _ _ => domainAllowed parentDomain (String.ofList domain)
  | _ => true

/-- Full attenuation predicate governing nested child creation. -/
def childAttenuated
    (parentSpec : Spec.Spec) (parentNesting : NestingPolicy) (parentDomain : String)
    (activeChildren : Nat) (usedDisk : Nat)
    (childSpec : Spec.Spec) (childNesting : NestingPolicy) (childDomain : String) : Bool :=
  decide (0 < parentNesting.maxDepth) &&
    decide (childNesting.maxDepth < parentNesting.maxDepth) &&
    decide (activeChildren < parentNesting.maxChildren) &&
    decide (childNesting.maxChildren ≤ parentNesting.maxChildren) &&
    decide (usedDisk + childSpec.limits.disk + childNesting.diskPool ≤ parentNesting.diskPool) &&
    decide (childSpec.limits.memory ≤ parentSpec.limits.memory) &&
    decide (childSpec.limits.cpu ≤ parentSpec.limits.cpu) &&
    decide (childSpec.limits.tasks ≤ parentSpec.limits.tasks) &&
    (!childNesting.buildBroker || parentNesting.buildBroker) &&
    (!childSpec.fuse || parentSpec.fuse) &&
    (!childSpec.kvm || parentSpec.kvm) &&
    childHostAuthorityFree childSpec &&
    networkAttenuated parentSpec.network childSpec.network &&
    domainAllowed parentDomain childDomain &&
    childSpec.attachments.all (attachmentDomainAllowed parentDomain)

/-! ## Tree visibility and cascade teardown -/

/-- Maps each nested sandbox ID to its direct parent's ID (`none` for top-level
host-owned sandboxes). -/
abbrev ParentMap := Nat → Option Nat

/-- Whether `a` is a strict ancestor of `b` within at most `fuel` parent hops. -/
def isAncestor (parent : ParentMap) : Nat → Nat → Nat → Bool
  | 0, _, _ => false
  | fuel + 1, a, b =>
    match parent b with
    | none => false
    | some p => (p == a) || isAncestor parent fuel a p

/-- Whether `target` lies inside `root`'s subtree (either `target = root`, or
`root` is a strict ancestor of `target` within `fuel` hops). -/
def subtreeContains (parent : ParentMap) (fuel root target : Nat) : Bool :=
  (target == root) || isAncestor parent fuel root target

/-- Direct children of `id` present in `nodes`. -/
def directChildren (parent : ParentMap) (nodes : List Nat) (id : Nat) : List Nat :=
  nodes.filter fun n => parent n == some id

/-- Post-order cascade teardown sequence for `root`'s subtree up to `fuel`
levels deep: every descendant is torn down strictly before its parent. -/
def cascadeTeardownOrder (parent : ParentMap) (nodes : List Nat) : Nat → Nat → List Nat
  | 0, root => [root]
  | fuel + 1, root =>
    (directChildren parent nodes root).flatMap (cascadeTeardownOrder parent nodes fuel) ++ [root]

/-- Whether `a` appears at a strictly smaller index than `b` in `order`. -/
def Precedes (order : List Nat) (a b : Nat) : Prop :=
  ∃ (i j : Nat), i < j ∧ order[i]? = some a ∧ order[j]? = some b

/-! ## Domain non-escalation theorems -/

private theorem private_prefix_ne_public (name : String) : ("private/" ++ name) ≠ "public" := by
  intro h
  have hl := congrArg String.toList h
  simp [String.toList_append] at hl

private theorem parse_private_prefix (name : String) :
    Domain.parse? ("private/" ++ name) =
      if Text.validName name.toList then some (.privateDomain name) else none := by
  have hne : ("private/" ++ name == "public") = false := by
    simp [private_prefix_ne_public]
  unfold Domain.parse?
  rw [hne]
  simp only [Bool.false_eq_true, ↓reduceIte, String.toList_append]
  change (if Text.validName name.toList then some (Domain.privateDomain (String.ofList name.toList)) else none) = _
  rw [String.ofList_toList]

/-- A `"public"` parent can never spawn a `"private/<name>"` child. -/
theorem domainAllowed_public_never_private (name : String) :
    domainAllowed "public" ("private/" ++ name) = false := by
  have hpub : Domain.parse? "public" = some .publicDomain := by decide
  rw [domainAllowed, hpub, parse_private_prefix]
  cases Text.validName name.toList <;> rfl

/-- A `"private/<a>"` parent can never spawn a `"private/<b>"` child for `a ≠ b`. -/
theorem domainAllowed_private_distinct {a b : String} (hne : a ≠ b) :
    domainAllowed ("private/" ++ a) ("private/" ++ b) = false := by
  rw [domainAllowed, parse_private_prefix a, parse_private_prefix b]
  cases Text.validName a.toList <;> cases Text.validName b.toList <;> simp [Domain.allows, hne]

/-! ## CIDR and network attenuation theorems -/

private theorem cidr_overlap_within {a b : Cidr} {addr : Nat}
    (va : a.valid = true) (vb : b.valid = true)
    (ha : a.contains addr = true) (hb : b.contains addr = true) :
    a.within b = true ∨ b.within a = true := by
  simp only [Cidr.valid, Bool.and_eq_true, decide_eq_true_eq] at va vb
  simp only [Cidr.contains, beq_iff_eq, block] at ha hb
  by_cases hle : b.bits ≤ a.bits
  · left
    simp only [Cidr.within, Bool.and_eq_true, decide_eq_true_eq, Cidr.contains, beq_iff_eq, block]
    refine ⟨⟨hle, va.1.1⟩, ?_⟩
    have split : 32 - b.bits = (32 - a.bits) + (a.bits - b.bits) := by omega
    have coarser : ∀ n, n / 2 ^ (32 - b.bits) = n / 2 ^ (32 - a.bits) / 2 ^ (a.bits - b.bits) := by
      intro n
      rw [split, Nat.pow_add, Nat.div_div_eq_div_mul]
    rw [coarser a.base, ← ha, ← coarser addr, hb]
  · right
    simp only [Cidr.within, Bool.and_eq_true, decide_eq_true_eq, Cidr.contains, beq_iff_eq, block]
    refine ⟨⟨by omega, vb.1.1⟩, ?_⟩
    have split : 32 - a.bits = (32 - b.bits) + (b.bits - a.bits) := by omega
    have coarser : ∀ n, n / 2 ^ (32 - a.bits) = n / 2 ^ (32 - b.bits) / 2 ^ (b.bits - a.bits) := by
      intro n
      rw [split, Nat.pow_add, Nat.div_div_eq_div_mul]
    rw [coarser b.base, ← hb, ← coarser addr, ha]

/-- Every address matched by a child CIDR rule covered by a parent CIDR rule is
also matched by the parent CIDR rule. -/
theorem withinTarget_cidr_contains {pRange cRange : Cidr} {addr : Nat}
    (h : withinTarget (.cidr pRange) (.cidr cRange) = true)
    (has : cRange.contains addr = true) : pRange.contains addr = true := by
  simp only [withinTarget, Bool.and_eq_true] at h
  exact Cidr.within_contains h.2 has

/-- Every address matched by a child CIDR rule covered by a parent `internet`
rule lies on the public internet (outside every `Addr.reserved` range). -/
theorem withinTarget_internet_cidr_sound {cRange : Cidr} {addr : Nat}
    (h : withinTarget .internet (.cidr cRange) = true)
    (has : cRange.contains addr = true) : Addr.internet addr = true := by
  simp only [withinTarget, Bool.and_eq_true, Bool.not_eq_true', List.any_eq_false,
    Bool.or_eq_true, not_or] at h
  rw [Addr.internet_iff_not_reserved]
  intro r hr
  cases hcont : r.contains addr with
  | false => rfl
  | true =>
    have hdisj := h.2 r hr
    rcases cidr_overlap_within h.1 (Addr.reserved_valid r hr) has hcont with hw | hw
    · exact absurd hw hdisj.1
    · exact absurd hw hdisj.2

/-! ## Core `childAttenuated` guarantees -/

/-- An admitted child strictly decreases `maxDepth`, and its parent had
positive `maxDepth`. -/
theorem child_attenuated_depth_strict
    {parentSpec childSpec : Spec.Spec} {parentNesting childNesting : NestingPolicy}
    {parentDomain childDomain : String} {activeChildren usedDisk : Nat}
    (h : childAttenuated parentSpec parentNesting parentDomain activeChildren usedDisk
      childSpec childNesting childDomain = true) :
    0 < parentNesting.maxDepth ∧ childNesting.maxDepth < parentNesting.maxDepth := by
  simp only [childAttenuated, Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hPos, hLt⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩ := h
  exact ⟨hPos, hLt⟩

/-- A valid chain of nested sandboxes where each step strictly decreases
`maxDepth`. -/
inductive NestingChain : NestingPolicy → List NestingPolicy → Prop where
  | single (p : NestingPolicy) : NestingChain p [p]
  | step {parent child : NestingPolicy} {rest : List NestingPolicy}
      (lt : child.maxDepth < parent.maxDepth)
      (tail : NestingChain child (child :: rest)) :
      NestingChain parent (parent :: child :: rest)

/-- Because `child_attenuated_depth_strict` strictly decreases `maxDepth`, every
nesting chain starting from `root` terminates with length at most
`root.maxDepth + 1`. -/
theorem nesting_chain_bounded {root : NestingPolicy} {chain : List NestingPolicy}
    (h : NestingChain root chain) : chain.length ≤ root.maxDepth + 1 := by
  induction h with
  | single p => simp
  | step lt _ ih =>
    simp only [List.length_cons] at ih ⊢
    omega

/-- An admitted child carries zero direct host authority: no host attachments,
no host-file secrets, no host cache seeds, no forwarded host sockets, and no
published host ports. -/
theorem child_attenuated_host_authority_free
    {parentSpec childSpec : Spec.Spec} {parentNesting childNesting : NestingPolicy}
    {parentDomain childDomain : String} {activeChildren usedDisk : Nat}
    (h : childAttenuated parentSpec parentNesting parentDomain activeChildren usedDisk
      childSpec childNesting childDomain = true) :
    childHostAuthorityFree childSpec = true ∧
      (∀ att ∈ childSpec.attachments, ∀ path, att.source ≠ .host path) ∧
      (∀ sec ∈ childSpec.secrets, ∀ path, sec.source ≠ .file path) ∧
      (∀ cache ∈ childSpec.caches, cache.seed = none) ∧
      childSpec.sockets = [] ∧
      childSpec.network.publish = [] := by
  simp only [childAttenuated, Bool.and_eq_true] at h
  obtain ⟨⟨⟨⟨_, hfree⟩, _⟩, _⟩, _⟩ := h
  have hparts := hfree
  simp only [childHostAuthorityFree, Bool.and_eq_true, List.all_eq_true,
    List.isEmpty_iff] at hparts
  obtain ⟨⟨⟨⟨hatts, hsecs⟩, hcaches⟩, hsocks⟩, hpub⟩ := hparts
  refine ⟨hfree, ?_, ?_, ?_, hsocks, hpub⟩
  · intro att hatt path hhost
    have := hatts att hatt
    simp [attachmentHostAuthorityFree, hhost] at this
  · intro sec hsec path hfile
    have := hsecs sec hsec
    simp [secretHostAuthorityFree, hfile] at this
  · intro cache hcache
    have := hcaches cache hcache
    cases hs : cache.seed with
    | none => rfl
    | some _ => simp [cacheHostAuthorityFree, hs] at this

/-- Disclosure domains never escalate across nested child creation: a `"public"`
parent can never spawn any `"private/*"` child, and `"private/<a>"` can never
spawn `"private/<b>"` when `a ≠ b`. -/
theorem child_attenuated_domain_non_escalating
    {parentSpec childSpec : Spec.Spec} {parentNesting childNesting : NestingPolicy}
    {activeChildren usedDisk : Nat} :
    (∀ name : String,
      childAttenuated parentSpec parentNesting "public" activeChildren usedDisk
        childSpec childNesting ("private/" ++ name) = false) ∧
    (∀ a b : String, a ≠ b →
      childAttenuated parentSpec parentNesting ("private/" ++ a) activeChildren usedDisk
        childSpec childNesting ("private/" ++ b) = false) := by
  constructor
  · intro name
    simp [childAttenuated, domainAllowed_public_never_private]
  · intro a b hne
    simp [childAttenuated, domainAllowed_private_distinct hne]

/-- Every Terrane attachment on an admitted child lies within its parent's
disclosure domain. -/
theorem child_attenuated_terrane_attachments_domain
    {parentSpec childSpec : Spec.Spec} {parentNesting childNesting : NestingPolicy}
    {parentDomain childDomain : String} {activeChildren usedDisk : Nat}
    (h : childAttenuated parentSpec parentNesting parentDomain activeChildren usedDisk
      childSpec childNesting childDomain = true) :
    ∀ att ∈ childSpec.attachments, ∀ ref domain subpath follow,
      att.source = .terrane ref domain subpath follow →
      domainAllowed parentDomain (String.ofList domain) = true := by
  simp only [childAttenuated, Bool.and_eq_true, List.all_eq_true] at h
  intro att hatt ref domain subpath follow hsrc
  have := h.2 att hatt
  simpa [attachmentDomainAllowed, hsrc] using this

/-- An admitted nested child can never publish host ports. -/
theorem child_attenuated_no_publish
    {parentSpec childSpec : Spec.Spec} {parentNesting childNesting : NestingPolicy}
    {parentDomain childDomain : String} {activeChildren usedDisk : Nat}
    (h : childAttenuated parentSpec parentNesting parentDomain activeChildren usedDisk
      childSpec childNesting childDomain = true) :
    childSpec.network.publish = [] :=
  (child_attenuated_host_authority_free h).2.2.2.2.2

/-- Child DNS access is monotonic: an admitted child can enable DNS only when
its parent has DNS enabled. -/
theorem child_attenuated_dns_monotonic
    {parentSpec childSpec : Spec.Spec} {parentNesting childNesting : NestingPolicy}
    {parentDomain childDomain : String} {activeChildren usedDisk : Nat}
    (h : childAttenuated parentSpec parentNesting parentDomain activeChildren usedDisk
      childSpec childNesting childDomain = true)
    (childDns : childSpec.network.dns = true) :
    parentSpec.network.dns = true := by
  simp only [childAttenuated, networkAttenuated, Bool.and_eq_true, Bool.or_eq_true] at h
  obtain ⟨⟨⟨_, ⟨⟨⟨⟨hnot | hpar, _⟩, _⟩, _⟩, _⟩⟩, _⟩, _⟩ := h
  · simp [childDns] at hnot
  · exact hpar

/-- A `proxyOnly` parent never admits a direct-egress child with non-empty allow rules. -/
theorem child_attenuated_proxyOnly_monotonic
    {parentSpec childSpec : Spec.Spec} {parentNesting childNesting : NestingPolicy}
    {parentDomain childDomain : String} {activeChildren usedDisk : Nat}
    (h : childAttenuated parentSpec parentNesting parentDomain activeChildren usedDisk
      childSpec childNesting childDomain = true)
    (hParentProxy : parentSpec.network.proxyOnly = true)
    (hChildHasAllow : childSpec.network.allow.isEmpty = false) :
    childSpec.network.proxyOnly = true := by
  simp only [childAttenuated, networkAttenuated, Bool.and_eq_true, Bool.or_eq_true] at h
  obtain ⟨⟨⟨_, ⟨_, (hnot | hchild) | hempty⟩⟩, _⟩, _⟩ := h
  · simp [hParentProxy] at hnot
  · exact hchild
  · simp [hChildHasAllow] at hempty

/-- Resource ceilings, fan-out, sub-pool budgets, `buildBroker`, `fuse`, and
`kvm` are all monotonic across nested child creation. -/
theorem child_attenuated_limits_monotonic
    {parentSpec childSpec : Spec.Spec} {parentNesting childNesting : NestingPolicy}
    {parentDomain childDomain : String} {activeChildren usedDisk : Nat}
    (h : childAttenuated parentSpec parentNesting parentDomain activeChildren usedDisk
      childSpec childNesting childDomain = true) :
    childSpec.limits.memory ≤ parentSpec.limits.memory ∧
      childSpec.limits.cpu ≤ parentSpec.limits.cpu ∧
      childSpec.limits.tasks ≤ parentSpec.limits.tasks ∧
      usedDisk + childSpec.limits.disk + childNesting.diskPool ≤ parentNesting.diskPool ∧
      activeChildren < parentNesting.maxChildren ∧
      childNesting.maxChildren ≤ parentNesting.maxChildren ∧
      (childNesting.buildBroker = true → parentNesting.buildBroker = true) ∧
      (childSpec.fuse = true → parentSpec.fuse = true) ∧
      (childSpec.kvm = true → parentSpec.kvm = true) := by
  simp only [childAttenuated, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨_, _⟩, hAct⟩, hMaxC⟩, hDisk⟩, hMem⟩, hCpu⟩, hTasks⟩, hBroker⟩, hFuse⟩, hKvm⟩, _⟩, _⟩, _⟩, _⟩ := h
  refine ⟨hMem, hCpu, hTasks, hDisk, hAct, hMaxC, ?_, ?_, ?_⟩
  · intro hb
    rcases hBroker with hnot | hp
    · simp [hb] at hnot
    · exact hp
  · intro hf
    rcases hFuse with hnot | hp
    · simp [hf] at hnot
    · exact hp
  · intro hk
    rcases hKvm with hnot | hp
    · simp [hk] at hnot
    · exact hp

/-- Global `daemon.sock` remains strictly host-only: any process inside a
sandbox (`uid ≥ sandboxUids`) is still refused on every `dispatch` and `share`
request. -/
theorem global_daemon_still_refuses_sandbox_peers
    {pol : Authz.Policy} {peer : Authz.Peer} {reg : Authz.Registry}
    {cmd : Authz.Command} {id : Nat} {grants : List Authz.Grant}
    (inside : pol.sandboxUids ≤ peer.uid) :
    (Authz.dispatch pol peer reg cmd).2 ≠ .ok ∧
      (Authz.share pol peer reg id grants).2 ≠ .ok :=
  ⟨Authz.sandbox_peer_refused inside, Authz.share_sandbox_peer_refused inside⟩

/-! ## Tree visibility and cascade teardown theorems -/

/-- Every sandbox is contained in its own subtree. -/
theorem subtreeContains_self (parent : ParentMap) (fuel root : Nat) :
    subtreeContains parent fuel root root = true := by
  simp [subtreeContains]

/-- Any direct child of `root` lies in `root`'s subtree (for positive fuel). -/
theorem subtreeContains_child {parent : ParentMap} {fuel root child : Nat}
    (h : parent child = some root) :
    subtreeContains parent (fuel + 1) root child = true := by
  simp [subtreeContains, isAncestor, h]

/-- If remaining nesting depth strictly increases toward the root, then any
strict ancestor has strictly greater remaining depth than its descendant. -/
theorem isAncestor_depth_strict {parent : ParentMap} {remainingDepth : Nat → Nat}
    (hdec : ∀ n p, parent n = some p → remainingDepth n < remainingDepth p) :
    ∀ {fuel a b : Nat}, isAncestor parent fuel a b = true →
      remainingDepth b < remainingDepth a
  | 0, _, _, h => by simp [isAncestor] at h
  | fuel + 1, a, b, h => by
    simp only [isAncestor] at h
    cases hp : parent b with
    | none => simp [hp] at h
    | some p =>
      simp only [hp, Bool.or_eq_true, beq_iff_eq] at h
      have hbp := hdec b p hp
      rcases h with rfl | hrec
      · exact hbp
      · exact Nat.lt_trans hbp (isAncestor_depth_strict hdec hrec)

/-- `root` always appears in its own cascade teardown order. -/
theorem cascadeTeardownOrder_mem_self (parent : ParentMap) (nodes : List Nat) (fuel root : Nat) :
    root ∈ cascadeTeardownOrder parent nodes fuel root := by
  cases fuel with
  | zero => simp [cascadeTeardownOrder]
  | succ fuel => simp [cascadeTeardownOrder]

/-- Every element in `cascadeTeardownOrder parent nodes fuel root` has remaining
depth at most `remainingDepth root`, and equals `root` or has strictly smaller
remaining depth. -/
theorem cascadeTeardownOrder_depth_le {parent : ParentMap} {nodes : List Nat}
    {remainingDepth : Nat → Nat}
    (hdec : ∀ n p, parent n = some p → remainingDepth n < remainingDepth p) :
    ∀ {fuel root x : Nat}, x ∈ cascadeTeardownOrder parent nodes fuel root →
      x = root ∨ remainingDepth x < remainingDepth root
  | 0, root, x, h => by
    simp only [cascadeTeardownOrder, List.mem_singleton] at h
    exact .inl h
  | fuel + 1, root, x, h => by
    simp only [cascadeTeardownOrder, List.mem_append, List.mem_flatMap, List.mem_singleton] at h
    rcases h with ⟨c, hc, hx⟩ | rfl
    · right
      simp only [directChildren, List.mem_filter, beq_iff_eq] at hc
      have hcr := hdec c root hc.2
      rcases cascadeTeardownOrder_depth_le hdec hx with rfl | hxc
      · exact hcr
      · exact Nat.lt_trans hxc hcr
    · exact .inl rfl

/-- Every element in the prefix of `cascadeTeardownOrder` is a proper descendant
with strictly smaller remaining depth than `root` (hence distinct from `root`). -/
theorem cascadeTeardownOrder_prefix_strict {parent : ParentMap} {nodes : List Nat}
    {remainingDepth : Nat → Nat}
    (hdec : ∀ n p, parent n = some p → remainingDepth n < remainingDepth p)
    {fuel root x : Nat}
    (hx : x ∈ (directChildren parent nodes root).flatMap (cascadeTeardownOrder parent nodes fuel)) :
    remainingDepth x < remainingDepth root ∧ x ≠ root := by
  simp only [List.mem_flatMap] at hx
  obtain ⟨c, hc, hxc⟩ := hx
  simp only [directChildren, List.mem_filter, beq_iff_eq] at hc
  have hcr := hdec c root hc.2
  have hlt : remainingDepth x < remainingDepth root := by
    rcases cascadeTeardownOrder_depth_le hdec hxc with rfl | hlt'
    · exact hcr
    · exact Nat.lt_trans hlt' hcr
  exact ⟨hlt, fun eq => by subst eq; omega⟩

/-- Every direct child `c ∈ nodes` of `root` appears strictly before `root` in
`cascadeTeardownOrder`. -/
theorem cascadeTeardownOrder_child_before_parent {parent : ParentMap} {nodes : List Nat}
    {fuel root c : Nat} (hmem : c ∈ nodes) (hpar : parent c = some root) :
    Precedes (cascadeTeardownOrder parent nodes (fuel + 1) root) c root := by
  let pre := (directChildren parent nodes root).flatMap (cascadeTeardownOrder parent nodes fuel)
  have hcPre : c ∈ pre := by
    refine List.mem_flatMap.mpr ⟨c, ?_, cascadeTeardownOrder_mem_self parent nodes fuel c⟩
    simp [directChildren, hmem, hpar]
  obtain ⟨i, hi, hget⟩ := List.getElem_of_mem hcPre
  refine ⟨i, pre.length, hi, ?_, ?_⟩
  · change (pre ++ [root])[i]? = some c
    rw [List.getElem?_append_left hi, List.getElem?_eq_getElem hi, hget]
  · change (pre ++ [root])[pre.length]? = some root
    simp

private theorem mem_flatMap_index {α β : Type} {xs : List α} {f : α → List β} {i : Nat} {b : β}
    (h : (xs.flatMap f)[i]? = some b) :
    ∃ k, ∃ (hk : k < xs.length), b ∈ f xs[k] := by
  have hmem : b ∈ xs.flatMap f := List.mem_of_getElem? h
  obtain ⟨a, ha, hb⟩ := List.mem_flatMap.mp hmem
  obtain ⟨k, hk, rfl⟩ := List.getElem_of_mem ha
  exact ⟨k, hk, hb⟩

private theorem cascadeTeardownOrder_subtree_mem {parent : ParentMap} {nodes : List Nat} :
    ∀ {fuel root x : Nat}, x ∈ cascadeTeardownOrder parent nodes fuel root →
      x = root ∨ isAncestor parent fuel root x = true
  | 0, root, x, h => by
    simp only [cascadeTeardownOrder, List.mem_singleton] at h
    exact .inl h
  | fuel + 1, root, x, h => by
    simp only [cascadeTeardownOrder, List.mem_append, List.mem_flatMap, List.mem_singleton] at h
    rcases h with ⟨c, hc, hx⟩ | rfl
    · right
      simp only [directChildren, List.mem_filter, beq_iff_eq] at hc
      rcases cascadeTeardownOrder_subtree_mem hx with rfl | hanc
      · simp [isAncestor, hc.2]
      · exact isAncestor_step hc.2 hanc
    · exact .inl rfl
where
  isAncestor_step {p r : Nat} (hp : parent p = some r) :
      ∀ {k x : Nat}, isAncestor parent k p x = true → isAncestor parent (k + 1) r x = true
    | 0, _, h => by simp [isAncestor] at h
    | k + 1, x, h => by
      simp only [isAncestor] at h ⊢
      cases hpx : parent x with
      | none => simp [hpx] at h
      | some px =>
        simp only [hpx, Bool.or_eq_true, beq_iff_eq] at h ⊢
        rcases h with rfl | hrec
        · right; simp [hp]
        · right; exact isAncestor_step hp hrec

private theorem isAncestor_trans {parent : ParentMap} :
    ∀ {k1 k2 a b c : Nat},
      isAncestor parent k1 a b = true → isAncestor parent k2 b c = true →
      isAncestor parent (k1 + k2) a c = true
  | _, 0, _, _, _, _, h2 => by simp [isAncestor] at h2
  | k1, k2 + 1, a, b, c, h1, h2 => by
    simp only [isAncestor] at h2
    cases hpc : parent c with
    | none => simp [hpc] at h2
    | some pc =>
      simp only [hpc, Bool.or_eq_true, beq_iff_eq] at h2
      have hsucc : k1 + (k2 + 1) = (k1 + k2) + 1 := by omega
      rw [hsucc]
      simp only [isAncestor, hpc, Bool.or_eq_true, beq_iff_eq]
      rcases h2 with rfl | hrec
      · right
        exact isAncestor_mono (by omega) h1
      · right
        exact isAncestor_trans h1 hrec
where
  isAncestor_mono {a b : Nat} : ∀ {k1 k2 : Nat}, k1 ≤ k2 →
      isAncestor parent k1 a b = true → isAncestor parent k2 a b = true
    | 0, _, _, h => by simp [isAncestor] at h
    | k1 + 1, 0, hle, _ => by omega
    | k1 + 1, k2 + 1, hle, h => by
      simp only [isAncestor] at h ⊢
      cases hp : parent b with
      | none => simp [hp] at h
      | some p =>
        simp only [hp, Bool.or_eq_true, beq_iff_eq] at h ⊢
        rcases h with rfl | hrec
        · exact .inl rfl
        · exact .inr (isAncestor_mono (by omega) hrec)

private theorem ancestor_chain_unique_child {parent : ParentMap} {remainingDepth : Nat → Nat}
    (hdec : ∀ n p, parent n = some p → remainingDepth n < remainingDepth p)
    {root c1 c2 : Nat} (hc1 : parent c1 = some root) (hc2 : parent c2 = some root) :
    ∀ {k x : Nat}, isAncestor parent k c1 x = true →
      (x = c2 ∨ ∃ k', isAncestor parent k' c2 x = true) → c1 = c2 := by
  intro k x h1 h2
  induction k generalizing x with
  | zero => simp [isAncestor] at h1
  | succ k ih =>
    simp only [isAncestor] at h1
    cases hpx : parent x with
    | none => simp [hpx] at h1
    | some px =>
      simp only [hpx, Bool.or_eq_true, beq_iff_eq] at h1
      rcases h2 with rfl | ⟨k', h2⟩
      · rw [hc2, Option.some.injEq] at hpx
        subst hpx
        rcases h1 with rfl | hrec
        · have := hdec root root hc1; omega
        · have hlt := isAncestor_depth_strict hdec hrec
          have hcr := hdec c1 root hc1
          omega
      · cases k' with
        | zero => simp [isAncestor] at h2
        | succ k' =>
          simp only [isAncestor, hpx, Bool.or_eq_true, beq_iff_eq] at h2
          rcases h1 with rfl | h1'
          · rcases h2 with rfl | h2'
            · rfl
            · have hlt := isAncestor_depth_strict hdec h2'
              have hc2r := hdec c2 root hc2
              cases k' with
              | zero => simp [isAncestor] at h2'
              | succ k'' =>
                simp only [isAncestor, hc1, Bool.or_eq_true, beq_iff_eq] at h2'
                rcases h2' with rfl | h2''
                · omega
                · have := isAncestor_depth_strict hdec h2''
                  omega
          · rcases h2 with rfl | h2'
            · exact ih h1' (.inl rfl)
            · exact ih h1' (.inr ⟨k', h2'⟩)

private theorem flatMap_getElem?_split {α β : Type} {xs : List α} {f : α → List β}
    {i j : Nat} {a b : β} (hij : i < j)
    (hi : (xs.flatMap f)[i]? = some a) (hj : (xs.flatMap f)[j]? = some b) :
    (∃ c ∈ xs, ∃ (i' j' : Nat), i' < j' ∧ (f c)[i']? = some a ∧ (f c)[j']? = some b) ∨
      (∃ (p q : Nat), p < q ∧ ∃ (hp : p < xs.length) (hq : q < xs.length),
        a ∈ f xs[p] ∧ b ∈ f xs[q]) := by
  induction xs generalizing i j with
  | nil => simp at hi
  | cons x xs ih =>
    simp only [List.flatMap_cons] at hi hj
    by_cases h1 : i < (f x).length
    · rw [List.getElem?_append_left h1] at hi
      by_cases h2 : j < (f x).length
      · rw [List.getElem?_append_left h2] at hj
        exact .inl ⟨x, List.mem_cons_self, i, j, hij, hi, hj⟩
      · rw [List.getElem?_append_right (Nat.not_lt.mp h2)] at hj
        obtain ⟨k, hk, hb⟩ := mem_flatMap_index hj
        exact .inr ⟨0, k + 1, Nat.zero_lt_succ k, Nat.zero_lt_succ _, Nat.succ_lt_succ hk,
          List.mem_of_getElem? hi, hb⟩
    · have hge1 : (f x).length ≤ i := Nat.not_lt.mp h1
      have hge2 : (f x).length ≤ j := Nat.le_trans hge1 (Nat.le_of_lt hij)
      rw [List.getElem?_append_right hge1] at hi
      rw [List.getElem?_append_right hge2] at hj
      rcases ih (by omega) hi hj with ⟨c, hc, rest⟩ | ⟨p, q, hpq, hp, hq, ha, hb⟩
      · exact .inl ⟨c, List.mem_cons_of_mem _ hc, rest⟩
      · exact .inr ⟨p + 1, q + 1, Nat.succ_lt_succ hpq, Nat.succ_lt_succ hp,
          Nat.succ_lt_succ hq, ha, hb⟩

/-- In a `cascadeTeardownOrder` over a duplicate-free node list with strictly
decreasing remaining depth, no ancestor ever appears before any of its
descendants. -/
theorem cascadeTeardownOrder_no_ancestor_before_descendant
    {parent : ParentMap} {nodes : List Nat} {remainingDepth : Nat → Nat}
    (hdec : ∀ n p, parent n = some p → remainingDepth n < remainingDepth p)
    (hnodup : nodes.Nodup) :
    ∀ {fuel root i j a b k : Nat}, i < j →
      (cascadeTeardownOrder parent nodes fuel root)[i]? = some a →
      (cascadeTeardownOrder parent nodes fuel root)[j]? = some b →
      isAncestor parent k a b = false
  | 0, root, i, j, a, b, k, hij, hi, hj => by
    simp only [cascadeTeardownOrder] at hi hj
    have hlt2 : j < 1 := by
      by_cases h : j < 1
      · exact h
      · rw [List.getElem?_eq_none (by simpa using Nat.not_lt.mp h)] at hj
        simp at hj
    omega
  | fuel + 1, root, i, j, a, b, k, hij, hi, hj => by
    cases hanc : isAncestor parent k a b with
    | false => rfl
    | true =>
      exfalso
      let children := directChildren parent nodes root
      let pre := children.flatMap (cascadeTeardownOrder parent nodes fuel)
      have hchiNodup : children.Nodup := hnodup.filter _
      change (pre ++ [root])[i]? = some a at hi
      change (pre ++ [root])[j]? = some b at hj
      by_cases hjPre : j < pre.length
      · have hiPre : i < pre.length := Nat.lt_trans hij hjPre
        rw [List.getElem?_append_left hiPre] at hi
        rw [List.getElem?_append_left hjPre] at hj
        rcases flatMap_getElem?_split hij hi hj with
            ⟨c, _, i', j', hij', hi', hj'⟩ | ⟨p, q, hpq, hp, hq, ha, hb⟩
        · have hfalse := cascadeTeardownOrder_no_ancestor_before_descendant
            hdec hnodup hij' hi' hj' (k := k)
          rw [hanc] at hfalse
          simp at hfalse
        · have hne : children[p] ≠ children[q] :=
            List.pairwise_iff_getElem.mp hchiNodup p q hp hq hpq
          have hpPar : parent children[p] = some root := by
            have hmem : children[p] ∈ children := List.getElem_mem hp
            simp only [children, directChildren, List.mem_filter, beq_iff_eq] at hmem
            exact hmem.2
          have hqPar : parent children[q] = some root := by
            have hmem : children[q] ∈ children := List.getElem_mem hq
            simp only [children, directChildren, List.mem_filter, beq_iff_eq] at hmem
            exact hmem.2
          have hbSub : b = children[q] ∨ ∃ k', isAncestor parent k' children[q] b = true := by
            rcases cascadeTeardownOrder_subtree_mem hb with rfl | hsub
            · exact .inl rfl
            · exact .inr ⟨fuel, hsub⟩
          rcases cascadeTeardownOrder_subtree_mem ha with rfl | hsubA
          · exact hne (ancestor_chain_unique_child hdec hpPar hqPar hanc hbSub)
          · have hcpAnc : isAncestor parent (fuel + k) children[p] b = true :=
              isAncestor_trans hsubA hanc
            exact hne (ancestor_chain_unique_child hdec hpPar hqPar hcpAnc hbSub)
      · have hge : pre.length ≤ j := Nat.not_lt.mp hjPre
        rw [List.getElem?_append_right hge] at hj
        have hjEq : j - pre.length = 0 := by
          by_cases h : j - pre.length = 0
          · exact h
          · rw [List.getElem?_eq_none (by simp; omega)] at hj
            simp at hj
        have hiPre : i < pre.length := by omega
        rw [List.getElem?_append_left hiPre] at hi
        simp only [hjEq, List.getElem?_cons_zero, Option.some.injEq] at hj
        subst hj
        have haPre : a ∈ pre := List.mem_of_getElem? hi
        have haLt := (cascadeTeardownOrder_prefix_strict hdec haPre).1
        have hba := isAncestor_depth_strict hdec hanc
        omega

end Sandbox.Nesting
