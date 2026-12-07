import Sandbox.Relation

/-!
# Network

Each sandbox has its own network namespace, created by `aos-sbx-net` and
owned by the host, joined to the host by one routed virtual interface. The
sandbox's root has no network privilege over that namespace, so it cannot
change its address, routes, or interface. The host filters what arrives on
the interface before routing it, in one nftables table that only
`aos-sbx-net` writes.

A spec lists the destinations the sandbox may reach: address ranges, the
internet, or another sandbox of the same owner. Hostnames are not rules. With
`dns` set, the sandbox may also query the host's stub resolver, which is the
only host service a rule can ever name. Everything else is dropped.

The design decisions the theorems depend on are:

* The filter identifies the sender by the interface a packet arrived on,
  which the kernel reports, never by the packet's source address. A packet
  whose source address is not the sender's own is dropped (`verdict_source`).
* The default is to drop: a sandbox with no chain, or an empty one, reaches
  nothing (`verdict_no_chain`, `verdict_default`), and a packet passes only if
  one of the sender's own rules matches it (`verdict_rule`).
* A rule naming another sandbox is rendered only while that sandbox has the
  same owner (`render_peer`); the resolver is reachable only with `dns` set
  (`render_resolver`).
* The interface exists only while its chain does, and the chain in force is
  never wider than the spec on disk, at every point a crash can occur
  (`Inv`, `run_inv`): rules go in before the interface comes up and come out
  after it is gone; a spec is widened on disk before the filter, and narrowed
  in the filter before disk.
* Connection-tracking entries are cleared before a chain is removed, so a
  sandbox that later gets the same address inherits no open flow
  (`Inv.tracked`).
* A published port is a host listener that connects into the sandbox's
  loopback. It adds no filter rule (`publish_frame`), no two sandboxes publish
  one host endpoint (`publish_unique`), and only an admin publishes off
  loopback or on a privileged port (`mayPublish`).
-/

namespace Sandbox.Net

/-- Where a packet is going. -/
inductive Dest where
  /-- The host's DNS stub. -/
  | resolver
  /-- Another sandbox, by identifier. -/
  | peer (id : Nat)
  /-- An address beyond the host. -/
  | external (address : Nat)
  deriving Repr, DecidableEq

/-- A packet leaving a sandbox, as the host's filter sees it. -/
structure Packet where
  /-- The sandbox whose interface the packet arrived on. -/
  sender : Nat
  /-- The source address the packet claims. -/
  source : Nat
  dest : Dest
  port : Nat

/-- One allowed destination: any port when `port` is `none`. -/
structure Rule where
  dest : Dest
  port : Option Nat
  deriving Repr, DecidableEq

/-- Whether a rule allows a packet. -/
def Rule.allows (rule : Rule) (packet : Packet) : Bool :=
  rule.dest == packet.dest && (rule.port.isNone || rule.port == some packet.port)

/-- The host's filter: each sandbox's assigned address and its chain, if it
has one. -/
structure Filter where
  address : Nat → Nat
  chains : Nat → Option (List Rule)

/-- Whether the filter passes a packet. -/
def verdict (filter : Filter) (packet : Packet) : Bool :=
  match filter.chains packet.sender with
  | none => false
  | some rules =>
    packet.source == filter.address packet.sender && rules.any fun rule => rule.allows packet

/-- Traffic from an interface with no chain is dropped. -/
theorem verdict_no_chain {filter : Filter} {packet : Packet}
    (missing : filter.chains packet.sender = none) : verdict filter packet = false := by
  simp [verdict, missing]

/-- A sandbox with no rules reaches nothing. -/
theorem verdict_default {filter : Filter} {packet : Packet}
    (empty : filter.chains packet.sender = some []) : verdict filter packet = false := by
  simp [verdict, empty]

/-- A passed packet carries its sender's own address. -/
theorem verdict_source {filter : Filter} {packet : Packet} (passed : verdict filter packet = true) :
    packet.source = filter.address packet.sender := by
  unfold verdict at passed
  split at passed
  · simp at passed
  · simp only [Bool.and_eq_true, beq_iff_eq] at passed
    exact passed.1

/-- A passed packet matches one of its sender's own rules. -/
theorem verdict_rule {filter : Filter} {packet : Packet} (passed : verdict filter packet = true) :
    ∃ rules, filter.chains packet.sender = some rules ∧ ∃ rule ∈ rules,
      rule.dest = packet.dest ∧ (rule.port = none ∨ rule.port = some packet.port) := by
  unfold verdict at passed
  split at passed
  · simp at passed
  · next rules found =>
    simp only [Bool.and_eq_true, List.any_eq_true] at passed
    obtain ⟨_, rule, mem, allows⟩ := passed
    simp only [Rule.allows, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq,
      Option.isNone_iff_eq_none] at allows
    exact ⟨rules, found, rule, mem, allows⟩

/-- Changing another sandbox's chain or address changes no verdict. -/
theorem verdict_frame {filter filter' : Filter} {packet : Packet}
    (address : filter'.address packet.sender = filter.address packet.sender)
    (chains : filter'.chains packet.sender = filter.chains packet.sender) :
    verdict filter' packet = verdict filter packet := by
  simp [verdict, address, chains]

/-! ## From a spec to a chain -/

/-- A host address and port a sandbox's port may be published on. -/
structure Endpoint where
  /-- Whether the address is a loopback address. -/
  loopback : Bool
  address : Nat
  port : Nat
  deriving Repr, DecidableEq

/-- The network part of a spec. -/
structure Spec where
  /-- Whether the sandbox may query the host's DNS stub. -/
  dns : Bool
  /-- The allowed destinations. -/
  allow : List Rule
  /-- The published host endpoints. -/
  publish : List Endpoint

/-- The chain for a spec. `sameOwner` says which sandboxes exist and have this
sandbox's owner. A rule in `allow` can never name the resolver. -/
def render (sameOwner : Nat → Bool) (spec : Spec) : List Rule :=
  (if spec.dns then [⟨.resolver, some 53⟩] else []) ++
    spec.allow.filter fun rule =>
      match rule.dest with
      | .resolver => false
      | .peer id => sameOwner id
      | .external _ => true

variable {sameOwner : Nat → Bool} {spec : Spec}

/-- A sandbox reaches another only by its own rule, and only while the other
exists with the same owner. -/
theorem render_peer {rule : Rule} {id : Nat} (mem : rule ∈ render sameOwner spec)
    (toPeer : rule.dest = .peer id) : sameOwner id = true ∧ rule ∈ spec.allow := by
  rcases List.mem_append.mp mem with dns | allowed
  · split at dns
    · simp only [List.mem_singleton] at dns
      subst dns
      simp at toPeer
    · simp at dns
  · obtain ⟨inSpec, keep⟩ := List.mem_filter.mp allowed
    simp only [toPeer] at keep
    exact ⟨keep, inSpec⟩

/-- The resolver is reachable only with `dns` set, and only on the DNS port. -/
theorem render_resolver {rule : Rule} (mem : rule ∈ render sameOwner spec)
    (toResolver : rule.dest = .resolver) : spec.dns = true ∧ rule.port = some 53 := by
  rcases List.mem_append.mp mem with dns | allowed
  · split at dns
    · next enabled =>
      simp only [List.mem_singleton] at dns
      subst dns
      exact ⟨enabled, rfl⟩
    · simp at dns
  · have keep := (List.mem_filter.mp allowed).2
    simp [toResolver] at keep

/-- Publishing a port never changes what the sandbox may reach. -/
theorem publish_frame (publish : List Endpoint) :
    render sameOwner { spec with publish := publish } = render sameOwner spec := rfl

/-! ## Installing and removing

One sandbox's kernel state and the rendered spec on disk. Each `Step` is one
atomic change: an nftables transaction, a link operation, or a spec write. -/

/-- One sandbox's network state. -/
structure Host where
  /-- The rules of its chain, if the chain exists. -/
  chain : Option (List Rule)
  /-- Whether its interface exists. -/
  link : Bool
  /-- Whether connection-tracking entries for its address exist. -/
  flows : Bool
  /-- The rules its spec on disk renders to. -/
  spec : List Rule

/-- One change `aos-sbx-net` or the daemon makes, or traffic flowing. -/
inductive Step where
  /-- Replace the chain in one transaction. -/
  | install (rules : List Rule)
  /-- Create the interface. -/
  | createLink
  /-- The sandbox sends traffic, creating tracked flows. -/
  | traffic
  /-- Delete the interface. -/
  | deleteLink
  /-- Delete the tracked flows for the address. -/
  | clearFlows
  /-- Delete the chain. -/
  | removeChain
  /-- Write a new spec to disk. -/
  | writeSpec (rules : List Rule)

/-- Whether every rule of one list is in another. -/
def within (rules allowed : List Rule) : Bool :=
  rules.all fun rule => decide (rule ∈ allowed)

/-- The state after a step, or `none` when the step's precondition fails. -/
def Step.apply (h : Host) : Step → Option Host
  | .install rules => if within rules h.spec then some { h with chain := some rules } else none
  | .createLink => if h.chain.isSome then some { h with link := true } else none
  | .traffic => if h.link then some { h with flows := true } else none
  | .deleteLink => some { h with link := false }
  | .clearFlows => if h.link then none else some { h with flows := false }
  | .removeChain => if h.link || h.flows then none else some { h with chain := none }
  | .writeSpec rules =>
    if within (h.chain.getD []) rules then some { h with spec := rules } else none

/-- Runs steps in order. -/
def run (h : Host) : List Step → Option Host
  | [] => some h
  | step :: steps => (step.apply h).bind fun h' => run h' steps

/-- What holds between every two steps. -/
structure Inv (h : Host) : Prop where
  /-- An interface exists only with its chain, so its traffic is filtered. -/
  filtered : h.link = true → h.chain.isSome = true
  /-- Tracked flows exist only with the chain, so a sandbox with no chain,
  and any later sandbox given its address, has none. -/
  tracked : h.flows = true → h.chain.isSome = true
  /-- The chain allows nothing the spec on disk does not. -/
  narrow : ∀ rules, h.chain = some rules → ∀ rule ∈ rules, rule ∈ h.spec

theorem within_iff {rules allowed : List Rule} :
    within rules allowed = true ↔ ∀ rule ∈ rules, rule ∈ allowed := by
  simp [within]

/-- Every step keeps the invariant. -/
theorem Step.apply_inv {h h' : Host} {step : Step} (inv : Inv h) (applied : step.apply h = some h') :
    Inv h' := by
  obtain ⟨filtered, tracked, narrow⟩ := inv
  cases step with
  | install rules =>
    simp only [Step.apply] at applied
    split at applied
    · next fits =>
      simp only [Option.some.injEq] at applied
      subst applied
      refine ⟨fun _ => rfl, fun _ => rfl, ?_⟩
      intro rules' eq rule mem
      simp only [Option.some.injEq] at eq
      subst eq
      exact within_iff.mp fits rule mem
    · simp at applied
  | createLink =>
    simp only [Step.apply] at applied
    split at applied
    · next exists_ =>
      simp only [Option.some.injEq] at applied
      subst applied
      exact ⟨fun _ => exists_, tracked, narrow⟩
    · simp at applied
  | traffic =>
    simp only [Step.apply] at applied
    split at applied
    · next linked =>
      simp only [Option.some.injEq] at applied
      subst applied
      exact ⟨filtered, fun _ => filtered linked, narrow⟩
    · simp at applied
  | deleteLink =>
    simp only [Step.apply, Option.some.injEq] at applied
    subst applied
    exact ⟨fun linked => by simp at linked, tracked, narrow⟩
  | clearFlows =>
    simp only [Step.apply] at applied
    split at applied
    · simp at applied
    · simp only [Option.some.injEq] at applied
      subst applied
      exact ⟨filtered, fun flows => by simp at flows, narrow⟩
  | removeChain =>
    simp only [Step.apply] at applied
    split at applied
    · simp at applied
    · next idle =>
      simp only [Option.some.injEq] at applied
      subst applied
      simp only [Bool.or_eq_true, not_or, Bool.not_eq_true] at idle
      exact ⟨fun linked => by simp [idle.1] at linked, fun flows => by simp [idle.2] at flows,
        fun _ eq => by simp at eq⟩
  | writeSpec rules =>
    simp only [Step.apply] at applied
    split at applied
    · next fits =>
      simp only [Option.some.injEq] at applied
      subst applied
      refine ⟨filtered, tracked, ?_⟩
      intro rules' eq rule mem
      have current : h.chain = some rules' := eq
      refine within_iff.mp fits rule ?_
      rw [current]
      exact mem
    · simp at applied

/-- The invariant holds after any run, and so after every prefix of one: a
crash between any two steps leaves an interface filtered and a chain no wider
than the spec. -/
theorem run_inv : ∀ {steps : List Step} {h h' : Host}, Inv h → run h steps = some h' → Inv h'
  | [], _, _, inv, ran => by
    simp only [run, Option.some.injEq] at ran
    exact ran ▸ inv
  | step :: steps, h, _, inv, ran => by
    simp only [run] at ran
    cases applied : step.apply h with
    | none => simp [applied] at ran
    | some mid =>
      simp only [applied, Option.bind_some] at ran
      exact run_inv (Step.apply_inv inv applied) ran

/-- Bringing a sandbox's network up: rules first, then the interface. -/
def up (rules : List Rule) : List Step :=
  [.install rules, .createLink]

/-- Taking it down: the interface, then its flows, then the chain. -/
def down : List Step :=
  [.deleteLink, .clearFlows, .removeChain]

/-- Widening a running sandbox's rules: disk first, then the filter. -/
def widen (rules : List Rule) : List Step :=
  [.writeSpec rules, .install rules]

/-- Narrowing them: the filter first, then disk. -/
def narrow (rules : List Rule) : List Step :=
  [.install rules, .writeSpec rules]

/-- Bringing the network up from nothing succeeds and installs the spec. -/
theorem up_runs (rules : List Rule) :
    run ⟨none, false, false, rules⟩ (up rules) = some ⟨some rules, true, false, rules⟩ := by
  have fits : within rules rules = true := within_iff.mpr fun _ mem => mem
  simp [run, up, Step.apply, fits]

/-- Taking the network down succeeds from every state and leaves no chain,
interface, or flow. -/
theorem down_clean (h : Host) :
    run h down = some { h with chain := none, link := false, flows := false } := by
  simp [run, down, Step.apply]

/-- Widening succeeds when the new rules include the old spec. -/
theorem widen_runs {h : Host} {rules : List Rule} (inv : Inv h)
    (more : ∀ rule ∈ h.spec, rule ∈ rules) :
    run h (widen rules) = some { h with spec := rules, chain := some rules } := by
  have old : within (h.chain.getD []) rules = true := by
    refine within_iff.mpr fun rule mem => ?_
    cases chain : h.chain with
    | none => simp [chain] at mem
    | some current => exact more rule (inv.narrow current chain rule (by simpa [chain] using mem))
  have fits : within rules rules = true := within_iff.mpr fun _ mem => mem
  simp [run, widen, Step.apply, old, fits]

/-- Narrowing succeeds when the new rules are among the old spec. -/
theorem narrow_runs {h : Host} {rules : List Rule} (fewer : ∀ rule ∈ rules, rule ∈ h.spec) :
    run h (narrow rules) = some { h with chain := some rules, spec := rules } := by
  have fits : within rules h.spec = true := within_iff.mpr fewer
  have same : within rules rules = true := within_iff.mpr fun _ mem => mem
  simp [run, narrow, Step.apply, fits, same]

/-! ## Published ports -/

/-- The host endpoints published, each with the sandbox it belongs to. -/
abbrev Published := List (Endpoint × Nat)

/-- Publishes an endpoint for a sandbox unless a sandbox already has it. -/
def publish (published : Published) (endpoint : Endpoint) (id : Nat) : Option Published :=
  if published.any fun entry => entry.1 == endpoint then none
  else some ((endpoint, id) :: published)

/-- Removes a sandbox's published endpoints. -/
def unpublish (published : Published) (id : Nat) : Published :=
  published.filter fun entry => entry.2 != id

/-- No host endpoint belongs to two sandboxes. -/
def Unique (published : Published) : Prop :=
  ∀ endpoint i j, (endpoint, i) ∈ published → (endpoint, j) ∈ published → i = j

/-- Whether a client may publish an endpoint: an admin anywhere, anyone else
only on loopback and an unprivileged port. -/
def mayPublish (admin : Bool) (endpoint : Endpoint) : Bool :=
  admin || (endpoint.loopback && decide (1024 ≤ endpoint.port))

/-- Publishing keeps host endpoints unique. -/
theorem publish_unique {published published' : Published} {endpoint : Endpoint} {id : Nat}
    (unique : Unique published) (h : publish published endpoint id = some published') :
    Unique published' := by
  unfold publish at h
  split at h
  · simp at h
  · next free =>
    simp only [Option.some.injEq] at h
    subst h
    have absent : ∀ j, (endpoint, j) ∉ published := fun j mem =>
      free (List.any_eq_true.mpr ⟨(endpoint, j), mem, by simp⟩)
    intro e i j first second
    rcases List.mem_cons.mp first with first | first <;>
      rcases List.mem_cons.mp second with second | second
    · rw [Prod.mk.injEq] at first second
      exact first.2.trans second.2.symm
    · rw [Prod.mk.injEq] at first
      exact absurd (first.1 ▸ second) (absent j)
    · rw [Prod.mk.injEq] at second
      exact absurd (second.1 ▸ first) (absent i)
    · exact unique e i j first second

/-- Removing a sandbox's endpoints keeps the rest unique and frees them. -/
theorem unpublish_unique {published : Published} (unique : Unique published) (id : Nat) :
    Unique (unpublish published id) ∧ ∀ endpoint, (endpoint, id) ∉ unpublish published id := by
  constructor
  · intro e i j first second
    exact unique e i j (List.mem_filter.mp first).1 (List.mem_filter.mp second).1
  · intro endpoint mem
    have := (List.mem_filter.mp mem).2
    simp at this

/-- A client who is not an admin publishes only on loopback and only on an
unprivileged port. -/
theorem mayPublish_plain {endpoint : Endpoint} (h : mayPublish false endpoint = true) :
    endpoint.loopback = true ∧ 1024 ≤ endpoint.port := by
  simpa [mayPublish] using h

/-! ## Multi-step reachability, crash recovery, and necessity of step order -/

/-- One guarded network transition. -/
def StepRel (h h' : Host) : Prop :=
  ∃ s : Step, s.apply h = some h'

/-- Every network host state reachable from an invariant state keeps `Inv`. -/
theorem star_inv {h h' : Host} (reach : Star StepRel h h') (inv : Inv h) : Inv h' :=
  Star.invariant (fun _ _ i ⟨_, applied⟩ => Step.apply_inv i applied) reach inv

/-- Crash recovery by teardown: from any intermediate state, running `down`
leaves a clean state with no chain, no link, and no tracked flows, preserving
`Inv`. -/
theorem recover_down_from_any (h : Host) :
    ∃ h', run h down = some h' ∧ Inv h' ∧ h'.chain = none ∧ h'.link = false ∧ h'.flows = false :=
  ⟨{ h with chain := none, link := false, flows := false }, down_clean h,
    ⟨fun l => by simp at l, fun f => by simp at f, fun _ eq => by simp at eq⟩, rfl, rfl, rfl⟩

/-- Crash recovery by reconciliation: from any invariant state (including one
left by an interrupted `up`, `widen`, or `narrow`), reinstalling `h.spec`
succeeds and restores `chain = some h.spec` while preserving `Inv`. -/
theorem recover_reconcile {h : Host} (inv : Inv h) :
    ∃ h', Step.apply h (.install h.spec) = some h' ∧ Inv h' ∧ h'.chain = some h.spec := by
  have fits : within h.spec h.spec = true := within_iff.mpr fun _ mem => mem
  have applied : Step.apply h (.install h.spec) = some { h with chain := some h.spec } := by
    simp [Step.apply, fits]
  exact ⟨{ h with chain := some h.spec }, applied, Step.apply_inv inv applied, rfl⟩

/-- Creating a sandbox's interface before its chain is installed is refused and
would break `Inv.filtered`. -/
theorem createLink_before_install_unsafe :
    let h : Host := ⟨none, false, false, []⟩
    Inv h ∧ Step.apply h .createLink = none ∧ ¬ Inv { h with link := true } := by
  refine ⟨⟨fun l => by simp at l, fun f => by simp at f, fun _ eq => by simp at eq⟩, rfl, ?_⟩
  intro bad
  have := bad.filtered rfl
  simp at this

/-- Removing a sandbox's chain before clearing its conntrack flows is refused
and would break `Inv.tracked` (allowing a later sandbox at the same address to
inherit open flows). -/
theorem removeChain_before_clearFlows_unsafe :
    let h : Host := ⟨some [], false, true, []⟩
    Inv h ∧ Step.apply h .removeChain = none ∧ ¬ Inv { h with chain := none } := by
  refine ⟨⟨fun l => by simp at l, fun _ => rfl, fun _ eq _ mem => by
    simp only [Option.some.injEq] at eq; subst eq; simp at mem⟩, rfl, ?_⟩
  intro bad
  have := bad.tracked rfl
  simp at this

/-- Widening the filter before writing the wider spec to disk is refused and
would break `Inv.narrow` (allowing traffic the spec on disk forbids). -/
theorem widen_filter_before_disk_unsafe :
    let r : Rule := ⟨.external 1, some 443⟩
    let h : Host := ⟨some [], true, false, []⟩
    Inv h ∧ Step.apply h (.install [r]) = none ∧ ¬ Inv { h with chain := some [r] } := by
  refine ⟨⟨fun _ => rfl, fun f => by simp at f, fun _ eq _ mem => by
    simp only [Option.some.injEq] at eq; subst eq; simp at mem⟩, ?_, ?_⟩
  · simp [Step.apply, within]
  · intro bad
    have := bad.narrow [⟨.external 1, some 443⟩] rfl ⟨.external 1, some 443⟩ (by simp)
    simp at this

/-- Narrowing the spec on disk before narrowing the filter is refused and
would break `Inv.narrow` (leaving the chain wider than the spec on disk). -/
theorem narrow_disk_before_filter_unsafe :
    let r : Rule := ⟨.external 1, some 443⟩
    let h : Host := ⟨some [r], true, false, [r]⟩
    Inv h ∧ Step.apply h (.writeSpec []) = none ∧ ¬ Inv { h with spec := [] } := by
  refine ⟨⟨fun _ => rfl, fun f => by simp at f, fun _ eq rule mem => by
    simp only [Option.some.injEq] at eq; subst eq; exact mem⟩, ?_, ?_⟩
  · simp [Step.apply, within]
  · intro bad
    have := bad.narrow [⟨.external 1, some 443⟩] rfl ⟨.external 1, some 443⟩ (by simp)
    simp at this

end Sandbox.Net
