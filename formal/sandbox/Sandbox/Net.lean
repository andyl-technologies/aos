/-!
# Network policy

Each sandbox has its own network namespace joined to the host by one virtual
interface. The host filters what arrives on that interface before routing it.
A sandbox's spec lists the destinations it may reach; everything else is
dropped, including the host itself and every other sandbox.

The design decisions the theorems depend on are:

* The filter identifies the sender by the interface a packet arrived on, which
  the kernel reports, never by the packet's source address, which the sandbox
  chooses. A packet whose source address is not the sender's own is dropped
  (`verdict_source`), so one sandbox cannot send as another.
* The default is to drop (`verdict_default`), and a packet passes only if one
  of the sender's own rules matches it (`verdict_rule`). Another sandbox's
  rules never matter (`verdict_frame`).

Replies to connections a sandbox opened are accepted by the host's connection
tracking, which is outside this model.
-/

namespace Sandbox.Net

/-- Where a packet is going. -/
inductive Dest where
  /-- An address of the host itself. -/
  | host
  /-- Another sandbox, by slot. -/
  | sandbox (slot : Nat)
  /-- An address beyond the host. -/
  | external (address : Nat)
  deriving Repr, DecidableEq

/-- A packet leaving a sandbox, as the host's filter sees it. -/
structure Packet where
  /-- The slot of the sandbox whose interface the packet arrived on. -/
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

/-- The host's filter. `address` gives each slot's assigned address and
`rules` each slot's allowed destinations. -/
structure Filter where
  address : Nat → Nat
  rules : Nat → List Rule

/-- Whether the filter passes a packet. -/
def verdict (filter : Filter) (packet : Packet) : Bool :=
  packet.source == filter.address packet.sender &&
    (filter.rules packet.sender).any fun rule => rule.allows packet

/-- A sandbox with no rules reaches nothing. -/
theorem verdict_default {filter : Filter} {packet : Packet}
    (empty : filter.rules packet.sender = []) : verdict filter packet = false := by
  simp [verdict, empty]

/-- A passed packet carries its sender's own address. -/
theorem verdict_source {filter : Filter} {packet : Packet} (passed : verdict filter packet = true) :
    packet.source = filter.address packet.sender := by
  simp only [verdict, Bool.and_eq_true, beq_iff_eq] at passed
  exact passed.1

/-- A passed packet matches one of its sender's own rules. -/
theorem verdict_rule {filter : Filter} {packet : Packet} (passed : verdict filter packet = true) :
    ∃ rule ∈ filter.rules packet.sender, rule.dest = packet.dest ∧
      (rule.port = none ∨ rule.port = some packet.port) := by
  simp only [verdict, Bool.and_eq_true, List.any_eq_true] at passed
  obtain ⟨_, rule, mem, allows⟩ := passed
  simp only [Rule.allows, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq,
    Option.isNone_iff_eq_none] at allows
  exact ⟨rule, mem, allows⟩

/-- Changing another sandbox's rules or address changes no verdict. -/
theorem verdict_frame {filter filter' : Filter} {packet : Packet}
    (address : filter'.address packet.sender = filter.address packet.sender)
    (rules : filter'.rules packet.sender = filter.rules packet.sender) :
    verdict filter' packet = verdict filter packet := by
  simp [verdict, address, rules]

end Sandbox.Net
