import Sandbox.Spec
import Sandbox.Layout

/-!
# The firewall

`aos-sbx-net` owns one nftables table, `inet aos_sbx`, and is the only
writer. It holds a fixed part (`static`), written identically in every
transaction, and two chains per sandbox: `e_ID` for packets the kernel would
forward, and `h_ID` for packets addressed to the host. Two verdict maps keyed
by interface name select a sandbox's chains, so a sandbox interface with no
map entry is dropped.

This module gives the chains three ways, which must agree:

* as rules with a meaning (`Rule`, `eval`), which the theorems are about;
* as nftables text (`Rule.print`, `install`, `remove`), which the helper
  feeds to `nft -f -`; and
* as built from a spec (`egress`, `hostIn`).

That nftables gives the printed text the meaning `Cond.holds` gives the rule
is an assumption; a VM test sends one packet per condition.

The theorems are about a packet that starts a flow; replies ride the
connection-tracking rule and never start one. For such a packet, whatever the
spec:

* it passes only with the sandbox's own source address (`pass_source`);
* it reaches the host only at the DNS stub, and only with `dns` set
  (`pass_host`);
* it reaches another sandbox only through a rule naming that sandbox, and
  only at the address of a live sandbox of the same owner (`pass_sandbox`).
  A range rule never reaches a sandbox, even one whose address the range
  contains, because the catch-all drop for sandbox interfaces comes first;
* it reaches anything else only through a range or `internet` rule that
  contains its destination (`pass_external`).

The host firewall must separately accept traffic from `sbx*` interfaces in
its own forward and input chains; a drop in either table is final.
-/

namespace Sandbox.Firewall

open Text Addr Spec Layout

/-! ## Packets and rules -/

/-- Where the kernel sends a packet that arrived from a sandbox. -/
inductive Route where
  /-- To a host address: the input hook. -/
  | host
  /-- Out of another sandbox's interface: the forward hook. -/
  | sandbox (id : Nat)
  /-- Out of any other interface: the forward hook. -/
  | external
  deriving Repr, DecidableEq

/-- A packet's transport. -/
inductive Transport where
  | tcp
  | udp
  | other
  deriving Repr, DecidableEq

/-- A packet from a sandbox, as the filter sees it. -/
structure Packet where
  source : Nat
  dest : Nat
  transport : Transport
  /-- The destination port; meaningful for TCP and UDP. -/
  port : Nat
  route : Route
  /-- Whether the packet belongs to a flow connection tracking already
  knows. -/
  established : Bool

/-- One match of a rule. -/
inductive Cond where
  /-- `ip saddr != A` -/
  | sourceNot (address : Nat)
  /-- `ct state established,related` -/
  | established
  /-- `oifname "sbxID"` -/
  | toSandbox (id : Nat)
  /-- `oifname "sbx*"` -/
  | toAnySandbox
  /-- `ip daddr A` -/
  | destIs (address : Nat)
  /-- `ip daddr A/N` -/
  | destIn (range : Cidr)
  /-- `ip daddr != @reserved` -/
  | destInternet
  /-- `meta l4proto tcp` or `udp` -/
  | proto (proto : Proto)
  /-- `meta l4proto { tcp, udp }` -/
  | anyTransport
  /-- `th dport N` -/
  | port (port : Nat)
  deriving Repr, DecidableEq

inductive Verdict where
  | accept
  | drop
  deriving Repr, DecidableEq

/-- One rule: every match must hold. -/
structure Rule where
  conds : List Cond
  verdict : Verdict
  deriving Repr, DecidableEq

/-- Whether a match holds for a packet. -/
def Cond.holds (packet : Packet) : Cond → Bool
  | .sourceNot address => packet.source != address
  | .established => packet.established
  | .toSandbox id => packet.route == .sandbox id
  | .toAnySandbox =>
    match packet.route with
    | .sandbox _ => true
    | _ => false
  | .destIs address => packet.dest == address
  | .destIn range => range.contains packet.dest
  | .destInternet => internet packet.dest
  | .proto .tcp => packet.transport == .tcp
  | .proto .udp => packet.transport == .udp
  | .anyTransport => packet.transport != .other
  | .port number => packet.transport != .other && packet.port == number

/-- Whether a rule matches a packet. -/
def Rule.applies (packet : Packet) (rule : Rule) : Bool :=
  rule.conds.all (Cond.holds packet)

/-- A chain's verdict: the first matching rule's, and drop when none does.
Every sandbox chain is reached by a jump that is followed by a drop. -/
def eval (packet : Packet) : List Rule → Verdict
  | [] => .drop
  | rule :: rules => if rule.applies packet then rule.verdict else eval packet rules

/-! ## From a spec to chains -/

/-- The transport matches of an allow rule. -/
def transportConds (allow : Allow) : List Cond :=
  match allow.proto, allow.port with
  | none, none => []
  | none, some port => [.anyTransport, .port port]
  | some proto, none => [.proto proto]
  | some proto, some port => [.proto proto, .port port]

/-- The rule for an allow entry that names a sandbox. `peers` gives the
address of each live sandbox with this sandbox's owner; an entry naming any
other sandbox yields no rule. -/
def peerRule (peers : Nat → Option Nat) (allow : Allow) : Option Rule :=
  match allow.target with
  | .sandbox id =>
    (peers id).map fun address =>
      ⟨[.toSandbox id, .destIs address] ++ transportConds allow, .accept⟩
  | _ => none

/-- The rule for an allow entry that names a range or the internet. -/
def rangeRule (allow : Allow) : Option Rule :=
  match allow.target with
  | .cidr range => some ⟨.destIn range :: transportConds allow, .accept⟩
  | .internet => some ⟨.destInternet :: transportConds allow, .accept⟩
  | .sandbox _ => none

/-- A sandbox's forward chain, `e_ID`. -/
def egress (address : Nat) (peers : Nat → Option Nat) (network : Network) : List Rule :=
  ⟨[.sourceNot address], .drop⟩ :: ⟨[.established], .accept⟩ ::
    (network.allow.filterMap (peerRule peers) ++
      ⟨[.toAnySandbox], .drop⟩ :: network.allow.filterMap rangeRule)

/-- A sandbox's host chain, `h_ID`. -/
def hostIn (address gateway : Nat) (network : Network) : List Rule :=
  ⟨[.sourceNot address], .drop⟩ ::
    if network.dns then [⟨[.destIs gateway, .anyTransport, .port 53], .accept⟩] else []

/-- The filter's verdict on a packet from a sandbox. -/
def verdict (address gateway : Nat) (peers : Nat → Option Nat) (network : Network)
    (packet : Packet) : Verdict :=
  match packet.route with
  | .host => eval packet (hostIn address gateway network)
  | _ => eval packet (egress address peers network)

/-! ## What passes -/

theorem eval_accept {packet : Packet} {rules : List Rule} (pass : eval packet rules = .accept) :
    ∃ rule ∈ rules, rule.applies packet = true ∧ rule.verdict = .accept := by
  induction rules with
  | nil => simp [eval] at pass
  | cons rule rules ih =>
    simp only [eval] at pass
    split at pass
    · next applies => exact ⟨rule, List.mem_cons_self, applies, pass⟩
    · obtain ⟨found, mem, applies, accepts⟩ := ih pass
      exact ⟨found, List.mem_cons_of_mem _ mem, applies, accepts⟩

theorem eval_append {packet : Packet} {first rest : List Rule}
    (pass : eval packet (first ++ rest) = .accept) :
    (∃ rule ∈ first, rule.applies packet = true ∧ rule.verdict = .accept) ∨
      ((∀ rule ∈ first, rule.applies packet = false) ∧ eval packet rest = .accept) := by
  induction first with
  | nil => exact .inr ⟨by simp, pass⟩
  | cons rule rules ih =>
    simp only [List.cons_append, eval] at pass
    split at pass
    · next applies => exact .inl ⟨rule, List.mem_cons_self, applies, pass⟩
    · next skipped =>
      rcases ih pass with ⟨found, mem, applies, accepts⟩ | ⟨none, later⟩
      · exact .inl ⟨found, List.mem_cons_of_mem _ mem, applies, accepts⟩
      · refine .inr ⟨?_, later⟩
        intro candidate mem
        rcases List.mem_cons.mp mem with rfl | mem
        · simpa using skipped
        · exact none candidate mem

/-- Whether an allow entry's transport part admits a packet. -/
def admits (allow : Allow) (packet : Packet) : Bool :=
  (transportConds allow).all (Cond.holds packet)

variable {address gateway : Nat} {peers : Nat → Option Nat} {network : Network} {packet : Packet}

/-- What the forward chain passes, for a packet that starts a flow. -/
theorem egress_pass (fresh : packet.established = false)
    (pass : eval packet (egress address peers network) = .accept) :
    packet.source = address ∧
      ((∃ allow ∈ network.allow, ∃ id, allow.target = .sandbox id ∧ packet.route = .sandbox id ∧
          peers id = some packet.dest ∧ admits allow packet = true) ∨
        ((∀ id, packet.route ≠ .sandbox id) ∧ ∃ allow ∈ network.allow,
          admits allow packet = true ∧
            ((∃ range, allow.target = .cidr range ∧ range.contains packet.dest = true) ∨
              (allow.target = .internet ∧ internet packet.dest = true)))) := by
  simp only [egress, eval, Rule.applies, List.all_cons, List.all_nil, Bool.and_true, Cond.holds,
    fresh] at pass
  split at pass
  · simp at pass
  · next own =>
    refine ⟨by simpa using own, ?_⟩
    simp only [Bool.false_eq_true, ite_false] at pass
    rcases eval_append pass with ⟨rule, mem, applies, _⟩ | ⟨_, later⟩
    · left
      obtain ⟨allow, inSpec, made⟩ := List.mem_filterMap.mp mem
      refine ⟨allow, inSpec, ?_⟩
      unfold peerRule at made
      split at made
      · next id isSandbox =>
        cases found : peers id with
        | none => simp [found] at made
        | some peer =>
          simp only [found, Option.map_some, Option.some.injEq] at made
          subst made
          simp only [Rule.applies, List.cons_append, List.nil_append, List.all_cons, Cond.holds,
            Bool.and_eq_true, beq_iff_eq] at applies
          exact ⟨id, isSandbox, applies.1, by rw [applies.2.1]; exact found, applies.2.2⟩
      · simp at made
    · right
      simp only [eval, Rule.applies, List.all_cons, List.all_nil, Bool.and_true, Cond.holds] at later
      split at later
      · simp at later
      · next notSandbox =>
        constructor
        · intro id isSandbox
          simp [isSandbox] at notSandbox
        · obtain ⟨rule, mem, applies, _⟩ := eval_accept later
          obtain ⟨allow, inSpec, made⟩ := List.mem_filterMap.mp mem
          refine ⟨allow, inSpec, ?_⟩
          unfold rangeRule at made
          split at made
          · next range isRange =>
            simp only [Option.some.injEq] at made
            subst made
            simp only [Rule.applies, List.all_cons, Cond.holds, Bool.and_eq_true] at applies
            exact ⟨applies.2, .inl ⟨range, isRange, applies.1⟩⟩
          · next isInternet =>
            simp only [Option.some.injEq] at made
            subst made
            simp only [Rule.applies, List.all_cons, Cond.holds, Bool.and_eq_true] at applies
            exact ⟨applies.2, .inr ⟨isInternet, applies.1⟩⟩
          · simp at made

/-- What the host chain passes: a DNS query to the stub, and only with `dns`
set. -/
theorem hostIn_pass (pass : eval packet (hostIn address gateway network) = .accept) :
    packet.source = address ∧ network.dns = true ∧ packet.dest = gateway ∧ packet.port = 53 ∧
      packet.transport ≠ .other := by
  simp only [hostIn, eval, Rule.applies, List.all_cons, List.all_nil, Bool.and_true,
    Cond.holds] at pass
  split at pass
  · simp at pass
  · next own =>
    cases dns : network.dns with
    | false => simp [dns, eval] at pass
    | true =>
      simp only [dns, ite_true, eval, Rule.applies, List.all_cons, List.all_nil, Bool.and_true,
        Cond.holds] at pass
      split at pass
      · next query =>
        simp only [Bool.and_eq_true, beq_iff_eq, bne_iff_ne, ne_eq] at query
        exact ⟨by simpa using own, rfl, query.1, query.2.2.2, query.2.1⟩
      · simp at pass

/-- A passed packet carries the sandbox's own address. -/
theorem pass_source (fresh : packet.established = false)
    (pass : verdict address gateway peers network packet = .accept) : packet.source = address := by
  unfold verdict at pass
  split at pass
  · exact (hostIn_pass pass).1
  · exact (egress_pass fresh pass).1

/-- A sandbox reaches the host only at the DNS stub, with `dns` set. -/
theorem pass_host (toHost : packet.route = .host)
    (pass : verdict address gateway peers network packet = .accept) :
    network.dns = true ∧ packet.dest = gateway ∧ packet.port = 53 := by
  simp only [verdict, toHost] at pass
  obtain ⟨_, dns, dest, port, _⟩ := hostIn_pass pass
  exact ⟨dns, dest, port⟩

/-- A sandbox reaches another only through a rule naming it, and only at the
address of a live sandbox with the same owner. -/
theorem pass_sandbox {id : Nat} (fresh : packet.established = false)
    (toSandbox : packet.route = .sandbox id)
    (pass : verdict address gateway peers network packet = .accept) :
    peers id = some packet.dest ∧
      ∃ allow ∈ network.allow, allow.target = .sandbox id ∧ admits allow packet = true := by
  simp only [verdict, toSandbox] at pass
  rcases (egress_pass fresh pass).2 with ⟨allow, inSpec, target, isTarget, route, peer, admits⟩ |
    ⟨never, _⟩
  · have same : target = id := by
      rw [toSandbox] at route
      exact (Route.sandbox.inj route).symm
    subst same
    exact ⟨peer, allow, inSpec, isTarget, admits⟩
  · exact absurd toSandbox (never id)

/-- A sandbox reaches an outside address only through a range or `internet`
rule containing it. -/
theorem pass_external (fresh : packet.established = false) (outside : packet.route = .external)
    (pass : verdict address gateway peers network packet = .accept) :
    ∃ allow ∈ network.allow, admits allow packet = true ∧
      ((∃ range, allow.target = .cidr range ∧ range.contains packet.dest = true) ∨
        (allow.target = .internet ∧ internet packet.dest = true)) := by
  simp only [verdict, outside] at pass
  rcases (egress_pass fresh pass).2 with ⟨_, _, id, _, route, _⟩ | ⟨_, found⟩
  · rw [outside] at route
    cases route
  · exact found

/-- With no rules and no DNS, a sandbox starts no flow at all. -/
theorem default_deny (fresh : packet.established = false) (noRules : network.allow = [])
    (noDns : network.dns = false) :
    verdict address gateway peers network packet = .drop := by
  cases pass : verdict address gateway peers network packet with
  | drop => rfl
  | accept =>
    cases route : packet.route with
    | host => simp [(pass_host route pass).1] at noDns
    | external =>
      obtain ⟨_, inSpec, _⟩ := pass_external fresh route pass
      simp [noRules] at inSpec
    | sandbox id =>
      obtain ⟨_, _, inSpec, _⟩ := pass_sandbox fresh route pass
      simp [noRules] at inSpec

/-! ## nftables text -/

def Cond.print : Cond → Text
  | .sourceNot address => t!"ip saddr != " ++ dotted address
  | .established => t!"ct state established,related"
  | .toSandbox id => t!"oifname \"" ++ interface id ++ t!"\""
  | .toAnySandbox => t!"oifname \"sbx*\""
  | .destIs address => t!"ip daddr " ++ dotted address
  | .destIn range => t!"ip daddr " ++ range.print
  | .destInternet => t!"ip daddr != @reserved"
  | .proto .tcp => t!"meta l4proto tcp"
  | .proto .udp => t!"meta l4proto udp"
  | .anyTransport => t!"meta l4proto { tcp, udp }"
  | .port number => t!"th dport " ++ decimal number

def Verdict.print : Verdict → Text
  | .accept => t!"accept"
  | .drop => t!"drop"

/-- A rule as the text after `add rule inet aos_sbx CHAIN`. -/
def Rule.print (rule : Rule) : Text :=
  join t!" " (rule.conds.map Cond.print ++ [rule.verdict.print])

/-- The table's name, with its family. -/
def table : Text := t!"inet aos_sbx"

/-- A sandbox's forward chain name. -/
def egressChain (id : Nat) : Text := t!"e_" ++ decimal id

/-- A sandbox's host chain name. -/
def hostChain (id : Nat) : Text := t!"h_" ++ decimal id

/-- The fixed part of the table, one command per line. `subnet` is the range
sandbox addresses come from. Every transaction begins with these lines, so
the table is correct whatever state it was in, including absent. IPv6 from a
sandbox is dropped: sandboxes have no IPv6 address. -/
def static (subnet : Cidr) : List Text :=
  [t!"add table " ++ table,
   t!"add set " ++ table ++ t!" reserved { type ipv4_addr; flags interval; }",
   t!"flush set " ++ table ++ t!" reserved",
   t!"add element " ++ table ++ t!" reserved { " ++
     join t!", " (reserved.map Cidr.print) ++ t!" }",
   t!"add map " ++ table ++ t!" egress { type ifname : verdict; }",
   t!"add map " ++ table ++ t!" hostin { type ifname : verdict; }",
   t!"add chain " ++ table ++ t!" forward { type filter hook forward priority filter; }",
   t!"add chain " ++ table ++ t!" input { type filter hook input priority filter; }",
   t!"add chain " ++ table ++ t!" output { type filter hook output priority filter; }",
   t!"add chain " ++ table ++ t!" post { type nat hook postrouting priority srcnat; }",
   t!"add chain " ++ table ++ t!" from_sbx",
   t!"add chain " ++ table ++ t!" to_sbx",
   t!"add chain " ++ table ++ t!" host_in",
   t!"flush chain " ++ table ++ t!" forward",
   t!"flush chain " ++ table ++ t!" input",
   t!"flush chain " ++ table ++ t!" output",
   t!"flush chain " ++ table ++ t!" post",
   t!"flush chain " ++ table ++ t!" from_sbx",
   t!"flush chain " ++ table ++ t!" to_sbx",
   t!"flush chain " ++ table ++ t!" host_in",
   t!"add rule " ++ table ++ t!" forward iifname \"sbx*\" jump from_sbx",
   t!"add rule " ++ table ++ t!" forward oifname \"sbx*\" jump to_sbx",
   t!"add rule " ++ table ++ t!" input iifname \"sbx*\" jump host_in",
   t!"add rule " ++ table ++ t!" output oifname \"sbx*\" jump to_sbx",
   t!"add rule " ++ table ++ t!" from_sbx meta nfproto ipv6 drop",
   t!"add rule " ++ table ++ t!" from_sbx iifname vmap @egress",
   t!"add rule " ++ table ++ t!" from_sbx drop",
   t!"add rule " ++ table ++ t!" to_sbx ct state established,related accept",
   t!"add rule " ++ table ++ t!" to_sbx drop",
   t!"add rule " ++ table ++ t!" host_in meta nfproto ipv6 drop",
   t!"add rule " ++ table ++ t!" host_in iifname vmap @hostin",
   t!"add rule " ++ table ++ t!" host_in drop",
   t!"add rule " ++ table ++ t!" post ip saddr " ++ subnet.print ++
     t!" oifname != \"sbx*\" masquerade"]

/-- The commands that create or replace one chain. -/
def chainLines (name : Text) (rules : List Rule) : List Text :=
  [t!"add chain " ++ table ++ t!" " ++ name, t!"flush chain " ++ table ++ t!" " ++ name] ++
    rules.map fun rule => t!"add rule " ++ table ++ t!" " ++ name ++ t!" " ++ rule.print

/-- A verdict-map element for a sandbox's interface. -/
def element (map : Text) (id : Nat) (chain : Text) : Text :=
  table ++ t!" " ++ map ++ t!" { \"" ++ interface id ++ t!"\" : jump " ++ chain ++ t!" }"

/-- The transaction that installs or replaces a sandbox's chains. It succeeds
from every prior state. -/
def install (subnet : Cidr) (id : Nat) (forward host : List Rule) : List Text :=
  static subnet ++ chainLines (egressChain id) forward ++ chainLines (hostChain id) host ++
    [t!"add element " ++ element t!"egress" id (egressChain id),
     t!"add element " ++ element t!"hostin" id (hostChain id)]

/-- The transaction that removes a sandbox's chains. It also succeeds from
every prior state: each object is created before it is deleted. -/
def remove (subnet : Cidr) (id : Nat) : List Text :=
  static subnet ++ chainLines (egressChain id) [] ++ chainLines (hostChain id) [] ++
    [t!"add element " ++ element t!"egress" id (egressChain id),
     t!"add element " ++ element t!"hostin" id (hostChain id),
     t!"delete element " ++ element t!"egress" id (egressChain id),
     t!"delete element " ++ element t!"hostin" id (hostChain id),
     t!"delete chain " ++ table ++ t!" " ++ egressChain id,
     t!"delete chain " ++ table ++ t!" " ++ hostChain id]

example : (Rule.print ⟨[.toSandbox 7, .destIs 167772164, .proto .tcp, .port 5432], .accept⟩) =
    t!"oifname \"sbx7\" ip daddr 10.0.0.4 meta l4proto tcp th dport 5432 accept" := rfl

end Sandbox.Firewall
