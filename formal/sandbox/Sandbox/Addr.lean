import Sandbox.Text

/-!
# Addresses

Sandboxes use IPv4 only. A sandbox has no IPv6 address, and the filter drops
every IPv6 packet from a sandbox interface (`Firewall`).

An address is a number below `2 ^ 32`; a range is a base address and a prefix
length. `Cidr.contains` is the meaning of a range everywhere in the model:
the firewall rule printed for a range must match exactly the addresses it
contains.

`internet` is what the spec keyword of that name means: every address outside
`reserved`. A spec that wants a private, link-local, or metadata address must
name its range.
-/

namespace Sandbox.Addr

open Text

/-- The number of IPv4 addresses. -/
def space : Nat := 4294967296

/-- An address range in prefix notation. -/
structure Cidr where
  base : Nat
  bits : Nat
  deriving Repr, DecidableEq

/-- The size of the blocks a prefix length divides the address space into. -/
def block (bits : Nat) : Nat :=
  2 ^ (32 - bits)

/-- Whether a range is well formed: its base is the first address of its
block. -/
def Cidr.valid (c : Cidr) : Bool :=
  decide (c.bits ≤ 32) && decide (c.base < space) && decide (c.base % block c.bits = 0)

/-- Whether a range contains an address. -/
def Cidr.contains (c : Cidr) (address : Nat) : Bool :=
  address / block c.bits == c.base / block c.bits

/-- A range of prefix length 32 contains exactly its base. -/
theorem Cidr.contains_host {c : Cidr} (host : c.bits = 32) (address : Nat) :
    c.contains address = (address == c.base) := by
  simp [Cidr.contains, block, host]

/-- The range of prefix length 0 contains every address. -/
theorem Cidr.contains_all {c : Cidr} (all : c.bits = 0) (valid : c.valid = true) {address : Nat}
    (inSpace : address < space) : c.contains address = true := by
  simp only [Cidr.valid, Bool.and_eq_true, decide_eq_true_eq] at valid
  have small : c.base / 4294967296 = 0 := Nat.div_eq_of_lt valid.1.2
  have small' : address / 4294967296 = 0 := Nat.div_eq_of_lt inSpace
  simp [Cidr.contains, block, all, small, small']

/-- Whether one range lies inside another. -/
def Cidr.within (inner outer : Cidr) : Bool :=
  decide (outer.bits ≤ inner.bits) && decide (inner.bits ≤ 32) && outer.contains inner.base

/-- A range inside another contains none of what the other does not. -/
theorem Cidr.within_contains {inner outer : Cidr} (inside : inner.within outer = true)
    {address : Nat} (has : inner.contains address = true) : outer.contains address = true := by
  simp only [Cidr.within, Bool.and_eq_true, decide_eq_true_eq, Cidr.contains, beq_iff_eq,
    block] at inside has ⊢
  obtain ⟨⟨wider, bounded⟩, base⟩ := inside
  have split : 32 - outer.bits = (32 - inner.bits) + (inner.bits - outer.bits) := by omega
  have coarser : ∀ n, n / 2 ^ (32 - outer.bits) =
      n / 2 ^ (32 - inner.bits) / 2 ^ (inner.bits - outer.bits) := by
    intro n
    rw [split, Nat.pow_add, Nat.div_div_eq_div_mul]
  rw [coarser address, has, ← coarser]
  exact base

/-- The ranges the keyword `internet` never covers: this network, private
use, shared address space, loopback, link local (which holds cloud metadata
services), multicast, and reserved. -/
def reserved : List Cidr :=
  [⟨0, 8⟩,                 -- 0.0.0.0/8
   ⟨167772160, 8⟩,         -- 10.0.0.0/8
   ⟨1681915904, 10⟩,       -- 100.64.0.0/10
   ⟨2130706432, 8⟩,        -- 127.0.0.0/8
   ⟨2851995648, 16⟩,       -- 169.254.0.0/16
   ⟨2886729728, 12⟩,       -- 172.16.0.0/12
   ⟨3232235520, 16⟩,       -- 192.168.0.0/16
   ⟨3758096384, 4⟩,        -- 224.0.0.0/4
   ⟨4026531840, 4⟩]        -- 240.0.0.0/4

/-- Whether an address is on the internet. -/
def internet (address : Nat) : Bool :=
  !reserved.any fun range => range.contains address

/-- The loopback range. -/
def loopback : Cidr := ⟨2130706432, 8⟩

/-- An address in dotted-quad notation. -/
def dotted (address : Nat) : Text :=
  join t!"." [decimal (address / 16777216 % 256), decimal (address / 65536 % 256),
    decimal (address / 256 % 256), decimal (address % 256)]

/-- A range in prefix notation. -/
def Cidr.print (c : Cidr) : Text :=
  dotted c.base ++ t!"/" ++ decimal c.bits

/-- Reads a dotted quad: four numbers of at most 255. -/
def dotted? (text : Text) : Option Nat :=
  match (splitOn '.' text).map number? with
  | [some a, some b, some c, some d] =>
    if a ≤ 255 ∧ b ≤ 255 ∧ c ≤ 255 ∧ d ≤ 255 then some (a * 16777216 + b * 65536 + c * 256 + d)
    else none
  | _ => none

/-- Reads a range. A bare address is a range of prefix length 32. A range
whose base is not the first address of its block is rejected, not rounded. -/
def Cidr.parse? (text : Text) : Option Cidr :=
  let range : Option Cidr :=
    match splitOn '/' text with
    | [address] => (dotted? address).map fun base => ⟨base, 32⟩
    | [address, bits] =>
      match dotted? address, number? bits with
      | some base, some bits => some ⟨base, bits⟩
      | _, _ => none
    | _ => none
  range.filter Cidr.valid

example : reserved.all Cidr.valid = true := by decide
example : dotted 167772162 = t!"10.0.0.2" := by decide
example : Cidr.parse? t!"198.51.100.0/24" = some ⟨3325256704, 24⟩ := by decide
example : Cidr.parse? t!"198.51.100.7/24" = none := by decide
example : Cidr.parse? t!"10.0.0.2" = some ⟨167772162, 32⟩ := by decide
example : Cidr.parse? t!"10.0.0.256" = none := by decide
example : (Cidr.print ⟨3325256704, 24⟩) = t!"198.51.100.0/24" := by decide
example : internet 167772162 = false := by decide
example : internet 2852039166 = false := by decide   -- 169.254.169.254
example : internet 134744072 = true := by decide     -- 8.8.8.8

end Sandbox.Addr
