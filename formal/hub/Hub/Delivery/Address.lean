import Hub.Base

/-!
# Global and non-global literal addresses

Two decisions need to know whether a literal IP address is globally
routable. An endpoint in the public realm must not be a private address,
because the same private address names different machines in different
networks. An outbound request of the Hub must not target a private address,
because that is how a caller-supplied URL reaches a metadata service or an
internal listener (server-side request forgery). This module is the one
table both use.

## Design

* **A closed list of non-global ranges, and nothing else is trusted to be
  global by omission of a rule for IPv6.** IPv4 is global unless it lies in
  a listed special-purpose range. IPv6 is global only inside `2000::/3` and
  outside the listed special-purpose ranges within it.
* **An IPv4 address has one classification however it is written.** An
  IPv4-mapped (`::ffff:a.b.c.d`) or IPv4-compatible (`::a.b.c.d`) IPv6
  address is classified by its embedded IPv4 address (`mapped_follows_v4`),
  so wrapping a private IPv4 address in IPv6 does not make it global.
* **Malformed is non-global.** An address that does not have exactly four
  octets below 256, or eight groups below 65536, is not global.

The IPv4 ranges: `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`,
`172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.168/16`, `198.18/15`,
`198.51.100/24`, `203.0.113/24`, and `224/3` (multicast, reserved, and
broadcast). The IPv6 ranges inside `2000::/3`: `2001::/32`, `2001:2::/48`,
`2001:10::/28`, `2001:20::/28`, `2001:db8::/32`, and `2002::/16`.

## Theorems

* `globalV4_spec`: a global IPv4 address is in none of the loopback,
  private, link-local, shared, unspecified, or multicast and reserved
  ranges.
* `globalV6_spec`: a global IPv6 address that does not embed IPv4 lies in
  `2000::/3`, so it is not loopback, unspecified, unique-local, link-local,
  or multicast.
* `mapped_follows_v4`: an IPv4-mapped address is global exactly when its
  IPv4 address is.
* `address_examples`: representative global and non-global addresses.
-/

namespace Hub.Delivery

/-- Whether four octets are a globally routable IPv4 address. -/
def isGlobalV4 : List Nat → Bool
  | [a, b, c, d] =>
    decide (a < 256) && decide (b < 256) && decide (c < 256) && decide (d < 256)
      && !(a == 0 || a == 10 || a == 127 || (a == 100 && decide (64 ≤ b) && decide (b ≤ 127))
        || (a == 169 && b == 254) || (a == 172 && decide (16 ≤ b) && decide (b ≤ 31))
        || (a == 192 && b == 168) || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && (b == 18 || b == 19)) || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113) || decide (224 ≤ a))
  | _ => false

/-- The IPv4 address in the last two groups of an IPv6 address. -/
def embeddedV4 (high low : Nat) : List Nat :=
  [high / 256, high % 256, low / 256, low % 256]

/-- Whether eight groups are a globally routable IPv6 address. -/
def isGlobalV6 : List Nat → Bool
  | [g0, g1, g2, g3, g4, g5, g6, g7] =>
    decide (g0 < 65536) && decide (g1 < 65536) && decide (g2 < 65536) && decide (g3 < 65536)
      && decide (g4 < 65536) && decide (g5 < 65536) && decide (g6 < 65536) && decide (g7 < 65536)
      && (if g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0 && g4 == 0 && (g5 == 0 || g5 == 65535) then
          isGlobalV4 (embeddedV4 g6 g7)
        else
          decide (8192 ≤ g0) && decide (g0 < 16384)
            && !(g0 == 8193 && (g1 == 0 || g1 == 3512 || (g1 == 2 && g2 == 0)
              || (decide (16 ≤ g1) && decide (g1 ≤ 47))))
            && !(g0 == 8194))
  | _ => false

/-- A global IPv4 address is not unspecified, private, shared, loopback,
link-local, or multicast and reserved. -/
theorem globalV4_spec {a b c d : Nat} (global : isGlobalV4 [a, b, c, d] = true) :
    a ≠ 0 ∧ a ≠ 10 ∧ a ≠ 127 ∧ ¬(a = 100 ∧ 64 ≤ b ∧ b ≤ 127) ∧ ¬(a = 169 ∧ b = 254) ∧
      ¬(a = 172 ∧ 16 ≤ b ∧ b ≤ 31) ∧ ¬(a = 192 ∧ b = 168) ∧ a < 224 := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rintro rfl; simp [isGlobalV4] at global
  · rintro rfl; simp [isGlobalV4] at global
  · rintro rfl; simp [isGlobalV4] at global
  · rintro ⟨rfl, low, high⟩; simp [isGlobalV4, low, high] at global
  · rintro ⟨rfl, rfl⟩; simp [isGlobalV4] at global
  · rintro ⟨rfl, low, high⟩; simp [isGlobalV4, low, high] at global
  · rintro ⟨rfl, rfl⟩; simp [isGlobalV4] at global
  · apply Nat.lt_of_not_le
    intro high
    simp [isGlobalV4, high] at global

/-- A global IPv6 address that does not embed an IPv4 address lies in
`2000::/3`: it is not loopback, unspecified, unique-local (`fc00::/7`),
link-local (`fe80::/10`), or multicast (`ff00::/8`), and it is not a
documentation or 6to4 address. -/
theorem globalV6_spec {g0 g1 g2 g3 g4 g5 g6 g7 : Nat}
    (global : isGlobalV6 [g0, g1, g2, g3, g4, g5, g6, g7] = true)
    (native : ¬(g0 = 0 ∧ g1 = 0 ∧ g2 = 0 ∧ g3 = 0 ∧ g4 = 0 ∧ (g5 = 0 ∨ g5 = 65535))) :
    8192 ≤ g0 ∧ g0 < 16384 ∧ ¬(g0 = 8193 ∧ g1 = 3512) ∧ g0 ≠ 8194 := by
  have embedded : (g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0 && g4 == 0
      && (g5 == 0 || g5 == 65535)) = false := by
    cases shape : (g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0 && g4 == 0
      && (g5 == 0 || g5 == 65535)) with
    | false => rfl
    | true =>
      simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at shape
      exact absurd ⟨shape.1.1.1.1.1, shape.1.1.1.1.2, shape.1.1.1.2, shape.1.1.2, shape.1.2,
        shape.2⟩ native
  simp only [isGlobalV6, embedded, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true,
    decide_eq_true_eq] at global
  obtain ⟨⟨⟨low, high⟩, teredo⟩, sixToFour⟩ := global.2
  refine ⟨low, high, ?_, ?_⟩
  · rintro ⟨rfl, rfl⟩; simp at teredo
  · rintro rfl; simp at sixToFour

/-- An IPv4-mapped IPv6 address is global exactly when the IPv4 address it
carries is: the IPv6 spelling of a private address is still private. -/
theorem mapped_follows_v4 {high low : Nat} (highBound : high < 65536) (lowBound : low < 65536) :
    isGlobalV6 [0, 0, 0, 0, 0, 65535, high, low] = isGlobalV4 (embeddedV4 high low) := by
  simp [isGlobalV6, highBound, lowBound]

/-- Representative addresses: public unicast is global; loopback, private,
link-local, shared, documentation, metadata-service, unique-local, and
wrapped private addresses are not. -/
theorem address_examples :
    isGlobalV4 [1, 1, 1, 1] = true ∧ isGlobalV4 [8, 8, 8, 8] = true ∧
      isGlobalV4 [127, 0, 0, 1] = false ∧ isGlobalV4 [10, 0, 0, 1] = false ∧
      isGlobalV4 [172, 16, 5, 4] = false ∧ isGlobalV4 [192, 168, 1, 1] = false ∧
      isGlobalV4 [169, 254, 169, 254] = false ∧ isGlobalV4 [100, 64, 0, 1] = false ∧
      isGlobalV4 [192, 0, 2, 10] = false ∧ isGlobalV4 [0, 0, 0, 0] = false ∧
      isGlobalV4 [255, 255, 255, 255] = false ∧ isGlobalV4 [1, 2, 3] = false ∧
      isGlobalV6 [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111] = true ∧
      isGlobalV6 [0, 0, 0, 0, 0, 0, 0, 1] = false ∧ isGlobalV6 [0, 0, 0, 0, 0, 0, 0, 0] = false ∧
      isGlobalV6 [0xfd00, 0xacde, 0, 0, 0, 0, 0, 0x20] = false ∧
      isGlobalV6 [0xfe80, 0, 0, 0, 0, 0, 0, 1] = false ∧
      isGlobalV6 [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1] = false ∧
      isGlobalV6 [0, 0, 0, 0, 0, 0xffff, 0x7f00, 1] = false ∧
      isGlobalV6 [0, 0, 0, 0, 0, 0xffff, 0x0808, 0x0808] = true ∧
      isGlobalV6 [0, 0, 0, 0, 0, 0, 0x0a00, 1] = false := by
  decide

end Hub.Delivery
