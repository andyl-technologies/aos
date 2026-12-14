import Crucible.Core.Rng

/-!
# Domain-separated content digests

Crucible stores immutable scenarios, configurations, checkpoints, extents,
campaign facts, observations, findings, projections, and traces in one
content-addressed store (`crates/crucible/crucible-store/src/content_store.rs`).
Every stored object carries a domain-separated `ContentTag` combining a domain
string, one of the 14 `ObjectKind` variants, and a schema version.

## Theorems

* `ObjectKind.tag_injective`: all 14 `ObjectKind` wire tags are distinct.
* `ObjectKind.disjoint`: distinct object kinds never share a wire tag.
* `ContentTag.encode_injective`: distinct tags produce distinct preimages.
* `ContentTag.envelope_disjoint`: objects with distinct `ContentTag` values
  never produce the same hashed envelope, even for identical payloads.
-/

namespace Crucible.Core.Digest

open Crucible.Core.Rng (encodeStr encodeStr_injective lp lp_append_injective)

/-- Semantic kind of a content-addressed object in `crucible-store`. -/
inductive ObjectKind where
  /-- Canonical campaign fact or command record. -/
  | campaignFact
  /-- Immutable campaign snapshot. -/
  | campaignSnapshot
  /-- Persistent Merkle collection node. -/
  | merkleNode
  /-- Scenario definition or immutable scenario artifact. -/
  | scenario
  /-- Canonical scenario configuration and schedule artifact. -/
  | configuration
  /-- Campaign policy, planner artifact, or planner state. -/
  | policy
  /-- Exact checkpoint manifest. -/
  | exactManifest
  /-- Logical guest RAM page or extent. -/
  | ramExtent
  /-- Logical disk page or extent. -/
  | diskExtent
  /-- Opaque device or QEMU VMState artifact. -/
  | deviceState
  /-- Canonical observation or measurement object. -/
  | observation
  /-- Finding or self-contained reproduction artifact. -/
  | finding
  /-- Rebuildable projection (frontier, coverage, statistics). -/
  | projection
  /-- Log or trace artifact. -/
  | trace
  deriving DecidableEq, Repr, BEq

namespace ObjectKind

/-- Stable wire and path tag matching `crucible_store::ObjectKind::as_str`. -/
def tag : ObjectKind → String
  | .campaignFact => "campaign-fact"
  | .campaignSnapshot => "campaign-snapshot"
  | .merkleNode => "merkle-node"
  | .scenario => "scenario"
  | .configuration => "configuration"
  | .policy => "policy"
  | .exactManifest => "exact-manifest"
  | .ramExtent => "ram-extent"
  | .diskExtent => "disk-extent"
  | .deviceState => "device-state"
  | .observation => "observation"
  | .finding => "finding"
  | .projection => "projection"
  | .trace => "trace"

/-- Every `ObjectKind` has a unique wire tag. -/
theorem tag_injective {a b : ObjectKind} (h : a.tag = b.tag) : a = b := by
  cases a <;> cases b <;> simp [tag] at h <;> rfl

/-- Distinct object kinds have disjoint wire tags. -/
theorem disjoint {a b : ObjectKind} (h : a ≠ b) : a.tag ≠ b.tag :=
  fun heq => h (tag_injective heq)

end ObjectKind

/-- Domain-separation header prepended to every content-addressed object. -/
structure ContentTag where
  /-- Store or protocol namespace string. -/
  domain : String
  /-- Object kind within the store. -/
  kind : ObjectKind
  /-- Envelope format version. -/
  version : Nat
  deriving DecidableEq, Repr, BEq

namespace ContentTag

/-- Length-prefixed encoding of a `ContentTag`. -/
def encode (t : ContentTag) : List Nat :=
  lp (encodeStr t.domain) ++ lp (encodeStr t.kind.tag) ++ [t.version]

/-- Complete domain-separated hash preimage for a tagged payload. -/
def envelope (t : ContentTag) (payload : List Nat) : List Nat :=
  t.encode ++ lp payload

/-- Distinct `ContentTag` values encode to distinct preimages. -/
theorem encode_injective {t₁ t₂ : ContentTag} (h : t₁.encode = t₂.encode) : t₁ = t₂ := by
  unfold encode at h
  simp only [List.append_assoc] at h
  have ⟨hdomEnc, h1⟩ := lp_append_injective h
  have ⟨hkindEnc, hver⟩ := lp_append_injective h1
  have hdom : t₁.domain = t₂.domain := encodeStr_injective hdomEnc
  have hkind : t₁.kind = t₂.kind := ObjectKind.tag_injective (encodeStr_injective hkindEnc)
  simp only [List.cons.injEq, and_true] at hver
  cases t₁; cases t₂
  simp only at hdom hkind hver
  subst hdom; subst hkind; subst hver; rfl

/-- Both tag and payload are uniquely recoverable from an `envelope`. -/
theorem envelope_injective {t₁ t₂ : ContentTag} {p₁ p₂ : List Nat}
    (h : t₁.envelope p₁ = t₂.envelope p₂) : t₁ = t₂ ∧ p₁ = p₂ := by
  unfold envelope encode at h
  simp only [List.append_assoc] at h
  have ⟨hdomEnc, h1⟩ := lp_append_injective h
  have ⟨hkindEnc, h2⟩ := lp_append_injective h1
  simp only [List.cons_append, List.nil_append, List.cons.injEq] at h2
  rcases h2 with ⟨hver, h3⟩
  unfold lp at h3
  simp only [List.cons.injEq] at h3
  have hpay : p₁ = p₂ := h3.2
  have hdom : t₁.domain = t₂.domain := encodeStr_injective hdomEnc
  have hkind : t₁.kind = t₂.kind := ObjectKind.tag_injective (encodeStr_injective hkindEnc)
  cases t₁; cases t₂
  simp only at hdom hkind hver
  subst hdom; subst hkind; subst hver
  exact ⟨rfl, hpay⟩

/-- Envelopes with distinct `ContentTag` values are always disjoint, even for
identical or crafted payloads. -/
theorem envelope_disjoint {t₁ t₂ : ContentTag} (p₁ p₂ : List Nat) (hne : t₁ ≠ t₂) :
    t₁.envelope p₁ ≠ t₂.envelope p₂ :=
  fun heq => hne (envelope_injective heq).1

end ContentTag

end Crucible.Core.Digest
