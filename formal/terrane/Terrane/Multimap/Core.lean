import Terrane.Base
import Terrane.Ident
import Terrane.Prolly
import Terrane.Store
import Terrane.Format.Keys
import Terrane.Format.Layout
import Terrane.Format.Token
import Terrane.Wal.Keys

/-!
# Labeled Multimap (`MDB_DUPSORT` over Prolly trees)

The catalog's core storage primitive is a pure, content-addressed labeled
multimap stored inside canonical Prolly trees (`Terrane.Prolly`):

```text
entries\0<ns>\0<key>\0<variant_id>            -> (content_id, unsigned_payload_hash, writer_token_id,
                                                  metadata, origin_claims, attested_at)
by-label\0<k>\0<v>\0<ns>\0<key>\0<variant_id> -> ()    (selective: only for k ∈ indexedLabelKeys)
objects/<content_id>/                         -> payload bytes (content-addressed, N:1 shared)
pack-dir/<object_id>                          -> (pack_key, offset, len)
```

## Key design guarantees

* **Unambiguous, order-preserving key encoding (zero `/` delimiter injection).**
  Valid `RecordKey`s forbid `0x00` in `ns` and `key` and require 32-byte
  `variantId`s. Because `0x00` is strictly smaller than every non-zero byte,
  `primaryKeyBytes` is BOTH injective (`primaryKeyBytes_injective`) AND
  strictly order-isomorphic to `RecordKey.lt` (`primaryKeyBytes_lt_iff`),
  guaranteeing that the Prolly tree's byte order matches `RecordKey` order!
* **Unique `RecordKey` canonical multimaps & semilattice merge.** `Canonical`
  enforces strictly ascending `RecordKey`s (at most one entry per
  `(ns, key, variantId)`). `merge` performs sorted union, merging duplicate
  keys' `originClaims` via sorted set union and deterministic `min attestedAt`.
  On consistent records (same immutable payload per `RecordKey`), `merge` is
  associative, commutative, and idempotent (`merge_assoc`, `merge_comm`,
  `merge_idem`, `coexistence`), and `normalize` always produces a `Canonical`
  multimap (`normalize_canonical`, `mem_normalize`).
* **Selective, canonically sorted secondary inverted index.** Only keys in
  `indexedLabelKeys` appear in `buildSecondaryIndex` (zero write amplification
  on broad low-cardinality labels), sorted and deduplicated canonically.
* **Unhashed physical pack hints + `pack-dir` fallback.** Content-hashed Prolly
  nodes (`ProllyNode`) store ONLY content digests; physical `PackHint`s
  (carrying `(domain, packId, nonce, offset, len)` matching Terrane's
  `<domain>/packs/<aa>/<id>-<nonce>.pack` keys) live in an unhashed side
  `HintTable`, so pack relocation never alters Prolly node digests while
  `resolveObject` verifies every read and transparently falls back to `packDir`
  (`resolveObject_verified`, `resolveObject_relocation_fallback`).
-/

namespace Terrane.Multimap

open Terrane.Domains (Domain)
open Terrane.Ident (ascii hexEncode)

/-- A verified `(key, value)` label attached to a multimap record. -/
abbrev Label := Bytes × Bytes

/-- Whether a label is `0x00`-free so `by-label\0<k>\0<v>\0...` secondary index
keys are injective and order-preserving (closing prefix-scan injection). -/
def Label.valid (l : Label) : Bool :=
  !l.1.contains 0x00 && !l.2.contains 0x00

/-- Primary key of one multimap record (`MDB_DUPSORT` style):
`(ns, key)` identifies the logical entry; `variantId` distinguishes multiple
coexisting non-bit-identical realizations. -/
structure RecordKey where
  /-- Namespace (e.g., `"nix"`, `"reapi-ac"`), must contain no `0x00` byte. -/
  ns : Bytes
  /-- Logical key within `ns`, must contain no `0x00` byte. -/
  key : Bytes
  /-- Deterministic 32-byte variant identifier for this realization. -/
  variantId : Digest
  deriving DecidableEq, Repr

/-- Whether a `RecordKey` satisfies the unambiguous key-encoding and protocol
namespace invariants: `validCatalogNamespace ns` (non-wildcard `validUtf8Name`,
which is strictly `0x00`-free and `≤ 255` bytes), no `0x00` byte in `key`, and
32-byte `variantId`. -/
def RecordKey.valid (rk : RecordKey) : Bool :=
  Wal.validCatalogNamespace rk.ns && !rk.key.contains 0x00 && (rk.variantId.bytes.length == 32)

/-- Value stored under a primary `RecordKey`, carrying every field needed to
bridge cleanly to Layer 3 (`Terrane.Provenance`). -/
structure EntryValue where
  /-- Content-addressed payload digest (`objects/<contentId>/`). -/
  contentId : Digest
  /-- Canonical signature-free unsigned payload digest (for recall matching). -/
  unsignedPayloadHash : Digest
  /-- Issuer-bound writer token identifier (`Authz.Token.id`, for revocation). -/
  writerTokenId : Digest
  /-- Surface-specific metadata bytes. -/
  metadata : Bytes
  /-- Canonical issuer-signed origin claims `(key, value)` from the writer's
  verified root authority block. -/
  originClaims : List Label
  /-- Bounded effective attestation timestamp (`min attestedAt serverCreatedAt`). -/
  attestedAt : Nat
  /-- Whether this entry carries a live realization or an explicit deletion
  tombstone (defaults to `.live`). -/
  kind : EntryKind := .live
  deriving DecidableEq, Repr

/-- One complete labeled multimap record. -/
structure Record where
  /-- Primary lookup key `(ns, key, variantId)`. -/
  rkey : RecordKey
  /-- Stored realization value. -/
  val : EntryValue
  deriving DecidableEq, Repr

/-- Unambiguous, order-preserving primary key encoding:
`entries\0<ns>\0<key>\0<32-byte-variantId>`. -/
def primaryKeyBytes (rk : RecordKey) : Bytes :=
  ascii "entries" ++ [0x00] ++ rk.ns ++ [0x00] ++ rk.key ++ [0x00] ++ rk.variantId.bytes

/-- Unambiguous secondary inverted-index key encoding:
`by-label\0<k>\0<v>\0<ns>\0<key>\0<32-byte-variantId>`. -/
def secondaryKeyBytes (k v : Bytes) (rk : RecordKey) : Bytes :=
  ascii "by-label" ++ [0x00] ++ k ++ [0x00] ++ v ++ [0x00] ++
    rk.ns ++ [0x00] ++ rk.key ++ [0x00] ++ rk.variantId.bytes

/-- Encodes a content-addressed payload prefix `objects/<hex(contentId)>/`. -/
def payloadPrefix (contentId : Digest) : Bytes :=
  ascii "objects/" ++ hexEncode contentId.bytes ++ [0x2F]

/-- Encodes a `pack-dir/<hex(objectId)>` lookup key. -/
def packDirKey (objectId : Digest) : Bytes :=
  ascii "pack-dir/" ++ hexEncode objectId.bytes

/-! ## Order-Preserving `0x00`-Delimited Key Encoding Theorems -/

private theorem bytes_lt_irrefl (a : Bytes) : ¬ (a < a) :=
  List.lt_irrefl a

private theorem bytes_lt_trans {a b c : Bytes} (ab : a < b) (bc : b < c) : a < c :=
  List.lt_trans ab bc

private theorem bytes_lt_trichotomy (a b : Bytes) : a < b ∨ a = b ∨ b < a := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => exact .inr (.inl rfl)
    | cons _ _ => exact .inl (by simp)
  | cons x xs ih =>
    cases b with
    | nil => exact .inr (.inr (by simp))
    | cons y ys =>
      by_cases hxy : x < y
      · exact .inl (List.cons_lt_cons_iff.mpr (.inl hxy))
      · by_cases hyx : y < x
        · exact .inr (.inr (List.cons_lt_cons_iff.mpr (.inl hyx)))
        · have heq : x = y := by
            have h1 : ¬ (x.toNat < y.toNat) := fun h => hxy (UInt8.lt_iff_toNat_lt.mpr h)
            have h2 : ¬ (y.toNat < x.toNat) := fun h => hyx (UInt8.lt_iff_toNat_lt.mpr h)
            exact UInt8.toNat_inj.mp (by omega)
          subst heq
          rcases ih ys with h1 | rfl | h2
          · exact .inl (List.cons_lt_cons_iff.mpr (.inr ⟨rfl, h1⟩))
          · exact .inr (.inl rfl)
          · exact .inr (.inr (List.cons_lt_cons_iff.mpr (.inr ⟨rfl, h2⟩)))

private theorem zero_lt_nonzero {b : UInt8} (hz : b ≠ 0x00) : (0x00 : UInt8) < b := by
  rw [UInt8.lt_iff_toNat_lt]
  have hne : b.toNat ≠ 0 := fun h => hz (UInt8.toNat_inj.mp h)
  change 0 < b.toNat
  omega

/-- Fundamental `0x00`-delimited order-isomorphism lemma: for any `0x00`-free
byte strings `a` and `b`, `a ++ 0x00 :: s < b ++ 0x00 :: t` holds iff
`a < b ∨ (a = b ∧ s < t)`. -/
theorem zero_delim_lt_iff : ∀ {a b s t : Bytes},
    (0x00 : UInt8) ∉ a → (0x00 : UInt8) ∉ b →
    (a ++ 0x00 :: s < b ++ 0x00 :: t ↔ a < b ∨ (a = b ∧ s < t))
  | [], [], s, t, _, _ => by
    simp
  | [], y :: ys, s, t, _, hb => by
    have hyNe : y ≠ 0x00 := fun h => hb (h ▸ List.mem_cons_self)
    have hlt : (0x00 : UInt8) < y := zero_lt_nonzero hyNe
    simp [List.cons_lt_cons_iff, hlt]
  | x :: xs, [], s, t, ha, _ => by
    have hxNe : x ≠ 0x00 := fun h => ha (h ▸ List.mem_cons_self)
    have hlt : (0x00 : UInt8) < x := zero_lt_nonzero hxNe
    have hNotLt : ¬ (x < (0x00 : UInt8)) := by
      intro h; exact Nat.lt_asymm (UInt8.lt_iff_toNat_lt.mp hlt) (UInt8.lt_iff_toNat_lt.mp h)
    simp [List.cons_lt_cons_iff, hNotLt, hxNe]
  | x :: xs, y :: ys, s, t, ha, hb => by
    have hxs : (0x00 : UInt8) ∉ xs := fun h => ha (List.mem_cons_of_mem _ h)
    have hys : (0x00 : UInt8) ∉ ys := fun h => hb (List.mem_cons_of_mem _ h)
    simp only [List.cons_append, List.cons_lt_cons_iff, List.cons.injEq]
    rw [zero_delim_lt_iff hxs hys]
    constructor
    · rintro (hxy | ⟨rfl, hrest | ⟨rfl, hst⟩⟩)
      · exact .inl (.inl hxy)
      · exact .inl (.inr ⟨rfl, hrest⟩)
      · exact .inr ⟨⟨rfl, rfl⟩, hst⟩
    · rintro ((hxy | ⟨rfl, hrest⟩) | ⟨⟨rfl, rfl⟩, hst⟩)
      · exact .inl hxy
      · exact .inr ⟨rfl, .inl hrest⟩
      · exact .inr ⟨rfl, .inr ⟨rfl, hst⟩⟩

private theorem append_lt_iff_left : ∀ (p : Bytes) (s t : Bytes),
    p ++ s < p ++ t ↔ s < t
  | [], _, _ => Iff.rfl
  | x :: xs, s, t => by
    simp only [List.cons_append, List.cons_lt_cons_iff]
    have hIrrefl : ¬ (x < x) := fun h => Nat.lt_irrefl _ (UInt8.lt_iff_toNat_lt.mp h)
    simp [hIrrefl, append_lt_iff_left xs s t]

/-- Strict total order on `RecordKey`: `ns`, then `key`, then `variantId`. -/
def RecordKey.lt (a b : RecordKey) : Bool :=
  decide (a.ns < b.ns) ||
    (decide (a.ns = b.ns) &&
      (decide (a.key < b.key) ||
        (decide (a.key = b.key) && decide (a.variantId.bytes < b.variantId.bytes))))

private theorem not_mem_of_contains_false {bs : Bytes} (h : bs.contains 0x00 = false) :
    (0x00 : UInt8) ∉ bs := by
  intro mem
  have hT : bs.contains 0x00 = true := List.contains_iff_mem.mpr mem
  rw [h] at hT; cases hT

/-- **Order Isomorphism (`RecordKey.lt` ↔ `primaryKeyBytes` `<`):**
For all valid `RecordKey`s, `RecordKey.lt` agrees EXACTLY with lexicographic
byte order on `primaryKeyBytes` (so the Prolly tree is genuinely sorted by
`RecordKey` with zero `/` delimiter-injection mismatches!). -/
theorem primaryKeyBytes_lt_iff {a b : RecordKey}
    (va : a.valid = true) (vb : b.valid = true) :
    a.lt b = true ↔ primaryKeyBytes a < primaryKeyBytes b := by
  simp only [RecordKey.valid, Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at va vb
  have haNs := not_mem_of_contains_false (Wal.validCatalogNamespace_no_nul va.1.1)
  have haKey := not_mem_of_contains_false va.1.2
  have hbNs := not_mem_of_contains_false (Wal.validCatalogNamespace_no_nul vb.1.1)
  have hbKey := not_mem_of_contains_false vb.1.2
  unfold primaryKeyBytes RecordKey.lt
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [append_lt_iff_left (ascii "entries")]
  have h0 : ¬ ((0x00 : UInt8) < 0x00) := fun h => Nat.lt_irrefl _ (UInt8.lt_iff_toNat_lt.mp h)
  simp only [List.cons_lt_cons_iff, h0, false_or, true_and]
  rw [zero_delim_lt_iff haNs hbNs]
  rw [zero_delim_lt_iff haKey hbKey]
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]

/-- **Injectivity of `primaryKeyBytes`:** Distinct valid `RecordKey`s NEVER
collide under `primaryKeyBytes` (eliminating `/` delimiter injection). -/
theorem primaryKeyBytes_injective {a b : RecordKey}
    (va : a.valid = true) (vb : b.valid = true)
    (same : primaryKeyBytes a = primaryKeyBytes b) : a = b := by
  simp only [RecordKey.valid, Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at va vb
  have haNs := not_mem_of_contains_false (Wal.validCatalogNamespace_no_nul va.1.1)
  have haKey := not_mem_of_contains_false va.1.2
  have hbNs := not_mem_of_contains_false (Wal.validCatalogNamespace_no_nul vb.1.1)
  have hbKey := not_mem_of_contains_false vb.1.2
  unfold primaryKeyBytes at same
  simp only [List.append_assoc, List.cons_append, List.nil_append] at same
  have hPre := List.append_cancel_left same
  have h1 : a.ns ++ 0x00 :: (a.key ++ 0x00 :: a.variantId.bytes) =
      b.ns ++ 0x00 :: (b.key ++ 0x00 :: b.variantId.bytes) := (List.cons.inj hPre).2
  have ⟨hNs, hRest⟩ := Ident.zero_terminated_injective haNs hbNs h1
  have ⟨hKey, hVid⟩ := Ident.zero_terminated_injective haKey hbKey hRest
  obtain ⟨ns₁, k₁, ⟨v₁⟩⟩ := a
  obtain ⟨ns₂, k₂, ⟨v₂⟩⟩ := b
  simp only at hNs hKey hVid
  subst hNs; subst hKey; subst hVid; rfl

theorem RecordKey.lt_irrefl (a : RecordKey) : a.lt a = false := by
  simp [RecordKey.lt, bytes_lt_irrefl]

theorem RecordKey.lt_trans {a b c : RecordKey} (ab : a.lt b = true) (bc : b.lt c = true) :
    a.lt c = true := by
  simp only [RecordKey.lt, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at ab bc ⊢
  rcases ab with h1 | ⟨h1, h2 | ⟨h2, h3⟩⟩ <;> rcases bc with g1 | ⟨g1, g2 | ⟨g2, g3⟩⟩
  · exact .inl (bytes_lt_trans h1 g1)
  · exact .inl (g1 ▸ h1)
  · exact .inl (g1 ▸ h1)
  · exact .inl (h1 ▸ g1)
  · exact .inr ⟨h1.trans g1, .inl (bytes_lt_trans h2 g2)⟩
  · exact .inr ⟨h1.trans g1, .inl (g2 ▸ h2)⟩
  · exact .inl (h1 ▸ g1)
  · exact .inr ⟨h1.trans g1, .inl (h2 ▸ g2)⟩
  · exact .inr ⟨h1.trans g1, .inr ⟨h2.trans g2, bytes_lt_trans h3 g3⟩⟩

theorem RecordKey.lt_trichotomy (a b : RecordKey) : a.lt b = true ∨ a = b ∨ b.lt a = true := by
  obtain ⟨ns₁, k₁, v₁⟩ := a
  obtain ⟨ns₂, k₂, v₂⟩ := b
  rcases bytes_lt_trichotomy ns₁ ns₂ with h1 | rfl | h1
  · exact .inl (by simp [RecordKey.lt, h1])
  · rcases bytes_lt_trichotomy k₁ k₂ with h2 | rfl | h2
    · exact .inl (by simp [RecordKey.lt, h2])
    · rcases bytes_lt_trichotomy v₁.bytes v₂.bytes with h3 | h3 | h3
      · exact .inl (by simp [RecordKey.lt, h3])
      · cases v₁; cases v₂; simp only at h3; subst h3; exact .inr (.inl rfl)
      · exact .inr (.inr (by simp [RecordKey.lt, h3]))
    · exact .inr (.inr (by simp [RecordKey.lt, h2]))
  · exact .inr (.inr (by simp [RecordKey.lt, h1]))

/-! ## Canonical Labels & Semilattice Value Merge -/

/-- Strict total order on `(key, value)` labels. -/
def labelLt (a b : Label) : Bool :=
  decide (a.1 < b.1) || (decide (a.1 = b.1) && decide (a.2 < b.2))

private theorem labelLt_irrefl (a : Label) : labelLt a a = false := by
  simp [labelLt, bytes_lt_irrefl]

private theorem labelLt_trans {a b c : Label} (ab : labelLt a b = true) (bc : labelLt b c = true) :
    labelLt a c = true := by
  simp only [labelLt, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at ab bc ⊢
  rcases ab with h1 | ⟨h1, h2⟩ <;> rcases bc with h3 | ⟨h3, h4⟩
  · exact .inl (bytes_lt_trans h1 h3)
  · exact .inl (h3 ▸ h1)
  · exact .inl (h1 ▸ h3)
  · exact .inr ⟨h1.trans h3, bytes_lt_trans h2 h4⟩

private theorem labelLt_trichotomy (a b : Label) :
    labelLt a b = true ∨ a = b ∨ labelLt b a = true := by
  rcases bytes_lt_trichotomy a.1 b.1 with h1 | h1 | h1
  · exact .inl (by simp [labelLt, h1])
  · rcases bytes_lt_trichotomy a.2 b.2 with h2 | h2 | h2
    · exact .inl (by simp [labelLt, h1, h2])
    · exact .inr (.inl (Prod.ext h1 h2))
    · exact .inr (.inr (by simp [labelLt, h1.symm, h2]))
  · exact .inr (.inr (by simp [labelLt, h1]))

/-- Sorted set-union merge of two canonical label lists. -/
def mergeLabels : List Label → List Label → List Label
  | [], ys => ys
  | xs, [] => xs
  | x :: xs, y :: ys =>
    if labelLt x y then x :: mergeLabels xs (y :: ys)
    else if labelLt y x then y :: mergeLabels (x :: xs) ys
    else x :: mergeLabels xs ys

private theorem mem_mergeLabels {a b : List Label} {l : Label} :
    l ∈ mergeLabels a b ↔ l ∈ a ∨ l ∈ b := by
  induction a generalizing b with
  | nil => simp [mergeLabels]
  | cons x xs ihx =>
    induction b with
    | nil => simp [mergeLabels]
    | cons y ys ihy =>
      unfold mergeLabels
      split
      · simp only [List.mem_cons, ihx]
        constructor
        · rintro (rfl | h | h); exact .inl (.inl rfl); exact .inl (.inr h); exact .inr h
        · rintro ((rfl | h) | h); exact .inl rfl; exact .inr (.inl h); exact .inr (.inr h)
      · rename_i hnotxy
        split
        · simp only [List.mem_cons, ihy]
          constructor
          · rintro (rfl | h | h); exact .inr (.inl rfl); exact .inl h; exact .inr (.inr h)
          · rintro (h | (rfl | h)); exact .inr (.inl h); exact .inl rfl; exact .inr (.inr h)
        · rename_i hnotyx
          have hEq : x = y := by
            rcases labelLt_trichotomy x y with h1 | h2 | h3
            · exact absurd h1 hnotxy
            · exact h2
            · exact absurd h3 hnotyx
          subst hEq
          simp only [List.mem_cons, ihx]
          constructor
          · rintro (rfl | h | h); exact .inl (.inl rfl); exact .inl (.inr h); exact .inr (.inr h)
          · rintro ((rfl | h) | (rfl | h))
            · exact .inl rfl
            · exact .inr (.inl h)
            · exact .inl rfl
            · exact .inr (.inr h)

private theorem mergeLabels_pairwise {a b : List Label}
    (pa : a.Pairwise fun x y => labelLt x y = true)
    (pb : b.Pairwise fun x y => labelLt x y = true) :
    (mergeLabels a b).Pairwise fun x y => labelLt x y = true := by
  induction a generalizing b with
  | nil => simpa [mergeLabels] using pb
  | cons x xs ihx =>
    induction b with
    | nil => simpa [mergeLabels] using pa
    | cons y ys ihy =>
      unfold mergeLabels
      have ⟨hx, pxs⟩ := List.pairwise_cons.mp pa
      have ⟨hy, pys⟩ := List.pairwise_cons.mp pb
      split
      · rename_i hxy
        refine List.pairwise_cons.mpr ⟨?_, ihx pxs pb⟩
        intro z hz
        rcases mem_mergeLabels.mp hz with h1 | h2
        · exact hx z h1
        · rcases List.mem_cons.mp h2 with rfl | h2
          · exact hxy
          · exact labelLt_trans hxy (hy z h2)
      · rename_i hnotxy
        split
        · rename_i hyx
          refine List.pairwise_cons.mpr ⟨?_, ihy pys⟩
          intro z hz
          rcases mem_mergeLabels.mp hz with h1 | h2
          · rcases List.mem_cons.mp h1 with rfl | h1
            · exact hyx
            · exact labelLt_trans hyx (hx z h1)
          · exact hy z h2
        · rename_i hnotyx
          have hEq : x = y := by
            rcases labelLt_trichotomy x y with h1 | h2 | h3
            · exact absurd h1 hnotxy
            · exact h2
            · exact absurd h3 hnotyx
          subst hEq
          refine List.pairwise_cons.mpr ⟨?_, ihx pxs pys⟩
          intro z hz
          rcases mem_mergeLabels.mp hz with h1 | h2
          · exact hx z h1
          · exact hy z h2

private theorem labels_pairwise_ext {a b : List Label}
    (pa : a.Pairwise fun x y => labelLt x y = true)
    (pb : b.Pairwise fun x y => labelLt x y = true)
    (same : ∀ l, l ∈ a ↔ l ∈ b) : a = b := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons y _ => exact absurd ((same y).mpr List.mem_cons_self) (by simp)
  | cons x xs ih =>
    cases b with
    | nil => exact absurd ((same x).mp List.mem_cons_self) (by simp)
    | cons y ys =>
      have ⟨hx, pxs⟩ := List.pairwise_cons.mp pa
      have ⟨hy, pys⟩ := List.pairwise_cons.mp pb
      have hxy : x = y := by
        rcases List.mem_cons.mp ((same x).mp List.mem_cons_self) with rfl | h1
        · rfl
        · rcases List.mem_cons.mp ((same y).mpr List.mem_cons_self) with rfl | h2
          · rfl
          · have := labelLt_trans (hx y h2) (hy x h1)
            rw [labelLt_irrefl] at this; cases this
      subst hxy
      congr 1
      refine ih pxs pys fun l => ?_
      constructor
      · intro hl
        rcases List.mem_cons.mp ((same l).mp (List.mem_cons_of_mem _ hl)) with rfl | h
        · have := hx l hl; rw [labelLt_irrefl] at this; cases this
        · exact h
      · intro hl
        rcases List.mem_cons.mp ((same l).mpr (List.mem_cons_of_mem _ hl)) with rfl | h
        · have := hy l hl; rw [labelLt_irrefl] at this; cases this
        · exact h

/-- Two `EntryValue`s are compatible when they agree on the immutable payload
fields committed by `RecordKey.variantId`. -/
def EntryValue.Compatible (a b : EntryValue) : Prop :=
  a.contentId = b.contentId ∧
    a.unsignedPayloadHash = b.unsignedPayloadHash ∧
    a.writerTokenId = b.writerTokenId ∧
    a.metadata = b.metadata ∧
    a.kind = b.kind

/-- Deterministic join of two `EntryValue`s sharing the same `RecordKey`:
takes sorted set union of `originClaims` and `min attestedAt`. -/
def mergeValue (a b : EntryValue) : EntryValue :=
  { a with
    originClaims := mergeLabels a.originClaims b.originClaims
    attestedAt := min a.attestedAt b.attestedAt }

/-! ## Unique-`RecordKey` Canonical Multimap & Conflict-Free Merge Algebra -/

/-- A list of records is `Canonical` iff `RecordKey`s are strictly ascending
(unique `RecordKey` — no duplicate `(ns, key, variantId)` entries!) AND every
record's `originClaims` are canonically sorted and deduplicated. -/
def Canonical (records : List Record) : Prop :=
  (records.Pairwise fun a b => a.rkey.lt b.rkey = true) ∧
    (∀ r ∈ records, r.val.originClaims.Pairwise fun x y => labelLt x y = true)

/-- Executable strict-ascending check on `RecordKey`s. -/
def recordKeysAscending : List Record → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => a.rkey.lt b.rkey && recordKeysAscending (b :: rest)

/-- Executable strict-ascending check on `Label`s. -/
def labelsAscending : List Label → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => labelLt a b && labelsAscending (b :: rest)

/-- Executable canonicality predicate for a `Multimap`. -/
def isCanonical (records : List Record) : Bool :=
  recordKeysAscending records && records.all fun r => labelsAscending r.val.originClaims

private theorem recordKeysAscending_iff : ∀ {rs : List Record},
    recordKeysAscending rs = true ↔ rs.Pairwise fun a b => a.rkey.lt b.rkey = true
  | [] => by simp [recordKeysAscending]
  | [_] => by simp [recordKeysAscending]
  | a :: b :: rest => by
    simp only [recordKeysAscending, Bool.and_eq_true, recordKeysAscending_iff, List.pairwise_cons]
    constructor
    · rintro ⟨hab, hbAll, hRest⟩
      refine ⟨fun x hx => ?_, hbAll, hRest⟩
      rcases List.mem_cons.mp hx with rfl | hxRest
      · exact hab
      · exact RecordKey.lt_trans hab (hbAll x hxRest)
    · rintro ⟨haAll, hbAll, hRest⟩
      exact ⟨haAll b List.mem_cons_self, hbAll, hRest⟩

private theorem labelsAscending_iff : ∀ {ls : List Label},
    labelsAscending ls = true ↔ ls.Pairwise fun x y => labelLt x y = true
  | [] => by simp [labelsAscending]
  | [_] => by simp [labelsAscending]
  | a :: b :: rest => by
    simp only [labelsAscending, Bool.and_eq_true, labelsAscending_iff, List.pairwise_cons]
    constructor
    · rintro ⟨hab, hbAll, hRest⟩
      refine ⟨fun x hx => ?_, hbAll, hRest⟩
      rcases List.mem_cons.mp hx with rfl | hxRest
      · exact hab
      · exact labelLt_trans hab (hbAll x hxRest)
    · rintro ⟨haAll, hbAll, hRest⟩
      exact ⟨haAll b List.mem_cons_self, hbAll, hRest⟩

/-- `isCanonical` decides `Canonical` exactly. -/
theorem isCanonical_iff {records : List Record} :
    isCanonical records = true ↔ Canonical records := by
  simp only [isCanonical, Canonical, Bool.and_eq_true, List.all_eq_true,
    recordKeysAscending_iff, labelsAscending_iff]

/-- A canonical labeled multimap. -/
abbrev Multimap := List Record

/-- Canonicalizes a single record's `originClaims`. -/
def sortLabels : List Label → List Label
  | [] => []
  | l :: ls => mergeLabels [l] (sortLabels ls)

private theorem sortLabels_pairwise : ∀ (ls : List Label),
    (sortLabels ls).Pairwise fun x y => labelLt x y = true
  | [] => List.Pairwise.nil
  | l :: ls => mergeLabels_pairwise (by simp) (sortLabels_pairwise ls)

private theorem mem_sortLabels {l : Label} {ls : List Label} :
    l ∈ sortLabels ls ↔ l ∈ ls := by
  induction ls with
  | nil => simp [sortLabels]
  | cons hd tl ih => simp [sortLabels, mem_mergeLabels, ih]

/-- `sortLabels` is idempotent on any label list. -/
theorem sortLabels_idem (ls : List Label) : sortLabels (sortLabels ls) = sortLabels ls :=
  labels_pairwise_ext (sortLabels_pairwise _) (sortLabels_pairwise _) (fun _ => mem_sortLabels)

/-- Inserts one record into a canonical multimap (canonicalizing its labels and
merging duplicate `RecordKey`s via `mergeValue`). -/
def insert (r : Record) : Multimap → Multimap
  | [] => [{ r with val := { r.val with originClaims := sortLabels r.val.originClaims } }]
  | hd :: tl =>
    if r.rkey.lt hd.rkey then
      { r with val := { r.val with originClaims := sortLabels r.val.originClaims } } :: hd :: tl
    else if hd.rkey.lt r.rkey then
      hd :: insert r tl
    else
      ⟨hd.rkey, mergeValue hd.val { r.val with originClaims := sortLabels r.val.originClaims }⟩ :: tl

/-- Set-union merge of two sorted multimaps, joining identical `RecordKey`s
deterministically via `mergeValue`. -/
def merge : Multimap → Multimap → Multimap
  | [], ys => ys
  | xs, [] => xs
  | x :: xs, y :: ys =>
    if x.rkey.lt y.rkey then x :: merge xs (y :: ys)
    else if y.rkey.lt x.rkey then y :: merge (x :: xs) ys
    else ⟨x.rkey, mergeValue x.val y.val⟩ :: merge xs ys

/-- Normalizes an arbitrary list of records into a `Canonical` multimap. -/
def normalize (records : List Record) : Multimap :=
  records.foldl (fun acc r => insert r acc) []

/-- Looks up all coexisting realizations for `(ns, key)`. -/
def lookup (m : Multimap) (ns key : Bytes) : List Record :=
  m.filter fun r => r.rkey.ns == ns && r.rkey.key == key

/-- Looks up the unique record (if any) for a specific `RecordKey`. -/
def findKey (m : Multimap) (rk : RecordKey) : Option EntryValue :=
  (m.find? fun r => r.rkey == rk).map Record.val

/-- Every record in a `Canonical` multimap has a unique `RecordKey`. -/
theorem unique_rkey_of_canonical {m : Multimap} (cm : Canonical m)
    {r₁ r₂ : Record} (h₁ : r₁ ∈ m) (h₂ : r₂ ∈ m) (sameKey : r₁.rkey = r₂.rkey) :
    r₁ = r₂ := by
  induction m with
  | nil => cases h₁
  | cons hd tl ih =>
    have ⟨hHd, hTl⟩ := List.pairwise_cons.mp cm.1
    have hCmTl : Canonical tl := ⟨hTl, fun r hr => cm.2 r (List.mem_cons_of_mem _ hr)⟩
    rcases List.mem_cons.mp h₁ with rfl | h1 <;> rcases List.mem_cons.mp h₂ with rfl | h2
    · rfl
    · have hlt := hHd r₂ h2
      rw [sameKey, RecordKey.lt_irrefl] at hlt; cases hlt
    · have hlt := hHd r₁ h1
      rw [← sameKey, RecordKey.lt_irrefl] at hlt; cases hlt
    · exact ih hCmTl h1 h2

/-- Key presence under `merge`: `rk` appears in `merge a b` iff it appears in
`a` or `b`. -/
theorem mem_keys_merge {a b : Multimap} {rk : RecordKey} :
    (∃ r ∈ merge a b, r.rkey = rk) ↔ (∃ r ∈ a, r.rkey = rk) ∨ (∃ r ∈ b, r.rkey = rk) := by
  induction a generalizing b with
  | nil => simp [merge]
  | cons x xs ihx =>
    induction b with
    | nil => simp [merge]
    | cons y ys ihy =>
      unfold merge
      split
      · simp only [List.mem_cons, exists_eq_or_imp, ihx]
        constructor
        · rintro (h | h | h); exact .inl (.inl h); exact .inl (.inr h); exact .inr h
        · rintro ((h | h) | h); exact .inl h; exact .inr (.inl h); exact .inr (.inr h)
      · rename_i hnotxy
        split
        · simp only [List.mem_cons, exists_eq_or_imp, ihy]
          constructor
          · rintro (h | h | h); exact .inr (.inl h); exact .inl h; exact .inr (.inr h)
          · rintro (h | (h | h)); exact .inr (.inl h); exact .inl h; exact .inr (.inr h)
        · rename_i hnotyx
          have hEq : x.rkey = y.rkey := by
            rcases RecordKey.lt_trichotomy x.rkey y.rkey with h1 | h2 | h3
            · exact absurd h1 hnotxy
            · exact h2
            · exact absurd h3 hnotyx
          simp only [List.mem_cons, exists_eq_or_imp, ihx, hEq]
          constructor
          · rintro (h | h | h); exact .inl (.inl h); exact .inl (.inr h); exact .inr (.inr h)
          · rintro ((h | h) | (h | h))
            · exact .inl h
            · exact .inr (.inl h)
            · exact .inl h
            · exact .inr (.inr h)

/-- `merge` preserves `Canonical` (strictly ascending unique `RecordKey`s and
canonical labels). -/
theorem merge_canonical {a b : Multimap} (ca : Canonical a) (cb : Canonical b) :
    Canonical (merge a b) := by
  induction a generalizing b with
  | nil => simpa [merge] using cb
  | cons x xs ihx =>
    induction b with
    | nil => simpa [merge] using ca
    | cons y ys ihy =>
      unfold merge
      have ⟨hx, cxs⟩ := List.pairwise_cons.mp ca.1
      have ⟨hy, cys⟩ := List.pairwise_cons.mp cb.1
      have hCxs : Canonical xs := ⟨cxs, fun r hr => ca.2 r (List.mem_cons_of_mem _ hr)⟩
      have hCys : Canonical ys := ⟨cys, fun r hr => cb.2 r (List.mem_cons_of_mem _ hr)⟩
      have hLx := ca.2 x List.mem_cons_self
      have hLy := cb.2 y List.mem_cons_self
      split
      · rename_i hxy
        have hRec := ihx hCxs cb
        refine ⟨List.pairwise_cons.mpr ⟨?_, hRec.1⟩, fun r hr => ?_⟩
        · intro z hz
          rcases (mem_keys_merge (rk := z.rkey)).mp ⟨z, hz, rfl⟩ with ⟨w, hw, hEq⟩ | ⟨w, hw, hEq⟩
          · rw [← hEq]; exact hx w hw
          · rw [← hEq]
            rcases List.mem_cons.mp hw with rfl | hw'
            · exact hxy
            · exact RecordKey.lt_trans hxy (hy w hw')
        · rcases List.mem_cons.mp hr with rfl | hTl
          · exact hLx
          · exact hRec.2 r hTl
      · rename_i hnotxy
        split
        · rename_i hyx
          have hRec := ihy hCys
          refine ⟨List.pairwise_cons.mpr ⟨?_, hRec.1⟩, fun r hr => ?_⟩
          · intro z hz
            rcases (mem_keys_merge (rk := z.rkey)).mp ⟨z, hz, rfl⟩ with ⟨w, hw, hEq⟩ | ⟨w, hw, hEq⟩
            · rw [← hEq]
              rcases List.mem_cons.mp hw with rfl | hw'
              · exact hyx
              · exact RecordKey.lt_trans hyx (hx w hw')
            · rw [← hEq]; exact hy w hw
          · rcases List.mem_cons.mp hr with rfl | hTl
            · exact hLy
            · exact hRec.2 r hTl
        · rename_i hnotyx
          have hEq : x.rkey = y.rkey := by
            rcases RecordKey.lt_trichotomy x.rkey y.rkey with h1 | h2 | h3
            · exact absurd h1 hnotxy
            · exact h2
            · exact absurd h3 hnotyx
          have hRec := ihx hCxs hCys
          refine ⟨List.pairwise_cons.mpr ⟨?_, hRec.1⟩, fun r hr => ?_⟩
          · intro z hz
            rcases (mem_keys_merge (rk := z.rkey)).mp ⟨z, hz, rfl⟩ with ⟨w, hw, hWk⟩ | ⟨w, hw, hWk⟩
            · rw [← hWk]; exact hx w hw
            · rw [← hWk, hEq]; exact hy w hw
          · rcases List.mem_cons.mp hr with rfl | hTl
            · exact mergeLabels_pairwise hLx hLy
            · exact hRec.2 r hTl

/-- `insert` preserves `Canonical`. -/
theorem insert_canonical {m : Multimap} (cm : Canonical m) (r : Record) :
    Canonical (insert r m) := by
  induction m with
  | nil =>
    exact ⟨by simp [insert], fun x hx => by
      simp only [insert, List.mem_singleton] at hx
      subst hx; exact sortLabels_pairwise _⟩
  | cons hd tl ih =>
    unfold insert
    have ⟨hHd, hTl⟩ := List.pairwise_cons.mp cm.1
    have hCmTl : Canonical tl := ⟨hTl, fun x hx => cm.2 x (List.mem_cons_of_mem _ hx)⟩
    have hLhd := cm.2 hd List.mem_cons_self
    split
    · rename_i hlt
      refine ⟨List.pairwise_cons.mpr ⟨?_, cm.1⟩, fun x hx => ?_⟩
      · intro z hz
        rcases List.mem_cons.mp hz with rfl | hmem
        · exact hlt
        · exact RecordKey.lt_trans hlt (hHd z hmem)
      · rcases List.mem_cons.mp hx with rfl | hmem
        · exact sortLabels_pairwise _
        · exact cm.2 x hmem
    · rename_i hnotlt
      split
      · rename_i hgt
        have hRec := ih hCmTl
        refine ⟨List.pairwise_cons.mpr ⟨?_, hRec.1⟩, fun x hx => ?_⟩
        · intro z hz
          -- z ∈ insert r tl means either z.rkey = r.rkey or z.rkey ∈ tl.keys
          have hKeyMem : ∀ (u : Multimap) (q : Record), q ∈ insert r u →
              q.rkey = r.rkey ∨ ∃ w ∈ u, w.rkey = q.rkey := by
            intro u
            induction u with
            | nil => intro q hq; simp only [insert, List.mem_singleton] at hq; subst hq; exact .inl rfl
            | cons a as iha =>
              intro q hq
              unfold insert at hq
              split at hq
              · rcases List.mem_cons.mp hq with rfl | hrest
                · exact .inl rfl
                · exact .inr ⟨q, hrest, rfl⟩
              · split at hq
                · rcases List.mem_cons.mp hq with hHead | hrest
                  · rw [hHead]; exact .inr ⟨a, List.mem_cons_self, rfl⟩
                  · rcases iha q hrest with h1 | ⟨w, hw, hEq⟩
                    · exact .inl h1
                    · exact .inr ⟨w, List.mem_cons_of_mem _ hw, hEq⟩
                · rcases List.mem_cons.mp hq with hHead | hrest
                  · rw [hHead]; exact .inr ⟨a, List.mem_cons_self, rfl⟩
                  · exact .inr ⟨q, List.mem_cons_of_mem _ hrest, rfl⟩
          rcases hKeyMem tl z hz with hEq | ⟨w, hw, hEq⟩
          · rw [hEq]; exact hgt
          · rw [← hEq]; exact hHd w hw
        · rcases List.mem_cons.mp hx with rfl | hmem
          · exact hLhd
          · exact hRec.2 x hmem
      · refine ⟨List.pairwise_cons.mpr ⟨fun z hz => hHd z hz, hTl⟩, fun x hx => ?_⟩
        rcases List.mem_cons.mp hx with rfl | hmem
        · exact mergeLabels_pairwise hLhd (sortLabels_pairwise _)
        · exact cm.2 x (List.mem_cons_of_mem _ hmem)

/-- `normalize` ALWAYS produces a `Canonical` multimap (strictly ascending
unique `RecordKey`s and sorted labels). -/
theorem normalize_canonical (records : List Record) : Canonical (normalize records) := by
  have step : ∀ (rs : List Record) (acc : Multimap), Canonical acc →
      Canonical (rs.foldl (fun m r => insert r m) acc) := by
    intro rs
    induction rs with
    | nil => intro acc h; exact h
    | cons r rest ih =>
      intro acc h
      exact ih (insert r acc) (insert_canonical h r)
  exact step records [] ⟨List.Pairwise.nil, fun _ h => by cases h⟩

/-- Every input record's `RecordKey` is preserved in `normalize records`. -/
theorem mem_normalize {records : List Record} {rk : RecordKey} :
    (∃ r ∈ normalize records, r.rkey = rk) ↔ ∃ r ∈ records, r.rkey = rk := by
  have insKey : ∀ (m : Multimap) (x : Record),
      (∃ r ∈ insert x m, r.rkey = rk) ↔ x.rkey = rk ∨ ∃ r ∈ m, r.rkey = rk := by
    intro m x
    induction m with
    | nil => simp [insert]
    | cons hd tl ih =>
      unfold insert
      split
      · simp only [List.mem_cons, exists_eq_or_imp]
      · rename_i h1
        split
        · simp only [List.mem_cons, exists_eq_or_imp, ih]
          constructor
          · rintro (h | h | h); exact .inr (.inl h); exact .inl h; exact .inr (.inr h)
          · rintro (h | h | h); exact .inr (.inl h); exact .inl h; exact .inr (.inr h)
        · rename_i h2
          have hEq : x.rkey = hd.rkey := by
            rcases RecordKey.lt_trichotomy x.rkey hd.rkey with c1 | c2 | c3
            · exact absurd c1 h1
            · exact c2
            · exact absurd c3 h2
          simp only [List.mem_cons, exists_eq_or_imp, hEq]
          constructor
          · rintro (h | h); exact .inl h; exact .inr (.inr h)
          · rintro (h | h | h); exact .inl h; exact .inl h; exact .inr h
  have foldKey : ∀ (rs : List Record) (acc : Multimap),
      (∃ r ∈ rs.foldl (fun m x => insert x m) acc, r.rkey = rk) ↔
        (∃ r ∈ rs, r.rkey = rk) ∨ (∃ r ∈ acc, r.rkey = rk) := by
    intro rs
    induction rs with
    | nil => intro acc; simp
    | cons x xs ih =>
      intro acc
      simp only [List.foldl_cons, ih, insKey, List.mem_cons, exists_eq_or_imp]
      constructor
      · rintro (h | h | h); exact .inl (.inr h); exact .inl (.inl h); exact .inr h
      · rintro ((h | h) | h); exact .inr (.inl h); exact .inl h; exact .inr (.inr h)
  simpa [normalize] using foldKey records []

/-- Two `Canonical` multimaps with identical `findKey` mappings are equal. -/
theorem canonical_ext_findKey {a b : Multimap} (ca : Canonical a) (cb : Canonical b)
    (same : ∀ rk, findKey a rk = findKey b rk) : a = b := by
  have find_cons : ∀ (hd : Record) (tl : Multimap),
      findKey (hd :: tl) hd.rkey = some hd.val := by
    intro hd tl; simp [findKey]
  have find_lt_none : ∀ (m : Multimap) (rk : RecordKey),
      (∀ z ∈ m, rk.lt z.rkey = true) → findKey m rk = none := by
    intro m rk hAll
    unfold findKey
    have hNone : m.find? (fun r => r.rkey == rk) = none := by
      induction m with
      | nil => rfl
      | cons x xs ih =>
        have hlt := hAll x List.mem_cons_self
        have hNe : x.rkey ≠ rk := fun h => by rw [h, RecordKey.lt_irrefl] at hlt; cases hlt
        simp [beq_false_of_ne hNe, ih fun z hz => hAll z (List.mem_cons_of_mem _ hz)]
    simp [hNone]
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons y ys =>
      have h := same y.rkey
      simp [findKey] at h
  | cons x xs ih =>
    cases b with
    | nil =>
      have h := same x.rkey
      simp [findKey] at h
    | cons y ys =>
      have ⟨hx, cxs⟩ := List.pairwise_cons.mp ca.1
      have ⟨hy, cys⟩ := List.pairwise_cons.mp cb.1
      have hCxs : Canonical xs := ⟨cxs, fun r hr => ca.2 r (List.mem_cons_of_mem _ hr)⟩
      have hCys : Canonical ys := ⟨cys, fun r hr => cb.2 r (List.mem_cons_of_mem _ hr)⟩
      have hKeyEq : x.rkey = y.rkey := by
        rcases RecordKey.lt_trichotomy x.rkey y.rkey with hlt | hEq | hgt
        · have hSome := find_cons x xs
          have hNone := find_lt_none (y :: ys) x.rkey (fun z hz => by
            rcases List.mem_cons.mp hz with rfl | htl
            · exact hlt
            · exact RecordKey.lt_trans hlt (hy z htl))
          have := same x.rkey
          rw [hSome, hNone] at this; cases this
        · exact hEq
        · have hSome := find_cons y ys
          have hNone := find_lt_none (x :: xs) y.rkey (fun z hz => by
            rcases List.mem_cons.mp hz with rfl | htl
            · exact hgt
            · exact RecordKey.lt_trans hgt (hx z htl))
          have := same y.rkey
          rw [hNone, hSome] at this; cases this
      have hValEq : x.val = y.val := by
        have h := same x.rkey
        rw [find_cons x xs, hKeyEq, find_cons y ys] at h
        exact Option.some.inj h
      have hRecEq : x = y := by cases x; cases y; simp only at hKeyEq hValEq; subst hKeyEq; subst hValEq; rfl
      subst hRecEq
      congr 1
      refine ih hCxs hCys fun rk => ?_
      by_cases hEq : rk = x.rkey
      · subst hEq
        rw [find_lt_none xs x.rkey hx, find_lt_none ys x.rkey hy]
      · have hNe : (x.rkey == rk) = false := beq_false_of_ne (fun h => hEq h.symm)
        have h := same rk
        simpa [findKey, List.find?_cons, hNe] using h

private theorem findKey_merge {a b : Multimap} (ca : Canonical a) (cb : Canonical b)
    (rk : RecordKey) :
    findKey (merge a b) rk =
      match findKey a rk, findKey b rk with
      | some va, some vb => some (mergeValue va vb)
      | some va, none => some va
      | none, some vb => some vb
      | none, none => none := by
  have find_lt_none : ∀ (m : Multimap) (k : RecordKey),
      (∀ z ∈ m, k.lt z.rkey = true) → findKey m k = none := by
    intro m k hAll
    unfold findKey
    have hNone : m.find? (fun r => r.rkey == k) = none := by
      induction m with
      | nil => rfl
      | cons z zs ih =>
        have hlt := hAll z List.mem_cons_self
        have hNe : z.rkey ≠ k := fun h => by rw [h, RecordKey.lt_irrefl] at hlt; cases hlt
        simp [beq_false_of_ne hNe, ih fun w hw => hAll w (List.mem_cons_of_mem _ hw)]
    simp [hNone]
  induction a generalizing b with
  | nil =>
    simp only [merge, findKey, List.find?_nil, Option.map_none]
    cases b.find? (fun r => r.rkey == rk) <;> rfl
  | cons x xs ihx =>
    induction b with
    | nil =>
      simp only [merge, findKey, List.find?_nil, Option.map_none]
      cases (x :: xs).find? (fun r => r.rkey == rk) <;> rfl
    | cons y ys ihy =>
      have ⟨hx, cxs⟩ := List.pairwise_cons.mp ca.1
      have ⟨hy, cys⟩ := List.pairwise_cons.mp cb.1
      have hCxs : Canonical xs := ⟨cxs, fun r hr => ca.2 r (List.mem_cons_of_mem _ hr)⟩
      have hCys : Canonical ys := ⟨cys, fun r hr => cb.2 r (List.mem_cons_of_mem _ hr)⟩
      unfold merge
      split
      · rename_i hxy
        by_cases hEq : x.rkey = rk
        · subst hEq
          have hNoneB : findKey (y :: ys) x.rkey = none := find_lt_none (y :: ys) x.rkey (fun z hz => by
            rcases List.mem_cons.mp hz with rfl | htl
            · exact hxy
            · exact RecordKey.lt_trans hxy (hy z htl))
          rw [hNoneB]; simp [findKey]
        · have hNe : (x.rkey == rk) = false := beq_false_of_ne hEq
          have hRec := ihx hCxs cb
          simpa [findKey, List.find?_cons, hNe] using hRec
      · rename_i hnotxy
        split
        · rename_i hyx
          by_cases hEq : y.rkey = rk
          · subst hEq
            have hNoneA : findKey (x :: xs) y.rkey = none := find_lt_none (x :: xs) y.rkey (fun z hz => by
              rcases List.mem_cons.mp hz with rfl | htl
              · exact hyx
              · exact RecordKey.lt_trans hyx (hx z htl))
            rw [hNoneA]; simp [findKey]
          · have hNe : (y.rkey == rk) = false := beq_false_of_ne hEq
            have hRec := ihy hCys
            simpa [findKey, List.find?_cons, hNe] using hRec
        · rename_i hnotyx
          have hSame : x.rkey = y.rkey := by
            rcases RecordKey.lt_trichotomy x.rkey y.rkey with h1 | h2 | h3
            · exact absurd h1 hnotxy
            · exact h2
            · exact absurd h3 hnotyx
          by_cases hEq : x.rkey = rk
          · subst hEq
            simp [findKey, hSame]
          · have hNeX : (x.rkey == rk) = false := beq_false_of_ne hEq
            have hNeY : (y.rkey == rk) = false := beq_false_of_ne (by rw [← hSame]; exact hEq)
            have hRec := ihx hCxs hCys
            simpa [findKey, List.find?_cons, hNeX, hNeY] using hRec

/-- Two multimaps are `KeyCompatible` if every `RecordKey` appearing in both
carries compatible immutable payload fields (guaranteed whenever `variantId`
commits to the payload). -/
def KeyCompatible (a b : Multimap) : Prop :=
  ∀ rk va vb, findKey a rk = some va → findKey b rk = some vb → va.Compatible vb

private theorem findKey_labels_pairwise {m : Multimap} (cm : Canonical m) {rk : RecordKey}
    {v : EntryValue} (found : findKey m rk = some v) :
    v.originClaims.Pairwise fun x y => labelLt x y = true := by
  unfold findKey at found
  cases hf : m.find? (fun r => r.rkey == rk) with
  | none => rw [hf] at found; cases found
  | some r =>
    rw [hf] at found; cases found
    exact cm.2 r (List.mem_of_find?_eq_some hf)

/-- Conflict-free merge is associative on canonical multimaps. -/
theorem merge_assoc {a b c : Multimap} (ca : Canonical a) (cb : Canonical b) (cc : Canonical c) :
    merge (merge a b) c = merge a (merge b c) := by
  refine canonical_ext_findKey (merge_canonical (merge_canonical ca cb) cc)
    (merge_canonical ca (merge_canonical cb cc)) fun rk => ?_
  rw [findKey_merge (merge_canonical ca cb) cc, findKey_merge ca cb,
    findKey_merge ca (merge_canonical cb cc), findKey_merge cb cc]
  cases ha : findKey a rk with
  | none => cases hb : findKey b rk <;> cases hc : findKey c rk <;> rfl
  | some va =>
    cases hb : findKey b rk with
    | none => cases hc : findKey c rk <;> rfl
    | some vb =>
      cases hc : findKey c rk with
      | none => rfl
      | some vc =>
        have pla := findKey_labels_pairwise ca ha
        have plb := findKey_labels_pairwise cb hb
        have plc := findKey_labels_pairwise cc hc
        simp only [mergeValue, Option.some.injEq]
        have hLabs : mergeLabels (mergeLabels va.originClaims vb.originClaims) vc.originClaims =
            mergeLabels va.originClaims (mergeLabels vb.originClaims vc.originClaims) := by
          refine labels_pairwise_ext (mergeLabels_pairwise (mergeLabels_pairwise pla plb) plc)
            (mergeLabels_pairwise pla (mergeLabels_pairwise plb plc)) fun l => ?_
          simp only [mem_mergeLabels]; exact or_assoc
        have hMin : min (min va.attestedAt vb.attestedAt) vc.attestedAt =
            min va.attestedAt (min vb.attestedAt vc.attestedAt) := Nat.min_assoc _ _ _
        rw [hLabs, hMin]

/-- Filtering a `Canonical` multimap by `(ns, key)` preserves `Canonical`. -/
theorem lookup_canonical {m : Multimap} (cm : Canonical m) (ns key : Bytes) :
    Canonical (lookup m ns key) :=
  ⟨List.Pairwise.filter _ cm.1, fun r hr => cm.2 r (List.mem_filter.mp hr).1⟩

/-- Pointwise `findKey` characterization of `lookup m ns key`. -/
theorem findKey_lookup (m : Multimap) (ns key : Bytes) (rk : RecordKey) :
    findKey (lookup m ns key) rk =
      if rk.ns == ns && rk.key == key then findKey m rk else none := by
  induction m with
  | nil => simp [lookup, findKey]
  | cons x xs ih =>
    unfold lookup findKey at ih ⊢
    simp only [List.filter_cons]
    by_cases hMatch : (x.rkey.ns == ns && x.rkey.key == key) = true
    · simp only [hMatch, ite_true, List.find?_cons]
      by_cases hEq : x.rkey = rk
      · subst hEq
        simp [hMatch]
      · have hNe : (x.rkey == rk) = false := beq_false_of_ne hEq
        simp only [hNe, ih]
    · have hFalse : (x.rkey.ns == ns && x.rkey.key == key) = false :=
        Bool.eq_false_iff.mpr hMatch
      simp only [hFalse, Bool.false_eq_true, ite_false]
      by_cases hRk : (rk.ns == ns && rk.key == key) = true
      · have hNe : x.rkey ≠ rk := fun hEq => by rw [hEq, hRk] at hFalse; cases hFalse
        have hNeB : (x.rkey == rk) = false := beq_false_of_ne hNe
        simp only [List.find?_cons, hNeB, ih, hRk, ite_true]
      · have hRkF : (rk.ns == ns && rk.key == key) = false := Bool.eq_false_iff.mpr hRk
        simpa [hRkF] using ih

/-- **Lazy Per-Key Merge Lemma:** Looking up `(ns, key)` in `merge a b` equals
merging `lookup a ns key` with `lookup b ns key` — readers never need to
download or merge unrelated keys in `a` (e.g., full L1)! -/
theorem lookup_merge_eq {a b : Multimap} (ca : Canonical a) (cb : Canonical b) (ns key : Bytes) :
    lookup (merge a b) ns key = merge (lookup a ns key) (lookup b ns key) := by
  refine canonical_ext_findKey (lookup_canonical (merge_canonical ca cb) ns key)
    (merge_canonical (lookup_canonical ca ns key) (lookup_canonical cb ns key)) fun rk => ?_
  rw [findKey_lookup, findKey_merge (lookup_canonical ca ns key) (lookup_canonical cb ns key),
    findKey_merge ca cb, findKey_lookup, findKey_lookup]
  by_cases hMatch : (rk.ns == ns && rk.key == key) = true
  · simp [hMatch]
  · have hF : (rk.ns == ns && rk.key == key) = false := Bool.eq_false_iff.mpr hMatch
    simp [hF]

private theorem findKey_insert {m : Multimap} (cm : Canonical m) (r : Record) (rk : RecordKey) :
    findKey (insert r m) rk =
      let rVal := { r.val with originClaims := sortLabels r.val.originClaims }
      if r.rkey = rk then
        match findKey m rk with
        | some vm => some (mergeValue vm rVal)
        | none => some rVal
      else findKey m rk := by
  have find_lt_none : ∀ (xs : Multimap) (k : RecordKey),
      (∀ z ∈ xs, k.lt z.rkey = true) → findKey xs k = none := by
    intro xs k hAll
    unfold findKey
    have hNone : xs.find? (fun z => z.rkey == k) = none := by
      induction xs with
      | nil => rfl
      | cons z zs ih =>
        have hlt := hAll z List.mem_cons_self
        have hNe : z.rkey ≠ k := fun h => by rw [h, RecordKey.lt_irrefl] at hlt; cases hlt
        simp [beq_false_of_ne hNe, ih fun w hw => hAll w (List.mem_cons_of_mem _ hw)]
    simp [hNone]
  induction m with
  | nil =>
    by_cases hEq : r.rkey = rk
    · subst hEq; simp [insert, findKey]
    · simp [insert, findKey, beq_false_of_ne hEq, hEq]
  | cons hd tl ih =>
    have ⟨hHd, hTl⟩ := List.pairwise_cons.mp cm.1
    have cTl : Canonical tl := ⟨hTl, fun z hz => cm.2 z (List.mem_cons_of_mem _ hz)⟩
    unfold insert
    split
    · rename_i hlt
      by_cases hEq : r.rkey = rk
      · subst hEq
        have hNone : findKey (hd :: tl) r.rkey = none := find_lt_none (hd :: tl) r.rkey fun z hz => by
          rcases List.mem_cons.mp hz with rfl | hmem
          · exact hlt
          · exact RecordKey.lt_trans hlt (hHd z hmem)
        rw [hNone]
        simp [findKey]
      · simp [findKey, beq_false_of_ne hEq, hEq]
    · rename_i hNotLt
      split
      · rename_i hGt
        by_cases hHdEq : hd.rkey = rk
        · subst hHdEq
          have hNe : r.rkey ≠ hd.rkey := fun h => by rw [h, RecordKey.lt_irrefl] at hGt; cases hGt
          simp [findKey, hNe]
        · have hHdNe : (hd.rkey == rk) = false := beq_false_of_ne hHdEq
          have hRec := ih cTl
          simpa [findKey, List.find?_cons, hHdNe] using hRec
      · rename_i hNotGt
        have hSame : r.rkey = hd.rkey := by
          rcases RecordKey.lt_trichotomy r.rkey hd.rkey with c1 | c2 | c3
          · exact absurd c1 hNotLt
          · exact c2
          · exact absurd c3 hNotGt
        by_cases hEq : r.rkey = rk
        · subst hEq
          simp [findKey, ← hSame]
        · have hHdNe : (hd.rkey == rk) = false := beq_false_of_ne (by rw [← hSame]; exact hEq)
          simp [findKey, hHdNe, hEq]

/-- Per-key lookup commutes with single-record canonical insertion. -/
theorem lookup_insert_eq {m : Multimap} (cm : Canonical m) (r : Record) (ns key : Bytes) :
    lookup (insert r m) ns key =
      if r.rkey.ns == ns && r.rkey.key == key then insert r (lookup m ns key)
      else lookup m ns key := by
  by_cases hR : (r.rkey.ns == ns && r.rkey.key == key) = true
  · simp only [hR, ite_true]
    refine canonical_ext_findKey (lookup_canonical (insert_canonical cm r) ns key)
      (insert_canonical (lookup_canonical cm ns key) r) fun rk => ?_
    rw [findKey_lookup, findKey_insert (lookup_canonical cm ns key) r rk,
      findKey_insert cm r rk, findKey_lookup]
    by_cases hEq : r.rkey = rk
    · subst hEq; simp [hR]
    · by_cases hRk : (rk.ns == ns && rk.key == key) = true
      · simp [hEq, hRk]
      · have hRkF : (rk.ns == ns && rk.key == key) = false := Bool.eq_false_iff.mpr hRk
        simp [hEq, hRkF]
  · have hRF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hR
    simp only [hRF, Bool.false_eq_true, ite_false]
    refine canonical_ext_findKey (lookup_canonical (insert_canonical cm r) ns key)
      (lookup_canonical cm ns key) fun rk => ?_
    rw [findKey_lookup, findKey_insert cm r rk, findKey_lookup]
    by_cases hRk : (rk.ns == ns && rk.key == key) = true
    · have hNe : r.rkey ≠ rk := fun h => by rw [h, hRk] at hRF; cases hRF
      simp [hRk, hNe]
    · have hRkF : (rk.ns == ns && rk.key == key) = false := Bool.eq_false_iff.mpr hRk
      simp [hRkF]

/-- Per-key lookup commutes with `normalize`, so readers only normalize L0
records matching `(ns, key)`. -/
theorem lookup_normalize_eq (records : List Record) (ns key : Bytes) :
    lookup (normalize records) ns key =
      normalize (records.filter fun r => r.rkey.ns == ns && r.rkey.key == key) := by
  have foldAux : ∀ (rs : List Record) (acc : Multimap), Canonical acc →
      lookup (rs.foldl (fun m r => insert r m) acc) ns key =
        (rs.filter fun r => r.rkey.ns == ns && r.rkey.key == key).foldl
          (fun m r => insert r m) (lookup acc ns key) := by
    intro rs
    induction rs with
    | nil => intro _ _; rfl
    | cons x xs ih =>
      intro acc cAcc
      simp only [List.foldl_cons, List.filter_cons]
      rw [ih (insert x acc) (insert_canonical cAcc x), lookup_insert_eq cAcc x ns key]
      by_cases hX : (x.rkey.ns == ns && x.rkey.key == key) = true
      · simp [hX]
      · have hXF : (x.rkey.ns == ns && x.rkey.key == key) = false := Bool.eq_false_iff.mpr hX
        simp [hXF]
  simpa [normalize, lookup] using foldAux records [] ⟨List.Pairwise.nil, fun _ h => by cases h⟩

/-- Conflict-free merge is commutative on key-compatible canonical multimaps. -/
theorem merge_comm {a b : Multimap} (ca : Canonical a) (cb : Canonical b)
    (compat : KeyCompatible a b) : merge a b = merge b a := by
  refine canonical_ext_findKey (merge_canonical ca cb) (merge_canonical cb ca) fun rk => ?_
  rw [findKey_merge ca cb, findKey_merge cb ca]
  cases ha : findKey a rk with
  | none => cases hb : findKey b rk <;> rfl
  | some va =>
    cases hb : findKey b rk with
    | none => rfl
    | some vb =>
      have pla := findKey_labels_pairwise ca ha
      have plb := findKey_labels_pairwise cb hb
      have ⟨hC, hU, hT, hM, hK⟩ := compat rk va vb ha hb
      have hLabs : mergeLabels va.originClaims vb.originClaims =
          mergeLabels vb.originClaims va.originClaims := by
        refine labels_pairwise_ext (mergeLabels_pairwise pla plb) (mergeLabels_pairwise plb pla)
          fun l => ?_
        simp only [mem_mergeLabels]; exact or_comm
      have hMin : min va.attestedAt vb.attestedAt = min vb.attestedAt va.attestedAt :=
        Nat.min_comm _ _
      cases va; cases vb
      simp only at hC hU hT hM hK hLabs hMin
      simp [mergeValue, hC, hU, hT, hM, hK, hLabs, hMin]

/-- Conflict-free merge is idempotent on canonical multimaps. -/
theorem merge_idem {a : Multimap} (ca : Canonical a) : merge a a = a := by
  refine canonical_ext_findKey (merge_canonical ca ca) ca fun rk => ?_
  rw [findKey_merge ca ca]
  cases ha : findKey a rk with
  | none => rfl
  | some va =>
    have pla := findKey_labels_pairwise ca ha
    have hLabs : mergeLabels va.originClaims va.originClaims = va.originClaims := by
      refine labels_pairwise_ext (mergeLabels_pairwise pla pla) pla fun l => ?_
      simp [mem_mergeLabels]
    have hMin : min va.attestedAt va.attestedAt = va.attestedAt := Nat.min_self _
    simp [mergeValue, hLabs, hMin]

/-- Empty multimap is left identity for `merge`. -/
theorem merge_empty_left (a : Multimap) : merge [] a = a := by simp [merge]

/-- Empty multimap is right identity for `merge`. -/
theorem merge_empty_right (a : Multimap) : merge a [] = a := by cases a <;> simp [merge]

/-- Multiple non-bit-identical realizations for the same `(ns, key)` (carrying
distinct `variantId`s) coexist without conflict under `merge`. -/
theorem coexistence {a b : Multimap}
    {r₁ r₂ : Record} (h₁ : r₁ ∈ a) (h₂ : r₂ ∈ b)
    (sameNs : r₁.rkey.ns = r₂.rkey.ns) (sameKey : r₁.rkey.key = r₂.rkey.key)
    (diffVid : r₁.rkey.variantId ≠ r₂.rkey.variantId) :
    (∃ x ∈ lookup (merge a b) r₁.rkey.ns r₁.rkey.key, x.rkey = r₁.rkey) ∧
      (∃ y ∈ lookup (merge a b) r₁.rkey.ns r₁.rkey.key, y.rkey = r₂.rkey) ∧
      r₁.rkey ≠ r₂.rkey := by
  have hNe : r₁.rkey ≠ r₂.rkey := fun h => diffVid (congrArg RecordKey.variantId h)
  have ⟨x, hxMem, hxKey⟩ := (mem_keys_merge (a := a) (b := b) (rk := r₁.rkey)).mpr (.inl ⟨r₁, h₁, rfl⟩)
  have ⟨y, hyMem, hyKey⟩ := (mem_keys_merge (a := a) (b := b) (rk := r₂.rkey)).mpr (.inr ⟨r₂, h₂, rfl⟩)
  refine ⟨⟨x, List.mem_filter.mpr ⟨hxMem, by simp [hxKey]⟩, hxKey⟩,
    ⟨y, List.mem_filter.mpr ⟨hyMem, by simp [hyKey, sameNs, sameKey]⟩, hyKey⟩, hNe⟩

/-- Canonical multimap Prolly tree shape uniqueness: equal canonical multimaps
yield identical Prolly tree shapes over their encoded primary keys. -/
theorem prolly_shape_unique (p : Prolly.Profile) {a b : Multimap}
    (ca : Canonical a) (cb : Canonical b) (same : ∀ rk, findKey a rk = findKey b rk) :
    Prolly.build p (a.map fun r => primaryKeyBytes r.rkey) =
      Prolly.build p (b.map fun r => primaryKeyBytes r.rkey) := by
  rw [canonical_ext_findKey ca cb same]

/-! ## Selective, Canonically Sorted Secondary Inverted Index (`by-label/`) -/

/-- One secondary inverted-index entry `(labelKey, labelValue, recordKey)`. -/
structure SecondaryEntry where
  labelKey : Bytes
  labelValue : Bytes
  rkey : RecordKey
  deriving DecidableEq, Repr

/-- Whether a `SecondaryEntry` is `0x00`-free on label key, label value, and
primary key so `secondaryKeyBytes` is injective and order-preserving. -/
def SecondaryEntry.valid (e : SecondaryEntry) : Bool :=
  !e.labelKey.contains 0x00 && !e.labelValue.contains 0x00 && e.rkey.valid

/-- Strict total order on `SecondaryEntry`: `(labelKey, labelValue, rkey)`. -/
def SecondaryEntry.lt (a b : SecondaryEntry) : Bool :=
  labelLt (a.labelKey, a.labelValue) (b.labelKey, b.labelValue) ||
    (decide (a.labelKey = b.labelKey) && decide (a.labelValue = b.labelValue) && a.rkey.lt b.rkey)

private theorem SecondaryEntry.lt_trans {a b c : SecondaryEntry}
    (ab : a.lt b = true) (bc : b.lt c = true) : a.lt c = true := by
  simp only [SecondaryEntry.lt, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at ab bc ⊢
  rcases ab with h1 | ⟨⟨h1, h2⟩, h3⟩ <;> rcases bc with g1 | ⟨⟨g1, g2⟩, g3⟩
  · exact .inl (labelLt_trans h1 g1)
  · exact .inl (by rw [← g1, ← g2]; exact h1)
  · exact .inl (by rw [h1, h2]; exact g1)
  · exact .inr ⟨⟨h1.trans g1, h2.trans g2⟩, RecordKey.lt_trans h3 g3⟩

/-- `secondaryKeyBytes` is injective on valid `0x00`-free `SecondaryEntry`s. -/
theorem secondaryKeyBytes_injective {a b : SecondaryEntry}
    (va : a.valid = true) (vb : b.valid = true)
    (same : secondaryKeyBytes a.labelKey a.labelValue a.rkey =
      secondaryKeyBytes b.labelKey b.labelValue b.rkey) : a = b := by
  simp only [SecondaryEntry.valid, RecordKey.valid, Bool.and_eq_true, Bool.not_eq_true',
    beq_iff_eq] at va vb
  have hka := not_mem_of_contains_false va.1.1
  have hva := not_mem_of_contains_false va.1.2
  have hna := not_mem_of_contains_false (Wal.validCatalogNamespace_no_nul va.2.1.1)
  have hya := not_mem_of_contains_false va.2.1.2
  have hkb := not_mem_of_contains_false vb.1.1
  have hvb := not_mem_of_contains_false vb.1.2
  have hnb := not_mem_of_contains_false (Wal.validCatalogNamespace_no_nul vb.2.1.1)
  have hyb := not_mem_of_contains_false vb.2.1.2
  unfold secondaryKeyBytes at same
  have h0 : a.labelKey ++ 0x00 :: (a.labelValue ++ 0x00 :: (a.rkey.ns ++ 0x00 :: (a.rkey.key ++ 0x00 :: a.rkey.variantId.bytes))) =
      b.labelKey ++ 0x00 :: (b.labelValue ++ 0x00 :: (b.rkey.ns ++ 0x00 :: (b.rkey.key ++ 0x00 :: b.rkey.variantId.bytes))) := by
    have hPre : (ascii "by-label" ++ [0x00]) ++ (a.labelKey ++ 0x00 :: (a.labelValue ++ 0x00 :: (a.rkey.ns ++ 0x00 :: (a.rkey.key ++ 0x00 :: a.rkey.variantId.bytes)))) =
        (ascii "by-label" ++ [0x00]) ++ (b.labelKey ++ 0x00 :: (b.labelValue ++ 0x00 :: (b.rkey.ns ++ 0x00 :: (b.rkey.key ++ 0x00 :: b.rkey.variantId.bytes)))) := by
      simpa [List.append_assoc] using same
    exact List.append_cancel_left hPre
  have ⟨hk, h1⟩ := Ident.zero_terminated_injective hka hkb h0
  have ⟨hv, h2⟩ := Ident.zero_terminated_injective hva hvb h1
  have ⟨hns, h3⟩ := Ident.zero_terminated_injective hna hnb h2
  have ⟨hkey, hvid⟩ := Ident.zero_terminated_injective hya hyb h3
  cases a with | mk lk₁ lv₁ rk₁ =>
  cases b with | mk lk₂ lv₂ rk₂ =>
  cases rk₁ with | mk ns₁ k₁ v₁ =>
  cases rk₂ with | mk ns₂ k₂ v₂ =>
  cases v₁; cases v₂
  simp only at hk hv hns hkey hvid
  subst hk; subst hv; subst hns; subst hkey; subst hvid; rfl

/-- `secondaryKeyBytes` is strictly order-isomorphic to `SecondaryEntry.lt` on
valid `0x00`-free entries (closing `by-label/` prefix-scan injection). -/
theorem secondaryKeyBytes_lt_iff {a b : SecondaryEntry}
    (va : a.valid = true) (vb : b.valid = true) :
    a.lt b = true ↔
      secondaryKeyBytes a.labelKey a.labelValue a.rkey <
        secondaryKeyBytes b.labelKey b.labelValue b.rkey := by
  simp only [SecondaryEntry.valid, RecordKey.valid, Bool.and_eq_true, Bool.not_eq_true',
    beq_iff_eq] at va vb
  have hka := not_mem_of_contains_false va.1.1
  have hva := not_mem_of_contains_false va.1.2
  have hna := not_mem_of_contains_false (Wal.validCatalogNamespace_no_nul va.2.1.1)
  have hya := not_mem_of_contains_false va.2.1.2
  have hkb := not_mem_of_contains_false vb.1.1
  have hvb := not_mem_of_contains_false vb.1.2
  have hnb := not_mem_of_contains_false (Wal.validCatalogNamespace_no_nul vb.2.1.1)
  have hyb := not_mem_of_contains_false vb.2.1.2
  unfold secondaryKeyBytes
  have hAssoc : ∀ e : SecondaryEntry,
      ascii "by-label" ++ [0x00] ++ e.labelKey ++ [0x00] ++ e.labelValue ++ [0x00] ++
          e.rkey.ns ++ [0x00] ++ e.rkey.key ++ [0x00] ++ e.rkey.variantId.bytes =
        (ascii "by-label" ++ [0x00]) ++
          (e.labelKey ++ 0x00 :: (e.labelValue ++ 0x00 :: (e.rkey.ns ++ 0x00 :: (e.rkey.key ++ 0x00 :: e.rkey.variantId.bytes)))) := by
    intro e; simp [List.append_assoc]
  rw [hAssoc a, hAssoc b, append_lt_iff_left, zero_delim_lt_iff hka hkb,
    zero_delim_lt_iff hva hvb, zero_delim_lt_iff hna hnb, zero_delim_lt_iff hya hyb]
  simp only [SecondaryEntry.lt, labelLt, RecordKey.lt, Bool.or_eq_true, Bool.and_eq_true,
    decide_eq_true_eq]
  constructor
  · rintro ((hk | ⟨hk, hv⟩) | ⟨⟨hk, hv⟩, hns | ⟨hns, hkey | ⟨hkey, hvid⟩⟩⟩)
    · exact .inl hk
    · exact .inr ⟨hk, .inl hv⟩
    · exact .inr ⟨hk, .inr ⟨hv, .inl hns⟩⟩
    · exact .inr ⟨hk, .inr ⟨hv, .inr ⟨hns, .inl hkey⟩⟩⟩
    · exact .inr ⟨hk, .inr ⟨hv, .inr ⟨hns, .inr ⟨hkey, hvid⟩⟩⟩⟩
  · rintro (hk | ⟨hk, hv | ⟨hv, hns | ⟨hns, hkey | ⟨hkey, hvid⟩⟩⟩⟩)
    · exact .inl (.inl hk)
    · exact .inl (.inr ⟨hk, hv⟩)
    · exact .inr ⟨⟨hk, hv⟩, .inl hns⟩
    · exact .inr ⟨⟨hk, hv⟩, .inr ⟨hns, .inl hkey⟩⟩
    · exact .inr ⟨⟨hk, hv⟩, .inr ⟨hns, .inr ⟨hkey, hvid⟩⟩⟩

private def insertSecondary (e : SecondaryEntry) : List SecondaryEntry → List SecondaryEntry
  | [] => [e]
  | hd :: tl =>
    if e.lt hd then e :: hd :: tl
    else if hd.lt e then hd :: insertSecondary e tl
    else hd :: tl

/-- Sorted set-union merge of two canonical secondary index lists. -/
def mergeSecondary : List SecondaryEntry → List SecondaryEntry → List SecondaryEntry
  | [], ys => ys
  | xs, [] => xs
  | x :: xs, y :: ys =>
    if x.lt y then x :: mergeSecondary xs (y :: ys)
    else if y.lt x then y :: mergeSecondary (x :: xs) ys
    else x :: mergeSecondary xs ys

/-- Builds the selective, canonically sorted & deduplicated secondary inverted
index for `m`: emits `by-label/` entries ONLY for label keys listed in
`indexedLabelKeys` (high-selectivity lifecycle/audit labels), avoiding write
amplification on broad low-cardinality labels. -/
def buildSecondaryIndex (indexedLabelKeys : List Bytes) (m : Multimap) : List SecondaryEntry :=
  let raw :=
    m.flatMap fun r =>
      (r.val.originClaims.filter fun kv => decide (kv.1 ∈ indexedLabelKeys)).map fun kv =>
        ⟨kv.1, kv.2, r.rkey⟩
  raw.foldl (fun acc e => insertSecondary e acc) []

private theorem mem_insertSecondary {e x : SecondaryEntry} {xs : List SecondaryEntry} :
    x ∈ insertSecondary e xs ↔ x = e ∨ x ∈ xs := by
  induction xs with
  | nil => simp [insertSecondary]
  | cons hd tl ih =>
    unfold insertSecondary
    split
    · simp [List.mem_cons]
    · rename_i h1
      split
      · simp only [List.mem_cons, ih]
        constructor
        · rintro (rfl | rfl | h); exact .inr (.inl rfl); exact .inl rfl; exact .inr (.inr h)
        · rintro (rfl | rfl | h); exact .inr (.inl rfl); exact .inl rfl; exact .inr (.inr h)
      · rename_i h2
        have hEq : e = hd := by
          obtain ⟨lk₁, lv₁, rk₁⟩ := e
          obtain ⟨lk₂, lv₂, rk₂⟩ := hd
          simp only [SecondaryEntry.lt, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h1 h2
          rcases labelLt_trichotomy (lk₁, lv₁) (lk₂, lv₂) with l1 | l2 | l3
          · exact absurd (.inl l1) h1
          · obtain ⟨rfl, rfl⟩ := Prod.mk.inj l2
            rcases RecordKey.lt_trichotomy rk₁ rk₂ with r1 | rfl | r3
            · exact absurd (.inr ⟨⟨rfl, rfl⟩, r1⟩) h1
            · rfl
            · exact absurd (.inr ⟨⟨rfl, rfl⟩, r3⟩) h2
          · exact absurd (.inl l3) h2
        subst hEq
        simp only [List.mem_cons]
        constructor
        · rintro (rfl | h); exact .inl rfl; exact .inr (.inr h)
        · rintro (rfl | rfl | h); exact .inl rfl; exact .inl rfl; exact .inr h

/-- Soundness and completeness of the selective secondary inverted index. -/
theorem secondaryIndex_sound_complete (indexedLabelKeys : List Bytes) (m : Multimap)
    (e : SecondaryEntry) :
    e ∈ buildSecondaryIndex indexedLabelKeys m ↔
      e.labelKey ∈ indexedLabelKeys ∧
        ∃ r ∈ m, r.rkey = e.rkey ∧ (e.labelKey, e.labelValue) ∈ r.val.originClaims := by
  have foldMem : ∀ (rs acc : List SecondaryEntry),
      e ∈ rs.foldl (fun a x => insertSecondary x a) acc ↔ e ∈ rs ∨ e ∈ acc := by
    intro rs
    induction rs with
    | nil => intro acc; simp
    | cons x xs ih =>
      intro acc
      simp only [List.foldl_cons, ih, mem_insertSecondary, List.mem_cons]
      constructor
      · rintro (h | rfl | h); exact .inl (.inr h); exact .inl (.inl rfl); exact .inr h
      · rintro ((rfl | h) | h); exact .inr (.inl rfl); exact .inl h; exact .inr (.inr h)
  unfold buildSecondaryIndex
  rw [foldMem]
  simp only [List.not_mem_nil, or_false, List.mem_flatMap, List.mem_map, List.mem_filter,
    decide_eq_true_eq]
  constructor
  · rintro ⟨r, hr, kv, ⟨hkv, hIdx⟩, hEq⟩
    cases hEq
    exact ⟨hIdx, r, hr, rfl, hkv⟩
  · rintro ⟨hIdx, r, hr, hRk, hLab⟩
    exact ⟨r, hr, (e.labelKey, e.labelValue), ⟨hLab, hIdx⟩, by cases e; simp [hRk]⟩

/-- Zero write amplification on unindexed low-cardinality labels. -/
theorem unindexed_zero_write_amp (indexedLabelKeys : List Bytes) (m : Multimap)
    {e : SecondaryEntry} (unindexed : e.labelKey ∉ indexedLabelKeys) :
    e ∉ buildSecondaryIndex indexedLabelKeys m := by
  intro mem
  exact unindexed ((secondaryIndex_sound_complete indexedLabelKeys m e).mp mem).1

private theorem insertSecondary_pairwise (e : SecondaryEntry) :
    ∀ {xs : List SecondaryEntry},
      xs.Pairwise (fun a b => a.lt b = true) →
      (insertSecondary e xs).Pairwise (fun a b => a.lt b = true)
  | [], _ => List.pairwise_singleton _ _
  | hd :: tl, hp => by
    unfold insertSecondary
    have ⟨hHd, hTl⟩ := List.pairwise_cons.mp hp
    split
    · rename_i hlt
      refine List.pairwise_cons.mpr ⟨?_, hp⟩
      intro y hy
      rcases List.mem_cons.mp hy with rfl | hyTl
      · exact hlt
      · exact SecondaryEntry.lt_trans hlt (hHd y hyTl)
    · split
      · rename_i hgt
        refine List.pairwise_cons.mpr ⟨?_, insertSecondary_pairwise e hTl⟩
        intro y hy
        rcases mem_insertSecondary.mp hy with rfl | hyTl
        · exact hgt
        · exact hHd y hyTl
      · exact hp

/-- `buildSecondaryIndex` always returns strictly ascending, duplicate-free entries. -/
theorem buildSecondaryIndex_sorted (indexedLabelKeys : List Bytes) (m : Multimap) :
    (buildSecondaryIndex indexedLabelKeys m).Pairwise fun a b => a.lt b = true := by
  have foldPairwise : ∀ (rs acc : List SecondaryEntry),
      acc.Pairwise (fun a b => a.lt b = true) →
      (rs.foldl (fun a x => insertSecondary x a) acc).Pairwise fun a b => a.lt b = true := by
    intro rs
    induction rs with
    | nil => intro _ hp; exact hp
    | cons x xs ih => intro acc hp; exact ih _ (insertSecondary_pairwise x hp)
  exact foldPairwise _ [] List.Pairwise.nil

private theorem findKey_of_mem_canonical {m : Multimap} (cm : Canonical m) {r : Record}
    (mem : r ∈ m) : findKey m r.rkey = some r.val := by
  have hPair := cm.1
  clear cm
  induction m with
  | nil => cases mem
  | cons hd tl ih =>
    have ⟨hHd, hTl⟩ := List.pairwise_cons.mp hPair
    rcases List.mem_cons.mp mem with rfl | hMemTl
    · simp [findKey]
    · have hLt := hHd r hMemTl
      have hNe : (hd.rkey == r.rkey) = false := by
        cases hEq : (hd.rkey == r.rkey) with
        | false => rfl
        | true =>
          rw [beq_iff_eq.mp hEq, RecordKey.lt_irrefl] at hLt; cases hLt
      simp only [findKey, List.find?_cons, hNe]
      exact ih hMemTl hTl

private theorem findKey_some_mem {m : Multimap} {rk : RecordKey} {v : EntryValue}
    (found : findKey m rk = some v) : ∃ r ∈ m, r.rkey = rk ∧ r.val = v := by
  unfold findKey at found
  cases hf : m.find? (fun x => x.rkey == rk) with
  | none => rw [hf] at found; cases found
  | some r =>
    rw [hf] at found
    have hP := List.find?_some hf
    simp only [beq_iff_eq] at hP
    exact ⟨r, List.mem_of_find?_eq_some hf, hP, Option.some.inj (by simpa using found)⟩

/-- Merge homomorphism on secondary inverted indexes (membership): the secondary
index of `merge a b` contains EXACTLY the union of `buildSecondaryIndex a` and
`buildSecondaryIndex b` on canonical multimaps! -/
theorem buildSecondaryIndex_merge_mem (indexedLabelKeys : List Bytes)
    {a b : Multimap} (ca : Canonical a) (cb : Canonical b) (e : SecondaryEntry) :
    e ∈ buildSecondaryIndex indexedLabelKeys (merge a b) ↔
      e ∈ buildSecondaryIndex indexedLabelKeys a ∨ e ∈ buildSecondaryIndex indexedLabelKeys b := by
  rw [secondaryIndex_sound_complete, secondaryIndex_sound_complete, secondaryIndex_sound_complete]
  constructor
  · rintro ⟨hIdx, r, hrMem, hrKey, hLab⟩
    have hFind : findKey (merge a b) r.rkey = some r.val :=
      findKey_of_mem_canonical (merge_canonical ca cb) hrMem
    rw [findKey_merge ca cb] at hFind
    cases ha : findKey a r.rkey with
    | none =>
      rw [ha] at hFind
      cases hb : findKey b r.rkey with
      | none => rw [hb] at hFind; cases hFind
      | some vb =>
        rw [hb] at hFind
        have hValEq : vb = r.val := Option.some.inj hFind
        obtain ⟨rb, hrbMem, hrbKey, hrbVal⟩ := findKey_some_mem hb
        exact .inr ⟨hIdx, rb, hrbMem, hrbKey.trans hrKey, (hrbVal.trans hValEq).symm ▸ hLab⟩
    | some va =>
      rw [ha] at hFind
      cases hb : findKey b r.rkey with
      | none =>
        rw [hb] at hFind
        have hValEq : va = r.val := Option.some.inj hFind
        obtain ⟨ra, hraMem, hraKey, hraVal⟩ := findKey_some_mem ha
        exact .inl ⟨hIdx, ra, hraMem, hraKey.trans hrKey, (hraVal.trans hValEq).symm ▸ hLab⟩
      | some vb =>
        rw [hb] at hFind
        have hValEq : mergeValue va vb = r.val := Option.some.inj hFind
        rw [← hValEq] at hLab
        simp only [mergeValue] at hLab
        rcases mem_mergeLabels.mp hLab with hLa | hLb
        · obtain ⟨ra, hraMem, hraKey, hraVal⟩ := findKey_some_mem ha
          exact .inl ⟨hIdx, ra, hraMem, hraKey.trans hrKey, hraVal.symm ▸ hLa⟩
        · obtain ⟨rb, hrbMem, hrbKey, hrbVal⟩ := findKey_some_mem hb
          exact .inr ⟨hIdx, rb, hrbMem, hrbKey.trans hrKey, hrbVal.symm ▸ hLb⟩
  · rintro (⟨hIdx, ra, hraMem, hraKey, hLab⟩ | ⟨hIdx, rb, hrbMem, hrbKey, hLab⟩)
    · have hFm := findKey_merge ca cb ra.rkey
      rw [findKey_of_mem_canonical ca hraMem] at hFm
      cases hb : findKey b ra.rkey with
      | none =>
        rw [hb] at hFm
        obtain ⟨rm, hrmMem, hrmKey, hrmVal⟩ := findKey_some_mem hFm
        exact ⟨hIdx, rm, hrmMem, hrmKey.trans hraKey, hrmVal.symm ▸ hLab⟩
      | some vb =>
        rw [hb] at hFm
        obtain ⟨rm, hrmMem, hrmKey, hrmVal⟩ := findKey_some_mem hFm
        exact ⟨hIdx, rm, hrmMem, hrmKey.trans hraKey, hrmVal.symm ▸ mem_mergeLabels.mpr (.inl hLab)⟩
    · have hFm := findKey_merge ca cb rb.rkey
      rw [findKey_of_mem_canonical cb hrbMem] at hFm
      cases ha : findKey a rb.rkey with
      | none =>
        rw [ha] at hFm
        obtain ⟨rm, hrmMem, hrmKey, hrmVal⟩ := findKey_some_mem hFm
        exact ⟨hIdx, rm, hrmMem, hrmKey.trans hrbKey, hrmVal.symm ▸ hLab⟩
      | some va =>
        rw [ha] at hFm
        obtain ⟨rm, hrmMem, hrmKey, hrmVal⟩ := findKey_some_mem hFm
        exact ⟨hIdx, rm, hrmMem, hrmKey.trans hrbKey, hrmVal.symm ▸ mem_mergeLabels.mpr (.inr hLab)⟩

/-! ## Unhashed Physical Pack Hints + `pack-dir` Fallback -/

/-- Physical pack location supporting both compacted L1 main-store packs
(`<domain>/packs/<aa>/<id>-<nonce>.pack`) and writer-scoped WAL delta packs
(`<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.pack`). -/
inductive PackLocation where
  | main (domain : Domain) (packId : Digest) (nonce : Bytes)
  | walDelta (domain : Domain) (writer : Bytes) (packId : Digest) (nonce : Bytes)
  deriving DecidableEq, Repr

/-- Disclosure domain that physically owns a `PackLocation`. -/
def PackLocation.domain : PackLocation → Domain
  | .main d _ _ => d
  | .walDelta d _ _ _ => d

/-- Structural validity of a `PackLocation`: valid disclosure domain, valid
writer path segment (for WAL delta packs), 32-byte `packId`, and 16-byte `nonce`.
Enforced in-memory by `resolveObject` as defense-in-depth alongside wire decoding. -/
def PackLocation.valid : PackLocation → Bool
  | .main domain packId nonce =>
    Format.Keys.domainValid domain && (packId.bytes.length == 32) &&
      (nonce.length == Format.Keys.nonceBytes)
  | .walDelta domain writer packId nonce =>
    Format.Keys.domainValid domain && Wal.validWriterName writer &&
      (packId.bytes.length == 32) && (nonce.length == Format.Keys.nonceBytes)

/-- Renders the canonical pack key for a `PackLocation` (L1 main pack or WAL delta pack). -/
def PackLocation.packKey : PackLocation → Bytes
  | .main domain packId nonce => Format.Keys.render (.pack domain packId nonce)
  | .walDelta domain writer packId nonce => (Wal.WalKey.deltaPack domain writer packId nonce).render

/-- Direct physical pack location hint, kept strictly OUTSIDE hashed
`ProllyNodeRef` structure so pack relocation never alters Prolly node digests! -/
structure PackHint where
  location : PackLocation
  offset : Nat
  len : Nat
  deriving DecidableEq, Repr

/-- Renders the canonical pack key for a `PackHint` (L1 main pack or WAL delta pack). -/
def PackHint.packKey (h : PackHint) : Bytes :=
  h.location.packKey

/-- Entry in consolidated `pack-dir/<object_id> -> (location, offset, len)`,
carrying a typed `PackLocation` so domain boundaries are enforced on every read. -/
structure PackDirEntry where
  location : PackLocation
  offset : Nat
  len : Nat
  deriving DecidableEq, Repr

/-- Renders the canonical pack key for a `PackDirEntry`. -/
def PackDirEntry.packKey (e : PackDirEntry) : Bytes :=
  e.location.packKey

/-- Content-hashed Prolly internal node reference: contains ONLY content
identities (never mutable physical pack locations). -/
structure ProllyNodeRef where
  objectId : Digest
  deriving DecidableEq, Repr

/-- Sidecar unhashed hint table mapping `objectId → Option PackHint`. -/
abbrev HintTable := Digest → Option PackHint

/-- Resolves a content-addressed `ProllyNodeRef` for a reader in `readerDomain`
by trying the unhashed sidecar `hints` first (1-RTT direct range read, verified
against `objectId`), falling back to `packDir` only when the hint is absent,
malformed (`!h.location.valid`), disallowed by `Domains.mayReference`, misses,
or fails digest verification.

Enforces BOTH `PackLocation.valid` AND `Domains.mayReference readerDomain
loc.domain = true` on BOTH hints and `packDir` entries so neither malformed
in-memory paths (e.g., traversal in `writer` or wrong-length nonces) nor
cross-domain private pack hints can ever be fetched! -/
def resolveObject (hash : Hash) (kind : Kind) (readerDomain : Domain)
    (hints : HintTable)
    (packDir : Digest → Option PackDirEntry)
    (fetchRange : Bytes → Nat → Nat → Option Bytes)
    (ref : ProllyNodeRef) : Option Bytes :=
  let fast :=
    match hints ref.objectId with
    | none => none
    | some h =>
      if h.location.valid && Domains.mayReference readerDomain h.location.domain then
        Store.verified hash kind ref.objectId (fetchRange h.packKey h.offset h.len)
      else none
  match fast with
  | some bytes => some bytes
  | none =>
    match packDir ref.objectId with
    | none => none
    | some loc =>
      if loc.location.valid && Domains.mayReference readerDomain loc.location.domain then
        Store.verified hash kind ref.objectId (fetchRange loc.packKey loc.offset loc.len)
      else none

/-- `resolveObject` NEVER returns unverified bytes, regardless of stale hints
or corrupted storage responses. -/
theorem resolveObject_verified {hash : Hash} {kind : Kind} {readerDomain : Domain}
    {hints : HintTable} {packDir : Digest → Option PackDirEntry}
    {fetchRange : Bytes → Nat → Nat → Option Bytes} {ref : ProllyNodeRef} {bytes : Bytes}
    (got : resolveObject hash kind readerDomain hints packDir fetchRange ref = some bytes) :
    hash kind bytes = ref.objectId := by
  unfold resolveObject at got
  dsimp only at got
  cases hFast : (match hints ref.objectId with
    | none => none
    | some h =>
      if h.location.valid && Domains.mayReference readerDomain h.location.domain then
        Store.verified hash kind ref.objectId (fetchRange h.packKey h.offset h.len)
      else none) with
  | some b =>
    rw [hFast] at got
    cases got
    cases hHint : hints ref.objectId with
    | none => rw [hHint] at hFast; cases hFast
    | some h =>
      rw [hHint] at hFast
      cases hOk : (h.location.valid && Domains.mayReference readerDomain h.location.domain) with
      | false => simp [hOk] at hFast
      | true =>
        simp only [hOk, ↓reduceIte] at hFast
        exact (Store.verified_eq_some.mp hFast).2
  | none =>
    rw [hFast] at got
    cases hDir : packDir ref.objectId with
    | none => rw [hDir] at got; cases got
    | some loc =>
      rw [hDir] at got
      cases hOk : (loc.location.valid && Domains.mayReference readerDomain loc.location.domain) with
      | false => simp [hOk] at got
      | true =>
        simp only [hOk, ↓reduceIte] at got
        exact (Store.verified_eq_some.mp got).2

/-- **Domain Isolation & Path Validity in `resolveObject`:** If `resolveObject`
returns `some bytes` for a reader in `readerDomain`, the resolved pack location
(whether from `hints` or `packDir`) MUST satisfy BOTH `PackLocation.valid = true`
AND `Domains.mayReference readerDomain loc.domain = true`. -/
theorem resolveObject_respects_domains {hash : Hash} {kind : Kind} {readerDomain : Domain}
    {hints : HintTable} {packDir : Digest → Option PackDirEntry}
    {fetchRange : Bytes → Nat → Nat → Option Bytes} {ref : ProllyNodeRef} {bytes : Bytes}
    (got : resolveObject hash kind readerDomain hints packDir fetchRange ref = some bytes) :
    (∃ h, hints ref.objectId = some h ∧ h.location.valid = true ∧
        Domains.mayReference readerDomain h.location.domain = true) ∨
      (∃ loc, packDir ref.objectId = some loc ∧ loc.location.valid = true ∧
        Domains.mayReference readerDomain loc.location.domain = true) := by
  unfold resolveObject at got
  dsimp only at got
  cases hFast : (match hints ref.objectId with
    | none => none
    | some h =>
      if h.location.valid && Domains.mayReference readerDomain h.location.domain then
        Store.verified hash kind ref.objectId (fetchRange h.packKey h.offset h.len)
      else none) with
  | some b =>
    cases hHint : hints ref.objectId with
    | none => rw [hHint] at hFast; cases hFast
    | some h =>
      rw [hHint] at hFast
      cases hOk : (h.location.valid && Domains.mayReference readerDomain h.location.domain) with
      | false => simp [hOk] at hFast
      | true =>
        simp only [Bool.and_eq_true] at hOk
        exact .inl ⟨h, rfl, hOk.1, hOk.2⟩
  | none =>
    rw [hFast] at got
    cases hDir : packDir ref.objectId with
    | none => rw [hDir] at got; cases got
    | some loc =>
      rw [hDir] at got
      cases hOk : (loc.location.valid && Domains.mayReference readerDomain loc.location.domain) with
      | false => simp [hOk] at got
      | true =>
        simp only [Bool.and_eq_true] at hOk
        exact .inr ⟨loc, rfl, hOk.1, hOk.2⟩

/-- Relocation fallback: if an unhashed hint points to a relocated/deleted pack
(`fetchRange` returns `none`) and `packDir` holds a valid, authorized location
in a permitted domain, `resolveObject` transparently falls back to `packDir` and
returns the verified object bytes without changing `ProllyNodeRef`. -/
theorem resolveObject_relocation_fallback {hash : Hash} {kind : Kind} {readerDomain : Domain}
    {hints : HintTable} {packDir : Digest → Option PackDirEntry}
    {fetchRange : Bytes → Nat → Nat → Option Bytes} {ref : ProllyNodeRef}
    {hint : PackHint} {loc : PackDirEntry} {bytes : Bytes}
    (hasHint : hints ref.objectId = some hint)
    (hintMiss : fetchRange hint.packKey hint.offset hint.len = none)
    (inDir : packDir ref.objectId = some loc)
    (dirValid : loc.location.valid = true)
    (dirAllowed : Domains.mayReference readerDomain loc.location.domain = true)
    (stored : fetchRange loc.packKey loc.offset loc.len = some bytes)
    (validHash : hash kind bytes = ref.objectId) :
    resolveObject hash kind readerDomain hints packDir fetchRange ref = some bytes := by
  unfold resolveObject
  simp only [hasHint, hintMiss, Store.verified_none, ite_self, inDir, dirValid, dirAllowed, stored,
    Store.verified_some, validHash, Bool.and_self, ↓reduceIte]

/-! ## Concrete Canonical `Format.Layout` Wire Codecs & Canonical `multimapRoot` -/

private def labelToValue (l : Label) : Cbor.Value :=
  .array [.bytes l.1, .bytes l.2]

private def labelFromValue : Cbor.Value → Option Label
  | .array [.bytes k, .bytes v] =>
    if !k.contains 0x00 && !v.contains 0x00 then some (k, v) else none
  | _ => none

private theorem labelFromValue_exact : ∀ v l, labelFromValue v = some l → labelToValue l = v := by
  intro v l h
  unfold labelFromValue at h
  split at h
  · split at h
    · cases h; rfl
    · cases h
  · cases h

/-- Concrete canonical CBOR `Format.Layout` for `EntryValue`:
`[contentId(32B), unsignedPayloadHash(32B), writerTokenId(32B), metadata, labels, attestedAt, kindTag]`. -/
def entryValueLayout : Format.Layout EntryValue where
  toValue v := .array [
    Format.digestValue v.contentId,
    Format.digestValue v.unsignedPayloadHash,
    Format.digestValue v.writerTokenId,
    .bytes v.metadata,
    .array (v.originClaims.map labelToValue),
    .uint v.attestedAt,
    .uint v.kind.toNat
  ]
  fromValue
    | .array [cidV, uphV, tokV, .bytes meta_, .array labVs, .uint att, .uint kindTag] =>
      match Format.readDigest cidV, Format.readDigest uphV, Format.readDigest tokV,
          Format.traverse labelFromValue labVs, EntryKind.ofNat? kindTag with
      | some cid, some uph, some tok, some labs, some kind =>
        some ⟨cid, uph, tok, meta_, labs, att, kind⟩
      | _, _, _, _, _ => none
    | _ => none

theorem entryValueLayout_exact : entryValueLayout.Exact := by
  intro v x h
  simp only [entryValueLayout] at h ⊢
  split at h
  · split at h
    · rename_i hCid hUph hTok hLabs hKind
      cases h
      simp only [Format.digestValue_of_readDigest hCid, Format.digestValue_of_readDigest hUph,
        Format.digestValue_of_readDigest hTok, Format.traverse_inv labelFromValue_exact hLabs,
        EntryKind.toNat_of_ofNat? hKind]
    · cases h
  · cases h

def encodeEntryValue (v : EntryValue) : Bytes := entryValueLayout.encode v
def decodeEntryValue (bs : Bytes) : Option EntryValue := entryValueLayout.decode bs

theorem decodeEntryValue_eq_some_iff (bs : Bytes) (v : EntryValue) :
    decodeEntryValue bs = some v ↔ entryValueLayout.Valid v ∧ encodeEntryValue v = bs :=
  Format.Layout.decode_eq_some_iff entryValueLayout_exact bs v

/-- Concrete canonical CBOR `Format.Layout` for `Record`:
`[ns, key, variantId(32B), entryValue]`, enforcing `RecordKey.valid`. -/
def recordLayout : Format.Layout Record where
  toValue r := .array [
    .bytes r.rkey.ns,
    .bytes r.rkey.key,
    Format.digestValue r.rkey.variantId,
    entryValueLayout.toValue r.val
  ]
  fromValue
    | .array [.bytes ns, .bytes key, vidV, valV] =>
      if Wal.validCatalogNamespace ns && !key.contains 0x00 then
        match Format.readDigest vidV, entryValueLayout.fromValue valV with
        | some vid, some val => some ⟨⟨ns, key, vid⟩, val⟩
        | _, _ => none
      else none
    | _ => none

theorem recordLayout_exact : recordLayout.Exact := by
  intro v r h
  simp only [recordLayout] at h ⊢
  split at h
  · split at h
    · split at h
      · rename_i hVid hVal
        cases h
        simp only [Format.digestValue_of_readDigest hVid, entryValueLayout_exact _ _ hVal]
      · cases h
    · cases h
  · cases h

def encodeRecord (r : Record) : Bytes := recordLayout.encode r
def decodeRecord (bs : Bytes) : Option Record := recordLayout.decode bs

theorem decodeRecord_eq_some_iff (bs : Bytes) (r : Record) :
    decodeRecord bs = some r ↔ recordLayout.Valid r ∧ encodeRecord r = bs :=
  Format.Layout.decode_eq_some_iff recordLayout_exact bs r

/-- Domain separation tag for the canonical BLAKE3 commitment `multimapRoot`. -/
def multimapRootDomain : Bytes := ascii "terrane-multimap-root-v1"

theorem multimapRootDomain_no_zero : (0 : UInt8) ∉ multimapRootDomain := by decide

/-- Domain-separated preimage committed by `multimapRoot`. -/
def multimapRootPreimage (m : Multimap) : Bytes :=
  multimapRootDomain ++ 0x00 :: Cbor.encode (.array (m.map recordLayout.toValue))

/-- Canonical commitment over a `Multimap` under an arbitrary byte-string hash
function `h`. -/
def multimapRootWith (h : Bytes → Bytes) (m : Multimap) : Digest :=
  ⟨h (multimapRootPreimage m)⟩

/-- Canonical BLAKE3 Merkle commitment over a `Multimap`, replacing any
unconstrained `l1Root` oracle across all catalog read/verify entrypoints. -/
def multimapRoot (m : Multimap) : Digest :=
  multimapRootWith Blake3.hash256 m

private theorem map_recordLayout_wf {m : Multimap} (hLen : m.length < Cbor.limit)
    (hValid : ∀ r ∈ m, recordLayout.Valid r) :
    (Cbor.Value.array (m.map recordLayout.toValue)).wellFormed = true := by
  have hItems : ∀ (xs : List Record), (∀ r ∈ xs, (recordLayout.toValue r).wellFormed = true) →
      Cbor.wellFormedItems (xs.map recordLayout.toValue) = true := by
    intro xs
    induction xs with
    | nil => intro _; rfl
    | cons hd tl ih =>
      intro hAll
      simp only [List.map_cons, Cbor.wellFormedItems, hAll hd List.mem_cons_self, Bool.true_and]
      exact ih fun r hr => hAll r (List.mem_cons_of_mem _ hr)
  simp only [Cbor.Value.wellFormed, List.length_map, Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨hLen, hItems m fun r hr => (hValid r hr).1⟩

private theorem map_recordLayout_inj : ∀ {xs ys : List Record},
    (∀ r ∈ xs, recordLayout.Valid r) → (∀ r ∈ ys, recordLayout.Valid r) →
    xs.map recordLayout.toValue = ys.map recordLayout.toValue → xs = ys
  | [], [], _, _, _ => rfl
  | _ :: _, [], _, _, h => by cases h
  | [], _ :: _, _, _, h => by cases h
  | x :: xs, y :: ys, vx, vy, h => by
    simp only [List.map_cons, List.cons.injEq] at h
    have hX := (vx x List.mem_cons_self).2
    have hY := (vy y List.mem_cons_self).2
    rw [h.1, hY] at hX
    have hEq : x = y := Option.some.inj hX.symm
    subst hEq
    exact congrArg (x :: ·) (map_recordLayout_inj
      (fun r hr => vx r (List.mem_cons_of_mem _ hr))
      (fun r hr => vy r (List.mem_cons_of_mem _ hr)) h.2)

/-- Executable validity check for a single `Record` under `recordLayout`
(enforcing CBOR `< Cbor.limit` on `attestedAt` and all byte lengths, plus
exact `recordLayout.fromValue` round-trip). -/
def recordValid (r : Record) : Bool :=
  (recordLayout.toValue r).wellFormed &&
    (recordLayout.fromValue (recordLayout.toValue r) == some r)

theorem recordValid_iff {r : Record} :
    recordValid r = true ↔ recordLayout.Valid r := by
  simp [recordValid, Format.Layout.Valid, Bool.and_eq_true, beq_iff_eq]

/-- Executable CBOR well-formedness & layout validity check over a `Multimap`:
guarantees `m.length < Cbor.limit` and `recordLayout.Valid r` for every `r ∈ m`,
closing the CBOR `2^64` `attestedAt` wrap-around collision on `multimapRoot`! -/
def isValid (m : Multimap) : Bool :=
  decide (m.length < Cbor.limit) && m.all recordValid

theorem isValid_iff {m : Multimap} :
    isValid m = true ↔ m.length < Cbor.limit ∧ ∀ r ∈ m, recordLayout.Valid r := by
  simp [isValid, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, recordValid_iff]

/-- Under any injective hash function `h`, two valid multimaps producing the same
`multimapRootWith h` are strictly identical. -/
theorem multimapRootWith_injective {h : Bytes → Bytes} (inj : Blake3.HashInjective h)
    {a b : Multimap} (haLen : a.length < Cbor.limit) (hbLen : b.length < Cbor.limit)
    (va : ∀ r ∈ a, recordLayout.Valid r) (vb : ∀ r ∈ b, recordLayout.Valid r)
    (same : multimapRootWith h a = multimapRootWith h b) : a = b := by
  have hPre := inj (Digest.mk.inj same)
  obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective
    multimapRootDomain_no_zero multimapRootDomain_no_zero hPre
  have hVal := Cbor.encode_injective (map_recordLayout_wf haLen va) (map_recordLayout_wf hbLen vb) hEnc
  exact map_recordLayout_inj va vb (Cbor.Value.array.inj hVal)

/-- Direct corollary of `multimapRootWith_injective` discharged by executable `isValid`. -/
theorem multimapRootWith_injective_of_isValid {h : Bytes → Bytes} (inj : Blake3.HashInjective h)
    {a b : Multimap} (va : isValid a = true) (vb : isValid b = true)
    (same : multimapRootWith h a = multimapRootWith h b) : a = b := by
  have ⟨haLen, haRecs⟩ := isValid_iff.mp va
  have ⟨hbLen, hbRecs⟩ := isValid_iff.mp vb
  exact multimapRootWith_injective inj haLen hbLen haRecs hbRecs same

/-- Concrete pair-collision dichotomy for `multimapRoot`: two `isValid`
multimaps with equal BLAKE3 root are identical unless their exact
`multimapRootPreimage`s collide under `Blake3.hash256`. -/
theorem multimapRoot_eq_or_collides {a b : Multimap}
    (va : isValid a = true) (vb : isValid b = true)
    (same : multimapRoot a = multimapRoot b) :
    a = b ∨ Blake3.Collides Blake3.hash256 (multimapRootPreimage a) (multimapRootPreimage b) := by
  by_cases hPre : multimapRootPreimage a = multimapRootPreimage b
  · exact .inl (multimapRootWith_injective_of_isValid Blake3.hashInjective_id va vb (congrArg Digest.mk hPre))
  · exact .inr ⟨hPre, congrArg Digest.bytes same⟩

/-- Concrete canonical CBOR `Format.Layout` for `PackLocation`:
- `.main domain packId nonce`: `[0, domain, packId(32B), nonce(16B)]`
- `.walDelta domain writer packId nonce`: `[1, domain, writer, packId(32B), nonce(16B)]`. -/
def packLocationLayout : Format.Layout PackLocation where
  toValue
    | .main dom pid nonce =>
      .array [.uint 0, Format.Token.domainValue dom, Format.digestValue pid, .bytes nonce]
    | .walDelta dom writer pid nonce =>
      .array [.uint 1, Format.Token.domainValue dom, .bytes writer, Format.digestValue pid, .bytes nonce]
  fromValue
    | .array [.uint 0, domV, pidV, .bytes nonce] =>
      if nonce.length = 16 then
        match Format.Token.domainOf domV, Format.readDigest pidV with
        | some dom, some pid => some (.main dom pid nonce)
        | _, _ => none
      else none
    | .array [.uint 1, domV, .bytes writer, pidV, .bytes nonce] =>
      if Wal.validWriterName writer && nonce.length == 16 then
        match Format.Token.domainOf domV, Format.readDigest pidV with
        | some dom, some pid => some (.walDelta dom writer pid nonce)
        | _, _ => none
      else none
    | _ => none

private theorem domainValue_of_domainOf {v : Cbor.Value} {d : Domain}
    (h : Format.Token.domainOf v = some d) : Format.Token.domainValue d = v := by
  unfold Format.Token.domainOf at h
  split at h
  · cases h; rfl
  · split at h
    · cases h; rfl
    · cases h
  · cases h

theorem packLocationLayout_exact : packLocationLayout.Exact := by
  intro v loc h
  simp only [packLocationLayout] at h ⊢
  split at h
  · split at h
    · split at h
      · rename_i hDom hPid
        cases h
        simp only [domainValue_of_domainOf hDom, Format.digestValue_of_readDigest hPid]
      · cases h
    · cases h
  · split at h
    · split at h
      · rename_i hDom hPid
        cases h
        simp only [domainValue_of_domainOf hDom, Format.digestValue_of_readDigest hPid]
      · cases h
    · cases h
  · cases h

/-- Concrete canonical CBOR `Format.Layout` for `PackHint`: `[location, offset, len]`. -/
def packHintLayout : Format.Layout PackHint where
  toValue h := .array [packLocationLayout.toValue h.location, .uint h.offset, .uint h.len]
  fromValue
    | .array [locV, .uint off, .uint len] =>
      (packLocationLayout.fromValue locV).map fun loc => ⟨loc, off, len⟩
    | _ => none

theorem packHintLayout_exact : packHintLayout.Exact := by
  intro v h read
  simp only [packHintLayout] at read ⊢
  split at read
  · obtain ⟨loc, hLoc, rfl⟩ := Option.map_eq_some_iff.mp read
    simp only [packLocationLayout_exact _ _ hLoc]
  · cases read

def encodePackHint (h : PackHint) : Bytes := packHintLayout.encode h
def decodePackHint (bs : Bytes) : Option PackHint := packHintLayout.decode bs

theorem decodePackHint_eq_some_iff (bs : Bytes) (h : PackHint) :
    decodePackHint bs = some h ↔ packHintLayout.Valid h ∧ encodePackHint h = bs :=
  Format.Layout.decode_eq_some_iff packHintLayout_exact bs h

/-- Concrete canonical CBOR `Format.Layout` for `PackDirEntry`: `[location, offset, len]`. -/
def packDirEntryLayout : Format.Layout PackDirEntry where
  toValue e := .array [packLocationLayout.toValue e.location, .uint e.offset, .uint e.len]
  fromValue
    | .array [locV, .uint off, .uint len] =>
      (packLocationLayout.fromValue locV).map fun loc => ⟨loc, off, len⟩
    | _ => none

theorem packDirEntryLayout_exact : packDirEntryLayout.Exact := by
  intro v e read
  simp only [packDirEntryLayout] at read ⊢
  split at read
  · obtain ⟨loc, hLoc, rfl⟩ := Option.map_eq_some_iff.mp read
    simp only [packLocationLayout_exact _ _ hLoc]
  · cases read

def encodePackDirEntry (e : PackDirEntry) : Bytes := packDirEntryLayout.encode e
def decodePackDirEntry (bs : Bytes) : Option PackDirEntry := packDirEntryLayout.decode bs

theorem decodePackDirEntry_eq_some_iff (bs : Bytes) (e : PackDirEntry) :
    decodePackDirEntry bs = some e ↔ packDirEntryLayout.Valid e ∧ encodePackDirEntry e = bs :=
  Format.Layout.decode_eq_some_iff packDirEntryLayout_exact bs e

/-! ## Native Prolly Prefix Scan (`prefixScan`) -/

/-- Lower-bound byte prefix of a Prolly range scan over `(ns, keyPrefix)`:
`entries\0<ns>\0<keyPrefix>`. -/
def prefixRangeLow (ns keyPrefix : Bytes) : Bytes :=
  ascii "entries" ++ [0x00] ++ ns ++ [0x00] ++ keyPrefix

/-- Native Prolly prefix scan: returns all records in `m` matching `ns` whose
`key` starts with `keyPrefix`, preserving canonical primary-key order. -/
def prefixScan (m : Multimap) (ns keyPrefix : Bytes) : List Record :=
  m.filter fun r => r.rkey.ns == ns && Store.bytesPrefix keyPrefix r.rkey.key

/-- Lexicographic convexity of byte-string prefixes: if `p` is a prefix of `a`
and `c` and `¬ (b < a)` and `¬ (c < b)`, then `p` is also a prefix of `b`. -/
theorem bytesPrefix_of_between : ∀ {p a b c : Bytes},
    Store.bytesPrefix p a = true → Store.bytesPrefix p c = true →
    ¬ (b < a) → ¬ (c < b) → Store.bytesPrefix p b = true
  | [], _, _, _, _, _, _, _ => rfl
  | x :: ps, a, b, c, ha, hc, hba, hcb => by
    cases a with
    | nil => simp [Store.bytesPrefix] at ha
    | cons a0 as =>
      cases c with
      | nil => simp [Store.bytesPrefix] at hc
      | cons c0 cs =>
        simp only [Store.bytesPrefix, Bool.and_eq_true, decide_eq_true_eq] at ha hc
        obtain ⟨rfl, ha'⟩ := ha
        obtain ⟨rfl, hc'⟩ := hc
        cases b with
        | nil => exact absurd (by simp) hba
        | cons b0 bs =>
          have hNotLt1 : ¬ (b0 < x) := fun h => hba (List.cons_lt_cons_iff.mpr (.inl h))
          have hNotLt2 : ¬ (x < b0) := fun h => hcb (List.cons_lt_cons_iff.mpr (.inl h))
          have hEq : b0 = x := by
            have h1 : ¬ (b0.toNat < x.toNat) := fun h => hNotLt1 (UInt8.lt_iff_toNat_lt.mpr h)
            have h2 : ¬ (x.toNat < b0.toNat) := fun h => hNotLt2 (UInt8.lt_iff_toNat_lt.mpr h)
            exact UInt8.toNat_inj.mp (by omega)
          subst hEq
          have hba' : ¬ (bs < as) := fun h => hba (List.cons_lt_cons_iff.mpr (.inr ⟨rfl, h⟩))
          have hcb' : ¬ (cs < bs) := fun h => hcb (List.cons_lt_cons_iff.mpr (.inr ⟨rfl, h⟩))
          simp [Store.bytesPrefix, bytesPrefix_of_between ha' hc' hba' hcb']

/-- Any byte string extending `p` is lexicographically `≥ p` (`¬ (p ++ rest < p)`). -/
theorem not_append_lt_prefix : ∀ (p rest : Bytes), ¬ (p ++ rest < p)
  | [], _ => by simp
  | x :: xs, rest => by
    intro h
    rw [List.cons_append, List.cons_lt_cons_iff] at h
    rcases h with hlt | ⟨_, htl⟩
    · exact UInt8.lt_irrefl x hlt
    · exact not_append_lt_prefix xs rest htl

/-- **Prolly Prefix Range-Scan Contiguity (`primaryKeyBytes_prefix_range`):**
For any `0x00`-free `(ns, keyPrefix)`:
1. A valid `RecordKey` matches `(ns, keyPrefix)` iff `prefixRangeLow ns keyPrefix`
   is a prefix of `primaryKeyBytes rk` (hence `¬ (primaryKeyBytes rk < prefixRangeLow ns keyPrefix)`).
2. The matching keys form ONE contiguous lexicographic interval in
   `primaryKeyBytes` order: if `rk₁` and `rk₃` match `(ns, keyPrefix)` and
   `primaryKeyBytes rk₁ < primaryKeyBytes rk₂ < primaryKeyBytes rk₃`, then `rk₂`
   also matches `(ns, keyPrefix)`! -/
theorem primaryKeyBytes_prefix_range {ns keyPrefix : Bytes}
    (hNs0 : (0x00 : UInt8) ∉ ns) (hPre0 : (0x00 : UInt8) ∉ keyPrefix) :
    (∀ rk : RecordKey, (0x00 : UInt8) ∉ rk.ns → (0x00 : UInt8) ∉ rk.key →
      (Store.bytesPrefix (prefixRangeLow ns keyPrefix) (primaryKeyBytes rk) = true ↔
        rk.ns = ns ∧ Store.bytesPrefix keyPrefix rk.key = true) ∧
      (rk.ns = ns → Store.bytesPrefix keyPrefix rk.key = true →
        ¬ (primaryKeyBytes rk < prefixRangeLow ns keyPrefix))) ∧
    (∀ rk₁ rk₂ rk₃ : RecordKey,
      rk₁.valid = true → rk₂.valid = true → rk₃.valid = true →
      rk₁.ns = ns → Store.bytesPrefix keyPrefix rk₁.key = true →
      rk₃.ns = ns → Store.bytesPrefix keyPrefix rk₃.key = true →
      primaryKeyBytes rk₁ < primaryKeyBytes rk₂ →
      primaryKeyBytes rk₂ < primaryKeyBytes rk₃ →
      rk₂.ns = ns ∧ Store.bytesPrefix keyPrefix rk₂.key = true) := by
  have zero_split_prefix : ∀ {a b s t : Bytes}, (0x00 : UInt8) ∉ a → (0x00 : UInt8) ∉ b →
      ∀ rest, b ++ 0x00 :: t = a ++ 0x00 :: s ++ rest → b = a ∧ t = s ++ rest := by
    intro a b s t ha hb rest hEq
    have hAssoc : a ++ 0x00 :: s ++ rest = a ++ 0x00 :: (s ++ rest) := by
      simp [List.append_assoc]
    rw [hAssoc] at hEq
    exact Ident.zero_terminated_injective hb ha hEq
  have prefix_zero_split : ∀ {p k s rest : Bytes}, (0x00 : UInt8) ∉ p → (0x00 : UInt8) ∉ k →
      k ++ 0x00 :: s = p ++ rest → ∃ tail, k = p ++ tail := by
    intro p
    induction p with
    | nil => intro k _ _ _ _ _; exact ⟨k, rfl⟩
    | cons x xs ih =>
      intro k s rest hp hk hEq
      cases k with
      | nil =>
        simp only [List.nil_append, List.cons_append, List.cons.injEq] at hEq
        exact absurd (hEq.1 ▸ List.mem_cons_self) hp
      | cons y ys =>
        simp only [List.cons_append, List.cons.injEq] at hEq
        obtain ⟨rfl, hTl⟩ := hEq
        obtain ⟨tail, hTail⟩ := ih (fun h => hp (List.mem_cons_of_mem _ h))
          (fun h => hk (List.mem_cons_of_mem _ h)) hTl
        exact ⟨tail, by simp [hTail]⟩
  refine ⟨fun rk hRkNs0 hRkKey0 => ⟨?_, ?_⟩, ?_⟩
  · rw [Store.bytesPrefix_iff, Store.bytesPrefix_iff]
    constructor
    · rintro ⟨rest, hEq⟩
      unfold primaryKeyBytes prefixRangeLow at hEq
      have hDrop : rk.ns ++ 0x00 :: (rk.key ++ 0x00 :: rk.variantId.bytes) =
          ns ++ 0x00 :: keyPrefix ++ rest := by
        have hL : ascii "entries" ++ [0x00] ++ rk.ns ++ [0x00] ++ rk.key ++ [0x00] ++ rk.variantId.bytes =
            (ascii "entries" ++ [0x00]) ++ (rk.ns ++ 0x00 :: (rk.key ++ 0x00 :: rk.variantId.bytes)) := by
          simp [List.append_assoc]
        have hR : ascii "entries" ++ [0x00] ++ ns ++ [0x00] ++ keyPrefix ++ rest =
            (ascii "entries" ++ [0x00]) ++ (ns ++ 0x00 :: keyPrefix ++ rest) := by
          simp [List.append_assoc]
        rw [hL, hR] at hEq
        exact List.append_cancel_left hEq
      obtain ⟨hNsEq, hKeyEq⟩ := zero_split_prefix hNs0 hRkNs0 rest hDrop
      exact ⟨hNsEq, prefix_zero_split hPre0 hRkKey0 hKeyEq⟩
    · rintro ⟨rfl, tail, hKey⟩
      refine ⟨tail ++ [0x00] ++ rk.variantId.bytes, ?_⟩
      simp [primaryKeyBytes, prefixRangeLow, hKey, List.append_assoc]
  · intro hNsEq hPre
    obtain ⟨tail, hKey⟩ := (Store.bytesPrefix_iff _ _).mp hPre
    have hEq : primaryKeyBytes rk = prefixRangeLow ns keyPrefix ++ (tail ++ [0x00] ++ rk.variantId.bytes) := by
      simp [primaryKeyBytes, prefixRangeLow, hNsEq, hKey, List.append_assoc]
    rw [hEq]
    exact not_append_lt_prefix _ _
  · intro rk₁ rk₂ rk₃ v1 v2 v3 hNs1 hPre1 hNs3 hPre3 h12 h23
    have hLt12 : rk₁.lt rk₂ = true := (primaryKeyBytes_lt_iff v1 v2).mpr h12
    have hLt23 : rk₂.lt rk₃ = true := (primaryKeyBytes_lt_iff v2 v3).mpr h23
    have hNs2 : rk₂.ns = ns := by
      simp only [RecordKey.lt, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hLt12 hLt23
      rw [hNs1] at hLt12
      rw [hNs3] at hLt23
      rcases hLt12 with h1 | ⟨hEq1, _⟩
      · rcases hLt23 with h2 | ⟨hEq2, _⟩
        · exact absurd (bytes_lt_trans h1 h2) (bytes_lt_irrefl ns)
        · rw [hEq2] at h1; exact absurd h1 (bytes_lt_irrefl ns)
      · exact hEq1.symm
    have hNotLt12 : ¬ (rk₂.key < rk₁.key) := by
      simp only [RecordKey.lt, hNs1, hNs2, bytes_lt_irrefl, decide_false, Bool.false_or,
        Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hLt12
      rcases hLt12.2 with hK | ⟨hEq, _⟩
      · intro hRev; exact bytes_lt_irrefl _ (bytes_lt_trans hK hRev)
      · rw [hEq]; exact bytes_lt_irrefl _
    have hNotLt23 : ¬ (rk₃.key < rk₂.key) := by
      simp only [RecordKey.lt, hNs2, hNs3, bytes_lt_irrefl, decide_false, Bool.false_or,
        Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hLt23
      rcases hLt23.2 with hK | ⟨hEq, _⟩
      · intro hRev; exact bytes_lt_irrefl _ (bytes_lt_trans hK hRev)
      · rw [hEq]; exact bytes_lt_irrefl _
    exact ⟨hNs2, bytesPrefix_of_between hPre1 hPre3 hNotLt12 hNotLt23⟩

/-- `prefixScan` on a `Canonical` multimap yields a `Canonical` list of records. -/
theorem prefixScan_canonical {m : Multimap} (cm : Canonical m) (ns keyPrefix : Bytes) :
    Canonical (prefixScan m ns keyPrefix) :=
  ⟨cm.1.filter _, fun r hr => cm.2 r (List.mem_filter.mp hr).1⟩

theorem findKey_prefixScan (m : Multimap) (ns keyPrefix : Bytes) (rk : RecordKey) :
    findKey (prefixScan m ns keyPrefix) rk =
      if rk.ns == ns && Store.bytesPrefix keyPrefix rk.key then findKey m rk else none := by
  induction m with
  | nil => simp [prefixScan, findKey]
  | cons r rs ih =>
    unfold prefixScan
    rw [List.filter_cons]
    by_cases hMatch : (r.rkey.ns == ns && Store.bytesPrefix keyPrefix r.rkey.key) = true
    · simp only [hMatch, ↓reduceIte]
      by_cases hEq : r.rkey = rk
      · subst hEq; simp [findKey, hMatch]
      · have hB : (r.rkey == rk) = false := beq_false_of_ne hEq
        change findKey (r :: prefixScan rs ns keyPrefix) rk = _
        simp only [findKey, List.find?_cons, hB]
        exact ih
    · have hF : (r.rkey.ns == ns && Store.bytesPrefix keyPrefix r.rkey.key) = false :=
        Bool.eq_false_iff.mpr hMatch
      simp only [hF, Bool.false_eq_true, ↓reduceIte]
      change findKey (prefixScan rs ns keyPrefix) rk = _
      by_cases hEq : r.rkey = rk
      · subst hEq
        rw [ih]
        simp [hF]
      · have hB : (r.rkey == rk) = false := beq_false_of_ne hEq
        rw [ih]
        simp [findKey, hB]

/-- `prefixScan` commutes with `merge` on canonical multimaps: scanning a merged
multimap equals merging the individual prefix scans! -/
theorem prefixScan_merge_eq {a b : Multimap} (ca : Canonical a) (cb : Canonical b)
    (ns keyPrefix : Bytes) :
    prefixScan (merge a b) ns keyPrefix =
      merge (prefixScan a ns keyPrefix) (prefixScan b ns keyPrefix) := by
  refine canonical_ext_findKey (prefixScan_canonical (merge_canonical ca cb) ns keyPrefix)
    (merge_canonical (prefixScan_canonical ca ns keyPrefix) (prefixScan_canonical cb ns keyPrefix)) fun rk => ?_
  rw [findKey_prefixScan, findKey_merge (prefixScan_canonical ca ns keyPrefix) (prefixScan_canonical cb ns keyPrefix),
    findKey_merge ca cb, findKey_prefixScan, findKey_prefixScan]
  by_cases hMatch : (rk.ns == ns && Store.bytesPrefix keyPrefix rk.key) = true
  · simp [hMatch]
  · have hF : (rk.ns == ns && Store.bytesPrefix keyPrefix rk.key) = false := Bool.eq_false_iff.mpr hMatch
    simp [hF]

/-- `prefixScan` commutes with `normalize` (filtering raw records before
normalization yields the exact same canonical prefix scan). -/
theorem prefixScan_normalize_eq (rs : List Record) (ns keyPrefix : Bytes) :
    prefixScan (normalize rs) ns keyPrefix =
      normalize (rs.filter fun r => r.rkey.ns == ns && Store.bytesPrefix keyPrefix r.rkey.key) := by
  let p : Record → Bool := fun r => r.rkey.ns == ns && Store.bytesPrefix keyPrefix r.rkey.key
  have foldFilt : ∀ (xs : List Record) (acc : Multimap), Canonical acc →
      prefixScan (xs.foldl (fun m r => insert r m) acc) ns keyPrefix =
        (xs.filter p).foldl (fun m r => insert r m) (prefixScan acc ns keyPrefix) := by
    intro xs
    induction xs with
    | nil => intro acc _; rfl
    | cons x xs ih =>
      intro acc cAcc
      simp only [List.foldl_cons, List.filter_cons]
      rw [ih (insert x acc) (insert_canonical cAcc x)]
      have hStep : prefixScan (insert x acc) ns keyPrefix =
          if p x then insert x (prefixScan acc ns keyPrefix) else prefixScan acc ns keyPrefix := by
        cases hpx : p x
        · simp only [Bool.false_eq_true, ↓reduceIte]
          refine canonical_ext_findKey (prefixScan_canonical (insert_canonical cAcc x) ns keyPrefix)
            (prefixScan_canonical cAcc ns keyPrefix) fun rk => ?_
          rw [findKey_prefixScan, findKey_prefixScan, findKey_insert cAcc x rk]
          by_cases hEq : x.rkey = rk
          · subst hEq; dsimp only [p] at hpx; rw [hpx]; simp
          · simp [hEq]
        · simp only [↓reduceIte]
          refine canonical_ext_findKey (prefixScan_canonical (insert_canonical cAcc x) ns keyPrefix)
            (insert_canonical (prefixScan_canonical cAcc ns keyPrefix) x) fun rk => ?_
          rw [findKey_prefixScan, findKey_insert (prefixScan_canonical cAcc ns keyPrefix) x rk,
            findKey_insert cAcc x rk, findKey_prefixScan]
          by_cases hEq : x.rkey = rk
          · subst hEq; dsimp only [p] at hpx; rw [hpx]; simp
          · simp [hEq]
      rw [hStep]
      cases hpx : p x <;> simp
  exact foldFilt rs [] ⟨List.Pairwise.nil, fun _ h => by cases h⟩

end Terrane.Multimap
