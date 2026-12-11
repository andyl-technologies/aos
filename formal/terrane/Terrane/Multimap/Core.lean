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

/-- Composite key bytes used for Bloom hashing and zone-map range checks:
`ns ++ [0x00] ++ key`. -/
def compositeKey (ns key : Bytes) : Bytes :=
  ns ++ 0x00 :: key

/-- Canonical CBOR encoding of one `Record` for content-addressed shard hashing,
unified directly onto `Core.recordLayout.toValue` so shard wire layout and
`multimapRoot` share one single authoritative `Record` encoding. -/
def recordValue (r : Record) : Cbor.Value :=
  recordLayout.toValue r

/-- Concrete canonical CBOR `Format.Layout` for an external multimap shard
(`List Record`). -/
def shardLayout : Format.Layout (List Record) where
  toValue rs := .array (rs.map recordLayout.toValue)
  fromValue
    | .array vs => Format.traverse recordLayout.fromValue vs
    | _ => none

theorem shardLayout_exact : shardLayout.Exact := by
  intro v rs h
  simp only [shardLayout] at h ⊢
  split at h
  · simp only [Format.traverse_inv recordLayout_exact h]
  · cases h

def encodeShard (rs : List Record) : Bytes := shardLayout.encode rs
def decodeShard (bs : Bytes) : Option (List Record) := shardLayout.decode bs

theorem decodeShard_eq_some_iff (bs : Bytes) (rs : List Record) :
    decodeShard bs = some rs ↔ shardLayout.Valid rs ∧ encodeShard rs = bs :=
  Format.Layout.decode_eq_some_iff shardLayout_exact bs rs

/-- Domain separation tag for external multimap shard digests. -/
def shardDomain : Bytes := ascii "terrane-shard-v1"

theorem shardDomain_no_zero : (0 : UInt8) ∉ shardDomain := by decide

/-- Exact preimage bytes hashed for an external multimap shard digest. -/
def shardPreimage (rs : List Record) : Bytes :=
  shardDomain ++ 0x00 :: Cbor.encode (shardLayout.toValue rs)

/-- Content-addressed digest of an external multimap shard (`List Record`) under
an arbitrary byte-string hash `h`. -/
def shardDigestWith (h : Bytes → Bytes) (rs : List Record) : Digest :=
  ⟨h (shardPreimage rs)⟩

/-- Content-addressed BLAKE3 digest of an external multimap shard (`List Record`). -/
def shardDigest (rs : List Record) : Digest :=
  shardDigestWith Blake3.hash256 rs

/-- Executable validity check for a single `Record` under `recordLayout`
(enforcing CBOR `< Cbor.limit` on `attestedAt`, all byte lengths, and
`compositeKey ns key`, plus exact `recordLayout.fromValue` round-trip). -/
def recordValid (r : Record) : Bool :=
  (recordLayout.toValue r).wellFormed &&
    (recordLayout.fromValue (recordLayout.toValue r) == some r) &&
    decide ((compositeKey r.rkey.ns r.rkey.key).length < Cbor.limit)

theorem recordValid_iff {r : Record} :
    recordValid r = true ↔
      recordLayout.Valid r ∧ (compositeKey r.rkey.ns r.rkey.key).length < Cbor.limit := by
  simp [recordValid, Format.Layout.Valid, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq]

/-- Executable CBOR well-formedness & layout validity check over a `Multimap`:
guarantees `m.length < Cbor.limit`, `recordLayout.Valid r`, and
`(compositeKey r.rkey.ns r.rkey.key).length < Cbor.limit` for every `r ∈ m`,
closing CBOR `2^64` wrap-around collisions on shards and `multimapRoot`. -/
def isValid (m : Multimap) : Bool :=
  decide (m.length < Cbor.limit) && m.all recordValid

theorem isValid_iff {m : Multimap} :
    isValid m = true ↔
      m.length < Cbor.limit ∧
        ∀ r ∈ m, recordLayout.Valid r ∧ (compositeKey r.rkey.ns r.rkey.key).length < Cbor.limit := by
  simp [isValid, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, recordValid_iff]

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
  have hRecDepth : ∀ r : Record, (recordLayout.toValue r).depth ≤ 5 := by
    intro r
    have hLabs : Cbor.depthItems (r.val.originClaims.map labelToValue) ≤ 2 :=
      Cbor.depthItems_map_le labelToValue r.val.originClaims 2 fun l _ => by
        simp [labelToValue, Cbor.Value.depth, Cbor.depthItems]
    have hVal : (entryValueLayout.toValue r.val).depth ≤ 4 := by
      simp only [entryValueLayout, Format.digestValue, Cbor.Value.depth, Cbor.depthItems]
      omega
    simp only [recordLayout, Format.digestValue, Cbor.Value.depth, Cbor.depthItems]
    omega
  have hDepth : Cbor.depthItems (m.map recordLayout.toValue) ≤ 5 :=
    Cbor.depthItems_map_le recordLayout.toValue m 5 fun r _ => hRecDepth r
  simp only [Cbor.Value.wellFormed, List.length_map, Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨⟨hLen, by simp [Cbor.maxCborDepth]; omega⟩, hItems m fun r hr => (hValid r hr).1⟩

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

/-- **Non-Vacuous Injectivity for `shardDigestWith`:**
Under any injective byte-string hash `h` (`Blake3.HashInjective h`), two
`isValid` shards with equal `shardDigestWith h` are IDENTICAL — an attacker
cannot substitute a forged shard under an authenticated `ZoneShardMeta.nodeId`! -/
theorem shardDigestWith_injective_of_isValid {h : Bytes → Bytes} (hinj : Blake3.HashInjective h)
    {a b : List Record} (va : isValid a = true) (vb : isValid b = true)
    (same : shardDigestWith h a = shardDigestWith h b) : a = b := by
  have ⟨haLen, haRecs⟩ := isValid_iff.mp va
  have ⟨hbLen, hbRecs⟩ := isValid_iff.mp vb
  have hPre : shardPreimage a = shardPreimage b := hinj (Digest.mk.inj same)
  obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective shardDomain_no_zero shardDomain_no_zero hPre
  have hVal := Cbor.encode_injective
    (map_recordLayout_wf haLen fun r hr => (haRecs r hr).1)
    (map_recordLayout_wf hbLen fun r hr => (hbRecs r hr).1) hEnc
  exact map_recordLayout_inj (fun r hr => (haRecs r hr).1) (fun r hr => (hbRecs r hr).1)
    (Cbor.Value.array.inj hVal)

/-- Exact-preimage collision corollary for `shardDigestWith` under any hash `h`. -/
theorem shardDigestWith_eq_or_collides {h : Bytes → Bytes} {a b : List Record}
    (va : isValid a = true) (vb : isValid b = true)
    (same : shardDigestWith h a = shardDigestWith h b) :
    a = b ∨ Blake3.Collides h (shardPreimage a) (shardPreimage b) := by
  by_cases hPre : shardPreimage a = shardPreimage b
  · exact .inl (shardDigestWith_injective_of_isValid Blake3.hashInjective_id va vb
      (congrArg Digest.mk hPre))
  · exact .inr ⟨hPre, Digest.mk.inj same⟩

/-- Exact-preimage collision corollary for concrete BLAKE3 `shardDigest`. -/
theorem shardDigest_eq_or_collides {a b : List Record}
    (va : isValid a = true) (vb : isValid b = true)
    (same : shardDigest a = shardDigest b) :
    a = b ∨ Blake3.Collides Blake3.hash256 (shardPreimage a) (shardPreimage b) :=
  shardDigestWith_eq_or_collides va vb same

/-- Compact zone-map metadata stored inside `Hotcache` and committed by the
Prolly Merkle root `shardTreeRoot`: carries ONLY `(minKey, maxKey, nodeId)` —
NO inline copy of the shard's records! -/
structure ZoneShardMeta where
  minKey : Bytes
  maxKey : Bytes
  nodeId : Digest
  deriving DecidableEq, Repr

/-- Whether `k` lies within `[z.minKey, z.maxKey]` lexicographically. -/
def ZoneShardMeta.contains (z : ZoneShardMeta) (k : Bytes) : Bool :=
  decide (¬ (k < z.minKey)) && decide (¬ (z.maxKey < k))

/-- Whether a `ZoneShardMeta` has non-inverted interval bounds (`minKey ≤ maxKey`)
and a 32-byte shard digest. -/
def ZoneShardMeta.wellFormed (z : ZoneShardMeta) : Bool :=
  decide (¬ (z.maxKey < z.minKey)) && (z.nodeId.bytes.length == 32)

/-- Whether a `ZoneShardMeta` list has well-formed, monotonically ordered
intervals (`minKey ≤ maxKey`, and `a.maxKey ≤ b.minKey` across adjacent shards). -/
def shardsOrdered : List ZoneShardMeta → Bool
  | [] => true
  | [z] => z.wellFormed
  | a :: b :: rest =>
    a.wellFormed && decide (¬ (b.minKey < a.maxKey)) && shardsOrdered (b :: rest)

def zoneShardMetaToValue (z : ZoneShardMeta) : Cbor.Value :=
  .array [.bytes z.minKey, .bytes z.maxKey, Format.digestValue z.nodeId]

def zoneShardMetaFromValue : Cbor.Value → Option ZoneShardMeta
  | .array [.bytes minK, .bytes maxK, nidV] =>
    (Format.readDigest nidV).map fun nid => ⟨minK, maxK, nid⟩
  | _ => none

theorem zoneShardMeta_exact :
    ∀ v z, zoneShardMetaFromValue v = some z → zoneShardMetaToValue z = v := by
  intro v z h
  unfold zoneShardMetaFromValue at h
  split at h
  · obtain ⟨nid, hNid, rfl⟩ := Option.map_eq_some_iff.mp h
    simp only [zoneShardMetaToValue, Format.digestValue_of_readDigest hNid]
  · cases h

/-- Concrete canonical CBOR `Format.Layout` for `ZoneShardMeta`. -/
def zoneShardMetaLayout : Format.Layout ZoneShardMeta where
  toValue := zoneShardMetaToValue
  fromValue := zoneShardMetaFromValue

theorem zoneShardMetaLayout_exact : zoneShardMetaLayout.Exact :=
  zoneShardMeta_exact

/-- Executable CBOR-length validity of a `ZoneShardMeta`. -/
def zoneShardMetaValid (z : ZoneShardMeta) : Bool :=
  decide (z.minKey.length < Cbor.limit) &&
    decide (z.maxKey.length < Cbor.limit) &&
    decide (z.nodeId.bytes.length < Cbor.limit)

/-- Executable CBOR-length validity of a `List ZoneShardMeta` committed by
`shardTreeRootWith`. -/
def shardsValid (zs : List ZoneShardMeta) : Bool :=
  decide (zs.length < Cbor.limit) && zs.all zoneShardMetaValid

theorem shardsValid_iff {zs : List ZoneShardMeta} :
    shardsValid zs = true ↔
      zs.length < Cbor.limit ∧
        ∀ z ∈ zs, z.minKey.length < Cbor.limit ∧ z.maxKey.length < Cbor.limit ∧
          z.nodeId.bytes.length < Cbor.limit := by
  simp [shardsValid, zoneShardMetaValid, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true,
    and_assoc]

/-- Computes one `(ZoneShardMeta, chunk)` pair for a non-empty chunk under hash
`h`, binding `nodeId := shardDigestWith h chunk` to the shard's full content. -/
def makeZoneShardPairWith (h : Bytes → Bytes) (chunk : List Record) :
    Option (ZoneShardMeta × List Record) :=
  match chunk with
  | [] => none
  | first :: rest =>
    let ck0 := compositeKey first.rkey.ns first.rkey.key
    let minK := rest.foldl (fun acc r =>
      let ck := compositeKey r.rkey.ns r.rkey.key
      if ck < acc then ck else acc) ck0
    let maxK := rest.foldl (fun acc r =>
      let ck := compositeKey r.rkey.ns r.rkey.key
      if acc < ck then ck else acc) ck0
    let nid := shardDigestWith h chunk
    some (⟨minK, maxK, nid⟩, chunk)

/-- Computes one `(ZoneShardMeta, chunk)` pair under BLAKE3. -/
def makeZoneShardPair (chunk : List Record) : Option (ZoneShardMeta × List Record) :=
  makeZoneShardPairWith Blake3.hash256 chunk

theorem filterMap_makeZoneShardPairWith_flatten (h : Bytes → Bytes) (chunks : List (List Record)) :
    ((chunks.filterMap (makeZoneShardPairWith h)).map Prod.snd).flatten = chunks.flatten := by
  induction chunks with
  | nil => rfl
  | cons c cs ih =>
    cases c with
    | nil =>
      simp only [List.filterMap_cons, makeZoneShardPairWith, List.flatten_cons, List.nil_append]
      exact ih
    | cons r rs =>
      simp only [List.filterMap_cons, makeZoneShardPairWith, List.map_cons, List.flatten_cons, ih]

private theorem bytes_le_trans_core {a b c : Bytes} (ab : ¬ (b < a)) (bc : ¬ (c < b)) : ¬ (c < a) := by
  intro ca
  rcases bytes_lt_trichotomy b a with h | rfl | h
  · exact ab h
  · exact bc ca
  · exact bc (List.lt_trans ca h)

theorem makeZoneShardPairWith_covers {h : Bytes → Bytes} {chunk : List Record} {z : ZoneShardMeta}
    {out : List Record} (built : makeZoneShardPairWith h chunk = some (z, out))
    {r : Record} (mem : r ∈ chunk) :
    z.contains (compositeKey r.rkey.ns r.rkey.key) = true ∧
      z.nodeId = shardDigestWith h chunk ∧ out = chunk := by
  cases chunk with
  | nil => cases built
  | cons first rest =>
    simp only [makeZoneShardPairWith, Option.some.injEq, Prod.mk.injEq] at built
    obtain ⟨rfl, rfl⟩ := built
    have foldMin : ∀ (rs : List Record) (init : Bytes),
        (¬ (init < rs.foldl (fun acc x =>
            let ck := compositeKey x.rkey.ns x.rkey.key; if ck < acc then ck else acc) init)) ∧
        ∀ x ∈ rs, ¬ (compositeKey x.rkey.ns x.rkey.key <
            rs.foldl (fun acc y =>
              let ck := compositeKey y.rkey.ns y.rkey.key; if ck < acc then ck else acc) init) := by
      intro rs
      induction rs with
      | nil => intro init; exact ⟨List.lt_irrefl _, fun _ hm => by cases hm⟩
      | cons hd tl ih =>
        intro init
        simp only [List.foldl_cons]
        split
        · rename_i hlt
          have ⟨hHd, hTl⟩ := ih (compositeKey hd.rkey.ns hd.rkey.key)
          refine ⟨bytes_le_trans_core hHd (List.lt_asymm hlt), fun x hx => ?_⟩
          rcases List.mem_cons.mp hx with rfl | hmem
          · exact hHd
          · exact hTl x hmem
        · rename_i hNotLt
          have ⟨hInit, hTl⟩ := ih init
          refine ⟨hInit, fun x hx => ?_⟩
          rcases List.mem_cons.mp hx with rfl | hmem
          · exact bytes_le_trans_core hInit hNotLt
          · exact hTl x hmem
    have foldMax : ∀ (rs : List Record) (init : Bytes),
        (¬ (rs.foldl (fun acc x =>
            let ck := compositeKey x.rkey.ns x.rkey.key; if acc < ck then ck else acc) init < init)) ∧
        ∀ x ∈ rs, ¬ (rs.foldl (fun acc y =>
            let ck := compositeKey y.rkey.ns y.rkey.key; if acc < ck then ck else acc) init <
            compositeKey x.rkey.ns x.rkey.key) := by
      intro rs
      induction rs with
      | nil => intro init; exact ⟨List.lt_irrefl _, fun _ hm => by cases hm⟩
      | cons hd tl ih =>
        intro init
        simp only [List.foldl_cons]
        split
        · rename_i hlt
          have ⟨hHd, hTl⟩ := ih (compositeKey hd.rkey.ns hd.rkey.key)
          refine ⟨bytes_le_trans_core (List.lt_asymm hlt) hHd, fun x hx => ?_⟩
          rcases List.mem_cons.mp hx with rfl | hmem
          · exact hHd
          · exact hTl x hmem
        · rename_i hNotLt
          have ⟨hInit, hTl⟩ := ih init
          refine ⟨hInit, fun x hx => ?_⟩
          rcases List.mem_cons.mp hx with rfl | hmem
          · exact bytes_le_trans_core hNotLt hInit
          · exact hTl x hmem
    have ⟨hMin0, hMinR⟩ := foldMin rest (compositeKey first.rkey.ns first.rkey.key)
    have ⟨hMax0, hMaxR⟩ := foldMax rest (compositeKey first.rkey.ns first.rkey.key)
    refine ⟨?_, rfl, rfl⟩
    simp only [ZoneShardMeta.contains, Bool.and_eq_true, decide_eq_true_eq]
    rcases List.mem_cons.mp mem with rfl | hRest
    · exact ⟨hMin0, hMax0⟩
    · exact ⟨hMinR r hRest, hMaxR r hRest⟩

theorem makeZoneShardPairWith_endpoints {h : Bytes → Bytes} {chunk : List Record}
    {z : ZoneShardMeta} {out : List Record}
    (built : makeZoneShardPairWith h chunk = some (z, out)) :
    (∃ r ∈ chunk, compositeKey r.rkey.ns r.rkey.key = z.minKey) ∧
      (∃ r ∈ chunk, compositeKey r.rkey.ns r.rkey.key = z.maxKey) ∧
      ¬ (z.maxKey < z.minKey) ∧
      z.nodeId = shardDigestWith h chunk ∧ out = chunk := by
  cases chunk with
  | nil => cases built
  | cons first rest =>
    simp only [makeZoneShardPairWith, Option.some.injEq, Prod.mk.injEq] at built
    obtain ⟨rfl, rfl⟩ := built
    have foldMinMem : ∀ (rs : List Record) (init : Bytes) (src : Record),
        src ∈ first :: rest → compositeKey src.rkey.ns src.rkey.key = init →
        (∀ x ∈ rs, x ∈ first :: rest) →
        ∃ r ∈ first :: rest, compositeKey r.rkey.ns r.rkey.key =
          rs.foldl (fun acc x =>
            let ck := compositeKey x.rkey.ns x.rkey.key; if ck < acc then ck else acc) init := by
      intro rs
      induction rs with
      | nil => intro _ src hSrc hEq _; exact ⟨src, hSrc, hEq⟩
      | cons hd tl ih =>
        intro init src hSrc hEq hSub
        simp only [List.foldl_cons]
        split
        · exact ih _ hd (hSub hd List.mem_cons_self) rfl
            (fun x hx => hSub x (List.mem_cons_of_mem _ hx))
        · exact ih _ src hSrc hEq (fun x hx => hSub x (List.mem_cons_of_mem _ hx))
    have foldMaxMem : ∀ (rs : List Record) (init : Bytes) (src : Record),
        src ∈ first :: rest → compositeKey src.rkey.ns src.rkey.key = init →
        (∀ x ∈ rs, x ∈ first :: rest) →
        ∃ r ∈ first :: rest, compositeKey r.rkey.ns r.rkey.key =
          rs.foldl (fun acc x =>
            let ck := compositeKey x.rkey.ns x.rkey.key; if acc < ck then ck else acc) init := by
      intro rs
      induction rs with
      | nil => intro _ src hSrc hEq _; exact ⟨src, hSrc, hEq⟩
      | cons hd tl ih =>
        intro init src hSrc hEq hSub
        simp only [List.foldl_cons]
        split
        · exact ih _ hd (hSub hd List.mem_cons_self) rfl
            (fun x hx => hSub x (List.mem_cons_of_mem _ hx))
        · exact ih _ src hSrc hEq (fun x hx => hSub x (List.mem_cons_of_mem _ hx))
    obtain ⟨rMin, hrMin, hEqMin⟩ := foldMinMem rest _ first List.mem_cons_self rfl
      (fun x hx => List.mem_cons_of_mem _ hx)
    have hMax := foldMaxMem rest _ first List.mem_cons_self rfl
      (fun x hx => List.mem_cons_of_mem _ hx)
    have hBuiltSelf : makeZoneShardPairWith h (first :: rest) =
        some (⟨rest.foldl (fun acc r => let ck := compositeKey r.rkey.ns r.rkey.key; if ck < acc then ck else acc)
              (compositeKey first.rkey.ns first.rkey.key),
            rest.foldl (fun acc r => let ck := compositeKey r.rkey.ns r.rkey.key; if acc < ck then ck else acc)
              (compositeKey first.rkey.ns first.rkey.key),
            shardDigestWith h (first :: rest)⟩, first :: rest) := rfl
    have hCov := (makeZoneShardPairWith_covers hBuiltSelf hrMin).1
    simp only [ZoneShardMeta.contains, Bool.and_eq_true, decide_eq_true_eq] at hCov
    exact ⟨⟨rMin, hrMin, hEqMin⟩, hMax, by rw [← hEqMin]; exact hCov.2, rfl, rfl⟩

/-! ## Canonical Prolly Sharding & Merkle Tree Root (`shardTreeRoot` / `multimapRoot`) -/

/-- Domain separation tag for the canonical Prolly Merkle root commitment `multimapRoot`
(`shardTreeRoot`). -/
def multimapRootDomain : Bytes := ascii "terrane-multimap-root-v1"

theorem multimapRootDomain_no_zero : (0 : UInt8) ∉ multimapRootDomain := by decide

/-- Domain separation tag for internal Prolly Merkle nodes of a multimap shard tree. -/
def multimapInnerDomain : Bytes := ascii "terrane-multimap-inner-v1"

theorem multimapInnerDomain_no_zero : (0 : UInt8) ∉ multimapInnerDomain := by decide

private def u32le (bytes : Bytes) : Nat :=
  (bytes.take 4).foldr (fun b acc => b.toNat + 256 * acc) 0

/-- Content-defined Prolly boundary predicate for multimap sharding and inner
tree levels (1-in-64 natural boundary rate, matching `Format.Node.boundary`). -/
def multimapBoundary (level : Nat) (name : Bytes) : Bool :=
  decide (u32le (Blake3.hash256 (ascii "terrane-boundary-v1" ++ 0x00 :: UInt8.ofNat level :: name)) < 67108864)

/-- Canonical Prolly tree shape parameters for multimap sharding and inner
Merkle levels: at most 256 items per node, natural cuts on levels 0..7. -/
def multimapProfile : Prolly.Profile :=
  ⟨256, 8, multimapBoundary⟩

/-- Canonical Prolly leaf chunks of `m`: cuts `m` using `multimapProfile.limit`
and level-0 natural boundary `multimapProfile.ends 0 (primaryKeyBytes r.rkey)`. -/
def prollyLeafChunks (m : Multimap) : List (List Record) :=
  Prolly.cut multimapProfile.limit (fun r => multimapProfile.ends 0 (primaryKeyBytes r.rkey)) m

/-- Canonical Prolly leaf `(ZoneShardMeta, chunk)` pairs of `m` under hash `h`. -/
def prollyLeafShardsWith (h : Bytes → Bytes) (m : Multimap) : List (ZoneShardMeta × List Record) :=
  (prollyLeafChunks m).filterMap (makeZoneShardPairWith h)

/-- Canonical Prolly leaf `(ZoneShardMeta, chunk)` pairs of `m` under BLAKE3. -/
def prollyLeafShards (m : Multimap) : List (ZoneShardMeta × List Record) :=
  prollyLeafShardsWith Blake3.hash256 m

/-- `prollyLeafChunks` partitions `m` exactly without loss or reordering. -/
theorem prollyLeafChunks_flatten (m : Multimap) : (prollyLeafChunks m).flatten = m :=
  Prolly.cut_flatten multimapProfile.limit _ m

/-- `prollyLeafShardsWith` partitions `m` exactly without loss or reordering. -/
theorem prollyLeafShards_flatten (h : Bytes → Bytes) (m : Multimap) :
    ((prollyLeafShardsWith h m).map Prod.snd).flatten = m := by
  unfold prollyLeafShardsWith
  rw [filterMap_makeZoneShardPairWith_flatten, prollyLeafChunks_flatten]

/-- **Incremental Prolly Sharding Locality (`prolly_incremental_locality`):**
Replacing any contiguous run of records `run` with `run'` before a level-0
natural boundary `x` (`multimapProfile.ends 0 (primaryKeyBytes x.rkey) = true`)
leaves EVERY completed Prolly leaf shard before `run` and EVERY Prolly leaf
shard after `x` bit-for-bit identical! -/
theorem prolly_incremental_locality (h : Bytes → Bytes)
    (before run run' gap after : List Record) {x : Record}
    (natural : multimapProfile.ends 0 (primaryKeyBytes x.rkey) = true) :
    ∃ kept old new,
      prollyLeafShardsWith h (before ++ run ++ gap ++ x :: after) =
        kept ++ old ++ prollyLeafShardsWith h after ∧
      prollyLeafShardsWith h (before ++ run' ++ gap ++ x :: after) =
        kept ++ new ++ prollyLeafShardsWith h after ∧
      (kept.map Prod.snd).flatten ++ (old.map Prod.snd).flatten = before ++ run ++ gap ++ [x] ∧
      (kept.map Prod.snd).flatten ++ (new.map Prod.snd).flatten = before ++ run' ++ gap ++ [x] := by
  let ends0 : Record → Bool := fun r => multimapProfile.ends 0 (primaryKeyBytes r.rkey)
  obtain ⟨kC, oC, nC, h1, h2, hF1, hF2⟩ :=
    Prolly.cut_local (ends := ends0) multimapProfile.limit before run run' gap after natural
  refine ⟨kC.filterMap (makeZoneShardPairWith h),
    oC.filterMap (makeZoneShardPairWith h),
    nC.filterMap (makeZoneShardPairWith h), ?_, ?_, ?_, ?_⟩
  · unfold prollyLeafShardsWith prollyLeafChunks
    rw [h1, List.filterMap_append, List.filterMap_append]
  · unfold prollyLeafShardsWith prollyLeafChunks
    rw [h2, List.filterMap_append, List.filterMap_append]
  · rw [filterMap_makeZoneShardPairWith_flatten, filterMap_makeZoneShardPairWith_flatten, hF1]
  · rw [filterMap_makeZoneShardPairWith_flatten, filterMap_makeZoneShardPairWith_flatten, hF2]

/-- Canonical CBOR encoding of one inner Prolly node child `(maxKey, childDigest)`. -/
def shardInnerChildToValue (c : Bytes × Digest) : Cbor.Value :=
  .array [.bytes c.1, .bytes c.2.bytes]

/-- Preimage for the empty shard tree (`level = 0`, empty item list). -/
def shardEmptyPreimage : Bytes :=
  multimapRootDomain ++ 0x00 :: Cbor.encode (.array [.uint 0, .array []])

/-- Domain-separated preimage for a level-1 leaf-summary node over `List ZoneShardMeta`. -/
def shardLevel1Preimage (domain : Bytes) (zs : List ZoneShardMeta) : Bytes :=
  domain ++ 0x00 :: Cbor.encode (.array [.uint 1, .array (zs.map zoneShardMetaToValue)])

/-- Domain-separated preimage for a level-`L` (`L ≥ 2`) inner node over
`List (Bytes × Digest)`. -/
def shardInnerPreimage (domain : Bytes) (level : Nat) (children : List (Bytes × Digest)) : Bytes :=
  domain ++ 0x00 :: Cbor.encode (.array [.uint level, .array (children.map shardInnerChildToValue)])

/-- Upper bound on Prolly inner-tree stacking steps (`naturalLevels + min n 128`,
which is strictly `< 2^64` unconditionally while covering up to `2^128` shards). -/
def shardTreeFuel (n : Nat) : Nat :=
  multimapProfile.naturalLevels + min n 128

/-- Stacks canonical Prolly inner levels `level ≥ 2` over `(maxKey, digest)`
summaries until a single node remains, committing the root with
`multimapRootDomain` and every intermediate node with `multimapInnerDomain`. -/
def shardTreeStackWith (h : Bytes → Bytes) :
    Nat → Nat → List (Bytes × Digest) → Digest
  | 0, level, nodes =>
    ⟨h (shardInnerPreimage multimapRootDomain level nodes)⟩
  | fuel + 1, level, nodes =>
    let chunks := Prolly.cut multimapProfile.limit (fun p => multimapProfile.ends level p.1) nodes
    match chunks with
    | [] => ⟨h (shardInnerPreimage multimapRootDomain level nodes)⟩
    | [_] => ⟨h (shardInnerPreimage multimapRootDomain level nodes)⟩
    | _ :: _ :: _ =>
      let next : List (Bytes × Digest) := chunks.map fun chunk =>
        let lastK := (chunk.getLast?.map Prod.fst).getD []
        (lastK, ⟨h (shardInnerPreimage multimapInnerDomain level chunk)⟩)
      shardTreeStackWith h fuel (level + 1) next

/-- Canonical Prolly/Merkle root digest over a `List ZoneShardMeta` under hash `h`.
Authenticates the exact ordered sequence of `(minKey, maxKey, nodeId)` entries
directly in `Manifest.treeRoot`. -/
def shardTreeRootWith (h : Bytes → Bytes) (shards : List ZoneShardMeta) : Digest :=
  match shards with
  | [] => ⟨h shardEmptyPreimage⟩
  | _ :: _ =>
    let chunks := Prolly.cut multimapProfile.limit (fun z => multimapProfile.ends 1 z.maxKey) shards
    match chunks with
    | [] => ⟨h (shardLevel1Preimage multimapRootDomain shards)⟩
    | [_] => ⟨h (shardLevel1Preimage multimapRootDomain shards)⟩
    | _ :: _ :: _ =>
      let level1 : List (Bytes × Digest) := chunks.map fun chunk =>
        let lastK := (chunk.getLast?.map ZoneShardMeta.maxKey).getD []
        (lastK, ⟨h (shardLevel1Preimage multimapInnerDomain chunk)⟩)
      shardTreeStackWith h (shardTreeFuel shards.length) 2 level1

/-- Canonical BLAKE3 Prolly/Merkle root digest over `List ZoneShardMeta`. -/
def shardTreeRoot (shards : List ZoneShardMeta) : Digest :=
  shardTreeRootWith Blake3.hash256 shards

/-- Canonical Prolly/Merkle commitment over a `Multimap` under hash `h`:
hashes the exact `ZoneShardMeta` list of `prollyLeafShardsWith h m` via
`shardTreeRootWith h`, authenticating `Hotcache.shards` directly! -/
def multimapRootWith (h : Bytes → Bytes) (m : Multimap) : Digest :=
  shardTreeRootWith h ((prollyLeafShardsWith h m).map Prod.fst)

/-- Canonical BLAKE3 Prolly/Merkle commitment over a `Multimap`. -/
def multimapRoot (m : Multimap) : Digest :=
  multimapRootWith Blake3.hash256 m

/-- Exact finite list of all preimages hashed during
`shardTreeStackWith h fuel level nodes`. -/
def shardTreeStackPreimagesWith (h : Bytes → Bytes) :
    Nat → Nat → List (Bytes × Digest) → List Bytes
  | 0, level, nodes =>
    [shardInnerPreimage multimapRootDomain level nodes]
  | fuel + 1, level, nodes =>
    let chunks := Prolly.cut multimapProfile.limit (fun p => multimapProfile.ends level p.1) nodes
    match chunks with
    | [] => [shardInnerPreimage multimapRootDomain level nodes]
    | [_] => [shardInnerPreimage multimapRootDomain level nodes]
    | _ :: _ :: _ =>
      let cur := chunks.map fun chunk => shardInnerPreimage multimapInnerDomain level chunk
      let next : List (Bytes × Digest) := chunks.map fun chunk =>
        let lastK := (chunk.getLast?.map Prod.fst).getD []
        (lastK, ⟨h (shardInnerPreimage multimapInnerDomain level chunk)⟩)
      cur ++ shardTreeStackPreimagesWith h fuel (level + 1) next

/-- Exact finite list of all preimages hashed during `shardTreeRootWith h shards`. -/
def shardTreePreimagesWith (h : Bytes → Bytes) (shards : List ZoneShardMeta) : List Bytes :=
  match shards with
  | [] => [shardEmptyPreimage]
  | _ :: _ =>
    let chunks := Prolly.cut multimapProfile.limit (fun z => multimapProfile.ends 1 z.maxKey) shards
    match chunks with
    | [] => [shardLevel1Preimage multimapRootDomain shards]
    | [_] => [shardLevel1Preimage multimapRootDomain shards]
    | _ :: _ :: _ =>
      let cur := chunks.map fun chunk => shardLevel1Preimage multimapInnerDomain chunk
      let level1 : List (Bytes × Digest) := chunks.map fun chunk =>
        let lastK := (chunk.getLast?.map ZoneShardMeta.maxKey).getD []
        (lastK, ⟨h (shardLevel1Preimage multimapInnerDomain chunk)⟩)
      cur ++ shardTreeStackPreimagesWith h (shardTreeFuel shards.length) 2 level1

/-- Exact finite list of all BLAKE3 preimages hashed during `shardTreeRoot shards`. -/
def shardTreePreimages (shards : List ZoneShardMeta) : List Bytes :=
  shardTreePreimagesWith Blake3.hash256 shards

/-- Exact finite list of all leaf shard preimages hashed by `prollyLeafShardsWith h m`. -/
def leafShardPreimages (m : Multimap) : List Bytes :=
  (prollyLeafChunks m).filterMap fun
    | [] => none
    | r :: rs => some (shardPreimage (r :: rs))

/-- Exact finite list of all preimages hashed during `multimapRootWith h m`:
every leaf shard preimage plus every inner/root preimage of `shardTreeRootWith h`. -/
def multimapPreimagesWith (h : Bytes → Bytes) (m : Multimap) : List Bytes :=
  leafShardPreimages m ++ shardTreePreimagesWith h ((prollyLeafShardsWith h m).map Prod.fst)

/-- Exact finite list of all BLAKE3 preimages hashed during `multimapRoot m`. -/
def multimapPreimages (m : Multimap) : List Bytes :=
  multimapPreimagesWith Blake3.hash256 m

/-! ## Injectivity & Constructive Collision Soundness of `shardTreeRoot` and `multimapRoot` -/

private theorem wellFormedItems_of_all {α : Type} (f : α → Cbor.Value) :
    ∀ (xs : List α), (∀ x ∈ xs, (f x).wellFormed = true) →
      Cbor.wellFormedItems (xs.map f) = true
  | [], _ => rfl
  | hd :: tl, hAll => by
    simp only [List.map_cons, Cbor.wellFormedItems, hAll hd List.mem_cons_self, Bool.true_and]
    exact wellFormedItems_of_all f tl fun x hx => hAll x (List.mem_cons_of_mem _ hx)

private theorem zoneShardMetaToValue_wf {z : ZoneShardMeta}
    (hMin : z.minKey.length < Cbor.limit) (hMax : z.maxKey.length < Cbor.limit)
    (hId : z.nodeId.bytes.length < Cbor.limit) :
    (zoneShardMetaToValue z).wellFormed = true := by
  simp only [zoneShardMetaToValue, Format.digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
    List.length_cons, List.length_nil, Bool.and_eq_true, decide_eq_true_eq]
  simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
  exact ⟨⟨by decide, by omega⟩, hMin, hMax, hId, trivial⟩

private theorem shardInnerChildToValue_wf {c : Bytes × Digest}
    (hK : c.1.length < Cbor.limit) (hD : c.2.bytes.length < Cbor.limit) :
    (shardInnerChildToValue c).wellFormed = true := by
  simp only [shardInnerChildToValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
    List.length_cons, List.length_nil, Bool.and_eq_true, decide_eq_true_eq]
  simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
  exact ⟨⟨by decide, by omega⟩, hK, hD, trivial⟩

private theorem shardLevel1_value_wf {zs : List ZoneShardMeta} (hv : shardsValid zs = true) :
    (Cbor.Value.array [.uint 1, .array (zs.map zoneShardMetaToValue)]).wellFormed = true := by
  obtain ⟨hLen, hAll⟩ := shardsValid_iff.mp hv
  have hZsDepth : Cbor.depthItems (zs.map zoneShardMetaToValue) ≤ 2 :=
    Cbor.depthItems_map_le zoneShardMetaToValue zs 2 fun z _ => by
      simp [zoneShardMetaToValue, Format.digestValue, Cbor.Value.depth, Cbor.depthItems]
  simp only [Cbor.Value.wellFormed, Cbor.wellFormedItems, List.length_cons, List.length_nil,
    List.length_map, Bool.and_eq_true, decide_eq_true_eq]
  refine ⟨⟨by decide, by simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]; omega⟩,
    by decide, ⟨⟨hLen, by simp [Cbor.maxCborDepth]; omega⟩,
      wellFormedItems_of_all zoneShardMetaToValue zs fun z hz => ?_⟩, trivial⟩
  obtain ⟨hMin, hMax, hId⟩ := hAll z hz
  exact zoneShardMetaToValue_wf hMin hMax hId

private theorem shardInner_value_wf {level : Nat} {nodes : List (Bytes × Digest)}
    (hLevel : level < Cbor.limit) (hLen : nodes.length < Cbor.limit)
    (hAll : ∀ c ∈ nodes, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit) :
    (Cbor.Value.array [.uint level, .array (nodes.map shardInnerChildToValue)]).wellFormed = true := by
  have hNodesDepth : Cbor.depthItems (nodes.map shardInnerChildToValue) ≤ 2 :=
    Cbor.depthItems_map_le shardInnerChildToValue nodes 2 fun c _ => by
      simp [shardInnerChildToValue, Cbor.Value.depth, Cbor.depthItems]
  simp only [Cbor.Value.wellFormed, Cbor.wellFormedItems, List.length_cons, List.length_nil,
    List.length_map, Bool.and_eq_true, decide_eq_true_eq]
  refine ⟨⟨by decide, by simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]; omega⟩,
    hLevel, ⟨⟨hLen, by simp [Cbor.maxCborDepth]; omega⟩,
      wellFormedItems_of_all shardInnerChildToValue nodes fun c hc => ?_⟩, trivial⟩
  obtain ⟨hK, hD⟩ := hAll c hc
  exact shardInnerChildToValue_wf hK hD

private theorem zoneShardMetaToValue_inj : ∀ {xs ys : List ZoneShardMeta},
    xs.map zoneShardMetaToValue = ys.map zoneShardMetaToValue → xs = ys
  | [], [], _ => rfl
  | _ :: _, [], h => by cases h
  | [], _ :: _, h => by cases h
  | ⟨m₁, x₁, ⟨d₁⟩⟩ :: xs, ⟨m₂, x₂, ⟨d₂⟩⟩ :: ys, h => by
    simp only [List.map_cons, List.cons.injEq, zoneShardMetaToValue, Format.digestValue,
      Cbor.Value.array.injEq, Cbor.Value.bytes.injEq] at h
    obtain ⟨⟨rfl, rfl, rfl, _⟩, hTl⟩ := h
    exact congrArg _ (zoneShardMetaToValue_inj hTl)

private theorem shardInnerChildToValue_inj : ∀ {xs ys : List (Bytes × Digest)},
    xs.map shardInnerChildToValue = ys.map shardInnerChildToValue → xs = ys
  | [], [], _ => rfl
  | _ :: _, [], h => by cases h
  | [], _ :: _, h => by cases h
  | (k₁, ⟨d₁⟩) :: xs, (k₂, ⟨d₂⟩) :: ys, h => by
    simp only [List.map_cons, List.cons.injEq, shardInnerChildToValue,
      Cbor.Value.array.injEq, Cbor.Value.bytes.injEq] at h
    obtain ⟨⟨rfl, rfl, _⟩, hTl⟩ := h
    exact congrArg _ (shardInnerChildToValue_inj hTl)

private theorem shardInnerPreimage_inj {dom : Bytes} (hNoZero : (0 : UInt8) ∉ dom)
    {l₁ l₂ : Nat} {ns₁ ns₂ : List (Bytes × Digest)}
    (hl₁ : l₁ < Cbor.limit) (hl₂ : l₂ < Cbor.limit)
    (hLen₁ : ns₁.length < Cbor.limit) (hLen₂ : ns₂.length < Cbor.limit)
    (hAll₁ : ∀ c ∈ ns₁, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit)
    (hAll₂ : ∀ c ∈ ns₂, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit)
    (hEq : shardInnerPreimage dom l₁ ns₁ = shardInnerPreimage dom l₂ ns₂) :
    l₁ = l₂ ∧ ns₁ = ns₂ := by
  obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective hNoZero hNoZero hEq
  have hVal := Cbor.encode_injective
    (shardInner_value_wf hl₁ hLen₁ hAll₁) (shardInner_value_wf hl₂ hLen₂ hAll₂) hEnc
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.uint.injEq] at hVal
  exact ⟨hVal.1, shardInnerChildToValue_inj hVal.2.1⟩

private theorem list_len_le_flatten_core {α : Type} : ∀ {xs : List α} {xss : List (List α)},
    xs ∈ xss → xs.length ≤ xss.flatten.length
  | _, [], h => by cases h
  | xs, hd :: tl, h => by
    simp only [List.flatten_cons, List.length_append]
    rcases List.mem_cons.mp h with rfl | hTl
    · exact Nat.le_add_right _ _
    · exact Nat.le_trans (list_len_le_flatten_core hTl) (Nat.le_add_left _ _)

private theorem getLast?_mem {α : Type} : ∀ {xs : List α} {x : α},
    xs.getLast? = some x → x ∈ xs
  | [], _, h => by cases h
  | [a], x, h => by simp at h; subst h; exact List.mem_cons_self
  | _ :: b :: tl, x, h => by
    simp only [List.getLast?_cons_cons] at h
    exact List.mem_cons_of_mem _ (getLast?_mem h)

private theorem shardTreeStackWith_shape (h : Bytes → Bytes) :
    ∀ (fuel level : Nat) (nodes : List (Bytes × Digest)),
      (∀ bs ∈ shardTreeStackPreimagesWith h fuel level nodes, (h bs).length < Cbor.limit) →
      level + fuel < Cbor.limit →
      nodes.length < Cbor.limit →
      (∀ c ∈ nodes, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit) →
      ∃ L top, level ≤ L ∧ L ≤ level + fuel ∧
        top.length < Cbor.limit ∧
        (∀ c ∈ top, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit) ∧
        shardInnerPreimage multimapRootDomain L top ∈ shardTreeStackPreimagesWith h fuel level nodes ∧
        shardTreeStackWith h fuel level nodes = ⟨h (shardInnerPreimage multimapRootDomain L top)⟩
  | 0, level, nodes, _, _, hLen, hAll =>
    ⟨level, nodes, Nat.le_refl _, Nat.le_refl _, hLen, hAll, List.mem_cons_self, rfl⟩
  | fuel + 1, level, nodes, hBound, hLvl, hLen, hAll => by
    unfold shardTreeStackWith
    unfold shardTreeStackPreimagesWith at hBound ⊢
    dsimp only at hBound ⊢
    cases hCut : Prolly.cut multimapProfile.limit (fun p => multimapProfile.ends level p.1) nodes with
    | nil =>
      exact ⟨level, nodes, Nat.le_refl _, Nat.le_add_right _ _, hLen, hAll, List.mem_cons_self, rfl⟩
    | cons c1 rest =>
      cases rest with
      | nil =>
        exact ⟨level, nodes, Nat.le_refl _, Nat.le_add_right _ _, hLen, hAll, List.mem_cons_self, rfl⟩
      | cons c2 more =>
        rw [hCut] at hBound
        dsimp only at hBound
        have hFlat : (c1 :: c2 :: more).flatten = nodes := by
          rw [← hCut]; exact Prolly.cut_flatten _ _ _
        have hCutLen : (c1 :: c2 :: more).length ≤ nodes.length := by
          rw [← hCut]; exact Prolly.cut_length _ _ _
        let cur : List Bytes := (c1 :: c2 :: more).map fun chunk =>
          shardInnerPreimage multimapInnerDomain level chunk
        let next : List (Bytes × Digest) := (c1 :: c2 :: more).map fun chunk =>
          ((chunk.getLast?.map Prod.fst).getD [], Digest.mk (h (shardInnerPreimage multimapInnerDomain level chunk)))
        have hNextLen : next.length < Cbor.limit := by
          simp only [next, List.length_map]; omega
        have hNextAll : ∀ c ∈ next, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit := by
          intro c hc
          obtain ⟨chunk, hChunkIn, rfl⟩ := List.mem_map.mp hc
          refine ⟨?_, hBound _ (List.mem_append_left _ (List.mem_map.mpr ⟨chunk, hChunkIn, rfl⟩))⟩
          cases hLast : chunk.getLast? with
          | none => simp [Cbor.limit]
          | some p =>
            have hpIn : p ∈ nodes := by
              rw [← hFlat]
              exact List.mem_flatten.mpr ⟨chunk, hChunkIn, getLast?_mem hLast⟩
            simpa using (hAll p hpIn).1
        have hBoundNext : ∀ bs ∈ shardTreeStackPreimagesWith h fuel (level + 1) next,
            (h bs).length < Cbor.limit :=
          fun bs hbs => hBound bs (List.mem_append_right _ hbs)
        obtain ⟨L, top, hLe1, hLe2, hTopLen, hTopAll, hMem, hEq⟩ :=
          shardTreeStackWith_shape h fuel (level + 1) next hBoundNext (by omega) hNextLen hNextAll
        exact ⟨L, top, by omega, by omega, hTopLen, hTopAll, List.mem_append_right _ hMem, hEq⟩

private theorem shardTreeStackWith_eq_or_collides (h : Bytes → Bytes) :
    ∀ (fuel₁ fuel₂ level : Nat) (ns₁ ns₂ : List (Bytes × Digest)),
      (∀ bs ∈ shardTreeStackPreimagesWith h fuel₁ level ns₁, (h bs).length < Cbor.limit) →
      (∀ bs ∈ shardTreeStackPreimagesWith h fuel₂ level ns₂, (h bs).length < Cbor.limit) →
      level + fuel₁ < Cbor.limit → level + fuel₂ < Cbor.limit →
      ns₁.length < Cbor.limit → ns₂.length < Cbor.limit →
      (∀ c ∈ ns₁, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit) →
      (∀ c ∈ ns₂, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit) →
      shardTreeStackWith h fuel₁ level ns₁ = shardTreeStackWith h fuel₂ level ns₂ →
      ns₁ = ns₂ ∨ Blake3.CollidesIn h
        (shardTreeStackPreimagesWith h fuel₁ level ns₁)
        (shardTreeStackPreimagesWith h fuel₂ level ns₂) := by
  intro fuel₁
  induction fuel₁ with
  | zero =>
    intro fuel₂ level ns₁ ns₂ hB1 hB2 hL1 hL2 hLen1 hLen2 hAll1 hAll2 hSame
    have hPre1Mem : shardInnerPreimage multimapRootDomain level ns₁ ∈
        shardTreeStackPreimagesWith h 0 level ns₁ := List.mem_cons_self
    cases fuel₂ with
    | zero =>
      simp only [shardTreeStackWith] at hSame
      by_cases hP0 : shardInnerPreimage multimapRootDomain level ns₁ =
          shardInnerPreimage multimapRootDomain level ns₂
      · exact .inl (shardInnerPreimage_inj multimapRootDomain_no_zero
          (by omega) (by omega) hLen1 hLen2 hAll1 hAll2 hP0).2
      · exact .inr ⟨_, hPre1Mem, _, List.mem_cons_self, hP0, Digest.mk.inj hSame⟩
    | succ f2 =>
      have hStep0 : shardTreeStackWith h 0 level ns₁ =
          ⟨h (shardInnerPreimage multimapRootDomain level ns₁)⟩ := rfl
      rw [hStep0] at hSame
      cases hCut2 : Prolly.cut multimapProfile.limit (fun p => multimapProfile.ends level p.1) ns₂ with
      | nil =>
        have hStep2 : shardTreeStackWith h (f2 + 1) level ns₂ =
            ⟨h (shardInnerPreimage multimapRootDomain level ns₂)⟩ := by
          simp [shardTreeStackWith, hCut2]
        rw [hStep2] at hSame
        have hPre2Mem : shardInnerPreimage multimapRootDomain level ns₂ ∈
            shardTreeStackPreimagesWith h (f2 + 1) level ns₂ := by
          simp [shardTreeStackPreimagesWith, hCut2]
        by_cases hP0 : shardInnerPreimage multimapRootDomain level ns₁ =
            shardInnerPreimage multimapRootDomain level ns₂
        · exact .inl (shardInnerPreimage_inj multimapRootDomain_no_zero
            (by omega) (by omega) hLen1 hLen2 hAll1 hAll2 hP0).2
        · exact .inr ⟨_, hPre1Mem, _, hPre2Mem, hP0, Digest.mk.inj hSame⟩
      | cons c1 rest2 =>
        cases rest2 with
        | nil =>
          have hStep2 : shardTreeStackWith h (f2 + 1) level ns₂ =
              ⟨h (shardInnerPreimage multimapRootDomain level ns₂)⟩ := by
            simp [shardTreeStackWith, hCut2]
          rw [hStep2] at hSame
          have hPre2Mem : shardInnerPreimage multimapRootDomain level ns₂ ∈
              shardTreeStackPreimagesWith h (f2 + 1) level ns₂ := by
            simp [shardTreeStackPreimagesWith, hCut2]
          by_cases hP0 : shardInnerPreimage multimapRootDomain level ns₁ =
              shardInnerPreimage multimapRootDomain level ns₂
          · exact .inl (shardInnerPreimage_inj multimapRootDomain_no_zero
              (by omega) (by omega) hLen1 hLen2 hAll1 hAll2 hP0).2
          · exact .inr ⟨_, hPre1Mem, _, hPre2Mem, hP0, Digest.mk.inj hSame⟩
        | cons c2 more2 =>
          have hFlat2 : (c1 :: c2 :: more2).flatten = ns₂ := by
            rw [← hCut2]; exact Prolly.cut_flatten _ _ _
          have hCutLen2 : (c1 :: c2 :: more2).length ≤ ns₂.length := by
            rw [← hCut2]; exact Prolly.cut_length _ _ _
          let next2 : List (Bytes × Digest) := (c1 :: c2 :: more2).map fun chunk =>
            ((chunk.getLast?.map Prod.fst).getD [], Digest.mk (h (shardInnerPreimage multimapInnerDomain level chunk)))
          have hStep2 : shardTreeStackWith h (f2 + 1) level ns₂ =
              shardTreeStackWith h f2 (level + 1) next2 := by
            simp [shardTreeStackWith, hCut2, next2]
          rw [hStep2] at hSame
          have hPre2Eq : shardTreeStackPreimagesWith h (f2 + 1) level ns₂ =
              ((c1 :: c2 :: more2).map fun chunk => shardInnerPreimage multimapInnerDomain level chunk) ++
                shardTreeStackPreimagesWith h f2 (level + 1) next2 := by
            simp [shardTreeStackPreimagesWith, hCut2, next2]
          have hB2' := hB2
          rw [hPre2Eq] at hB2'
          have hNextLen2 : next2.length < Cbor.limit := by simp only [next2, List.length_map]; omega
          have hNextAll2 : ∀ c ∈ next2, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit := by
            intro c hc
            obtain ⟨chunk, hChunkIn, rfl⟩ := List.mem_map.mp hc
            refine ⟨?_, hB2' _ (List.mem_append_left _ (List.mem_map.mpr ⟨chunk, hChunkIn, rfl⟩))⟩
            cases hLast : chunk.getLast? with
            | none => simp [Cbor.limit]
            | some p =>
              have hpIn : p ∈ ns₂ := by
                rw [← hFlat2]; exact List.mem_flatten.mpr ⟨chunk, hChunkIn, getLast?_mem hLast⟩
              simpa using (hAll2 p hpIn).1
          have hBNext2 : ∀ bs ∈ shardTreeStackPreimagesWith h f2 (level + 1) next2,
              (h bs).length < Cbor.limit :=
            fun bs hbs => hB2' bs (List.mem_append_right _ hbs)
          obtain ⟨L2', top2', hLe2', hUB2', hTopLen2', hTopAll2', hTopMem2', hEq2'⟩ :=
            shardTreeStackWith_shape h f2 (level + 1) next2 hBNext2 (by omega) hNextLen2 hNextAll2
          rw [hEq2'] at hSame
          have hNePre : shardInnerPreimage multimapRootDomain level ns₁ ≠
              shardInnerPreimage multimapRootDomain L2' top2' := by
            intro hEqP
            have hEqL' := (shardInnerPreimage_inj multimapRootDomain_no_zero
              (by omega) (by omega) hLen1 hTopLen2' hAll1 hTopAll2' hEqP).1
            omega
          exact .inr ⟨_, hPre1Mem, _, hPre2Eq ▸ List.mem_append_right _ hTopMem2',
            hNePre, Digest.mk.inj hSame⟩
  | succ f1 ih =>
    intro fuel₂ level ns₁ ns₂ hB1 hB2 hL1 hL2 hLen1 hLen2 hAll1 hAll2 hSame
    have hStopCase :
        shardTreeStackWith h (f1 + 1) level ns₁ = ⟨h (shardInnerPreimage multimapRootDomain level ns₁)⟩ →
        shardInnerPreimage multimapRootDomain level ns₁ ∈
          shardTreeStackPreimagesWith h (f1 + 1) level ns₁ →
        ns₁ = ns₂ ∨ Blake3.CollidesIn h
          (shardTreeStackPreimagesWith h (f1 + 1) level ns₁)
          (shardTreeStackPreimagesWith h fuel₂ level ns₂) := by
      intro hStop1 hPre1Mem
      rw [hStop1] at hSame
      cases fuel₂ with
      | zero =>
        simp only [shardTreeStackWith] at hSame
        by_cases hP : shardInnerPreimage multimapRootDomain level ns₁ =
            shardInnerPreimage multimapRootDomain level ns₂
        · exact .inl (shardInnerPreimage_inj multimapRootDomain_no_zero
            (by omega) (by omega) hLen1 hLen2 hAll1 hAll2 hP).2
        · exact .inr ⟨_, hPre1Mem, _, List.mem_cons_self, hP, Digest.mk.inj hSame⟩
      | succ f2 =>
        unfold shardTreeStackWith at hSame
        dsimp only at hSame
        cases hCut2 : Prolly.cut multimapProfile.limit (fun p => multimapProfile.ends level p.1) ns₂ with
        | nil =>
          rw [hCut2] at hSame
          have hPre2Mem : shardInnerPreimage multimapRootDomain level ns₂ ∈
              shardTreeStackPreimagesWith h (f2 + 1) level ns₂ := by
            simp [shardTreeStackPreimagesWith, hCut2]
          by_cases hP : shardInnerPreimage multimapRootDomain level ns₁ =
              shardInnerPreimage multimapRootDomain level ns₂
          · exact .inl (shardInnerPreimage_inj multimapRootDomain_no_zero
              (by omega) (by omega) hLen1 hLen2 hAll1 hAll2 hP).2
          · exact .inr ⟨_, hPre1Mem, _, hPre2Mem, hP, Digest.mk.inj hSame⟩
        | cons c1 rest2 =>
          cases rest2 with
          | nil =>
            rw [hCut2] at hSame
            have hPre2Mem : shardInnerPreimage multimapRootDomain level ns₂ ∈
                shardTreeStackPreimagesWith h (f2 + 1) level ns₂ := by
              simp [shardTreeStackPreimagesWith, hCut2]
            by_cases hP : shardInnerPreimage multimapRootDomain level ns₁ =
                shardInnerPreimage multimapRootDomain level ns₂
            · exact .inl (shardInnerPreimage_inj multimapRootDomain_no_zero
                (by omega) (by omega) hLen1 hLen2 hAll1 hAll2 hP).2
            · exact .inr ⟨_, hPre1Mem, _, hPre2Mem, hP, Digest.mk.inj hSame⟩
          | cons c2 more2 =>
            rw [hCut2] at hSame
            have hFlat2 : (c1 :: c2 :: more2).flatten = ns₂ := by
              rw [← hCut2]; exact Prolly.cut_flatten _ _ _
            have hCutLen2 : (c1 :: c2 :: more2).length ≤ ns₂.length := by
              rw [← hCut2]; exact Prolly.cut_length _ _ _
            let next2 : List (Bytes × Digest) := (c1 :: c2 :: more2).map fun chunk =>
              ((chunk.getLast?.map Prod.fst).getD [], Digest.mk (h (shardInnerPreimage multimapInnerDomain level chunk)))
            have hPre2Eq : shardTreeStackPreimagesWith h (f2 + 1) level ns₂ =
                ((c1 :: c2 :: more2).map fun chunk => shardInnerPreimage multimapInnerDomain level chunk) ++
                  shardTreeStackPreimagesWith h f2 (level + 1) next2 := by
              simp [shardTreeStackPreimagesWith, hCut2, next2]
            have hB2' := hB2
            rw [hPre2Eq] at hB2'
            have hNextLen2 : next2.length < Cbor.limit := by simp only [next2, List.length_map]; omega
            have hNextAll2 : ∀ c ∈ next2, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit := by
              intro c hc
              obtain ⟨chunk, hChunkIn, rfl⟩ := List.mem_map.mp hc
              refine ⟨?_, hB2' _ (List.mem_append_left _ (List.mem_map.mpr ⟨chunk, hChunkIn, rfl⟩))⟩
              cases hLast : chunk.getLast? with
              | none => simp [Cbor.limit]
              | some p =>
                have hpIn : p ∈ ns₂ := by
                  rw [← hFlat2]; exact List.mem_flatten.mpr ⟨chunk, hChunkIn, getLast?_mem hLast⟩
                simpa using (hAll2 p hpIn).1
            have hBNext2 : ∀ bs ∈ shardTreeStackPreimagesWith h f2 (level + 1) next2,
                (h bs).length < Cbor.limit :=
              fun bs hbs => hB2' bs (List.mem_append_right _ hbs)
            obtain ⟨L2', top2', hLe2', hUB2', hTopLen2', hTopAll2', hTopMem2', hEq2'⟩ :=
              shardTreeStackWith_shape h f2 (level + 1) next2 hBNext2 (by omega) hNextLen2 hNextAll2
            rw [hEq2'] at hSame
            have hNePre : shardInnerPreimage multimapRootDomain level ns₁ ≠
                shardInnerPreimage multimapRootDomain L2' top2' := by
              intro hEqP
              have hEqL' := (shardInnerPreimage_inj multimapRootDomain_no_zero
                (by omega) (by omega) hLen1 hTopLen2' hAll1 hTopAll2' hEqP).1
              omega
            exact .inr ⟨_, hPre1Mem, _, hPre2Eq ▸ List.mem_append_right _ hTopMem2',
              hNePre, Digest.mk.inj hSame⟩
    cases hCut1 : Prolly.cut multimapProfile.limit (fun p => multimapProfile.ends level p.1) ns₁ with
    | nil => exact hStopCase (by simp [shardTreeStackWith, hCut1]) (by simp [shardTreeStackPreimagesWith, hCut1])
    | cons a1 rest1 =>
      cases rest1 with
      | nil => exact hStopCase (by simp [shardTreeStackWith, hCut1]) (by simp [shardTreeStackPreimagesWith, hCut1])
      | cons a2 more1 =>
        have hFlat1 : (a1 :: a2 :: more1).flatten = ns₁ := by
          rw [← hCut1]; exact Prolly.cut_flatten _ _ _
        have hCutLen1 : (a1 :: a2 :: more1).length ≤ ns₁.length := by
          rw [← hCut1]; exact Prolly.cut_length _ _ _
        let next1 : List (Bytes × Digest) := (a1 :: a2 :: more1).map fun chunk =>
          ((chunk.getLast?.map Prod.fst).getD [], Digest.mk (h (shardInnerPreimage multimapInnerDomain level chunk)))
        have hPre1Eq : shardTreeStackPreimagesWith h (f1 + 1) level ns₁ =
            ((a1 :: a2 :: more1).map fun chunk => shardInnerPreimage multimapInnerDomain level chunk) ++
              shardTreeStackPreimagesWith h f1 (level + 1) next1 := by
          simp [shardTreeStackPreimagesWith, hCut1, next1]
        have hB1' := hB1
        rw [hPre1Eq] at hB1'
        have hNextLen1 : next1.length < Cbor.limit := by simp only [next1, List.length_map]; omega
        have hNextAll1 : ∀ c ∈ next1, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit := by
          intro c hc
          obtain ⟨chunk, hChunkIn, rfl⟩ := List.mem_map.mp hc
          refine ⟨?_, hB1' _ (List.mem_append_left _ (List.mem_map.mpr ⟨chunk, hChunkIn, rfl⟩))⟩
          cases hLast : chunk.getLast? with
          | none => simp [Cbor.limit]
          | some p =>
            have hpIn : p ∈ ns₁ := by
              rw [← hFlat1]; exact List.mem_flatten.mpr ⟨chunk, hChunkIn, getLast?_mem hLast⟩
            simpa using (hAll1 p hpIn).1
        have hBNext1 : ∀ bs ∈ shardTreeStackPreimagesWith h f1 (level + 1) next1,
            (h bs).length < Cbor.limit :=
          fun bs hbs => hB1' bs (List.mem_append_right _ hbs)
        have hStep1 : shardTreeStackWith h (f1 + 1) level ns₁ = shardTreeStackWith h f1 (level + 1) next1 := by
          simp [shardTreeStackWith, hCut1, next1]
        rw [hStep1] at hSame
        have hStop2Case :
            shardTreeStackWith h fuel₂ level ns₂ = ⟨h (shardInnerPreimage multimapRootDomain level ns₂)⟩ →
            shardInnerPreimage multimapRootDomain level ns₂ ∈
              shardTreeStackPreimagesWith h fuel₂ level ns₂ →
            ns₁ = ns₂ ∨ Blake3.CollidesIn h
              (shardTreeStackPreimagesWith h (f1 + 1) level ns₁)
              (shardTreeStackPreimagesWith h fuel₂ level ns₂) := by
          intro hStop2 hPre2Mem
          rw [hStop2] at hSame
          obtain ⟨L1', top1', hLe1', hUB1', hTopLen1', hTopAll1', hTopMem1', hEq1'⟩ :=
            shardTreeStackWith_shape h f1 (level + 1) next1 hBNext1 (by omega) hNextLen1 hNextAll1
          rw [hEq1'] at hSame
          have hNePre : shardInnerPreimage multimapRootDomain L1' top1' ≠
              shardInnerPreimage multimapRootDomain level ns₂ := by
            intro hEqP
            have hEqL' := (shardInnerPreimage_inj multimapRootDomain_no_zero
              (by omega) (by omega) hTopLen1' hLen2 hTopAll1' hAll2 hEqP).1
            omega
          exact .inr ⟨_, hPre1Eq ▸ List.mem_append_right _ hTopMem1', _, hPre2Mem,
            hNePre, Digest.mk.inj hSame⟩
        cases fuel₂ with
        | zero => exact hStop2Case rfl List.mem_cons_self
        | succ f2 =>
          cases hCut2 : Prolly.cut multimapProfile.limit (fun p => multimapProfile.ends level p.1) ns₂ with
          | nil => exact hStop2Case (by simp [shardTreeStackWith, hCut2]) (by simp [shardTreeStackPreimagesWith, hCut2])
          | cons b1 rest2 =>
            cases rest2 with
            | nil => exact hStop2Case (by simp [shardTreeStackWith, hCut2]) (by simp [shardTreeStackPreimagesWith, hCut2])
            | cons b2 more2 =>
              have hFlat2 : (b1 :: b2 :: more2).flatten = ns₂ := by
                rw [← hCut2]; exact Prolly.cut_flatten _ _ _
              have hCutLen2 : (b1 :: b2 :: more2).length ≤ ns₂.length := by
                rw [← hCut2]; exact Prolly.cut_length _ _ _
              let next2 : List (Bytes × Digest) := (b1 :: b2 :: more2).map fun chunk =>
                ((chunk.getLast?.map Prod.fst).getD [], Digest.mk (h (shardInnerPreimage multimapInnerDomain level chunk)))
              have hPre2Eq : shardTreeStackPreimagesWith h (f2 + 1) level ns₂ =
                  ((b1 :: b2 :: more2).map fun chunk => shardInnerPreimage multimapInnerDomain level chunk) ++
                    shardTreeStackPreimagesWith h f2 (level + 1) next2 := by
                simp [shardTreeStackPreimagesWith, hCut2, next2]
              have hB2' := hB2
              rw [hPre2Eq] at hB2'
              have hNextLen2 : next2.length < Cbor.limit := by simp only [next2, List.length_map]; omega
              have hNextAll2 : ∀ c ∈ next2, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit := by
                intro c hc
                obtain ⟨chunk, hChunkIn, rfl⟩ := List.mem_map.mp hc
                refine ⟨?_, hB2' _ (List.mem_append_left _ (List.mem_map.mpr ⟨chunk, hChunkIn, rfl⟩))⟩
                cases hLast : chunk.getLast? with
                | none => simp [Cbor.limit]
                | some p =>
                  have hpIn : p ∈ ns₂ := by
                    rw [← hFlat2]; exact List.mem_flatten.mpr ⟨chunk, hChunkIn, getLast?_mem hLast⟩
                  simpa using (hAll2 p hpIn).1
              have hBNext2 : ∀ bs ∈ shardTreeStackPreimagesWith h f2 (level + 1) next2,
                  (h bs).length < Cbor.limit :=
                fun bs hbs => hB2' bs (List.mem_append_right _ hbs)
              have hStep2 : shardTreeStackWith h (f2 + 1) level ns₂ = shardTreeStackWith h f2 (level + 1) next2 := by
                simp [shardTreeStackWith, hCut2, next2]
              rw [hStep2] at hSame
              rcases ih f2 (level + 1) next1 next2 hBNext1 hBNext2 (by omega) (by omega)
                  hNextLen1 hNextLen2 hNextAll1 hNextAll2 hSame with hNextEq | hCol
              · have hChunksEq :
                    ∀ (cs₁ cs₂ : List (List (Bytes × Digest))),
                      (∀ c ∈ cs₁, c.length < Cbor.limit ∧ ∀ p ∈ c, p.1.length < Cbor.limit ∧ p.2.bytes.length < Cbor.limit) →
                      (∀ c ∈ cs₂, c.length < Cbor.limit ∧ ∀ p ∈ c, p.1.length < Cbor.limit ∧ p.2.bytes.length < Cbor.limit) →
                      cs₁.map (fun chunk => ((chunk.getLast?.map Prod.fst).getD [], Digest.mk (h (shardInnerPreimage multimapInnerDomain level chunk)))) =
                      cs₂.map (fun chunk => ((chunk.getLast?.map Prod.fst).getD [], Digest.mk (h (shardInnerPreimage multimapInnerDomain level chunk)))) →
                      cs₁ = cs₂ ∨ Blake3.CollidesIn h
                        (cs₁.map fun chunk => shardInnerPreimage multimapInnerDomain level chunk)
                        (cs₂.map fun chunk => shardInnerPreimage multimapInnerDomain level chunk) := by
                  intro cs₁
                  induction cs₁ with
                  | nil =>
                    intro cs₂ _ _ hM; cases cs₂ with
                    | nil => exact .inl rfl
                    | cons _ _ => cases hM
                  | cons u us ihCs =>
                    intro cs₂ hV1 hV2 hM
                    cases cs₂ with
                    | nil => cases hM
                    | cons v vs =>
                      simp only [List.map_cons, List.cons.injEq, Prod.mk.injEq, Digest.mk.injEq] at hM
                      obtain ⟨⟨_, hHashEq⟩, hTlEq⟩ := hM
                      by_cases hPreEq : shardInnerPreimage multimapInnerDomain level u =
                          shardInnerPreimage multimapInnerDomain level v
                      · have ⟨hULen, hUAll⟩ := hV1 u List.mem_cons_self
                        have ⟨hVLen, hVAll⟩ := hV2 v List.mem_cons_self
                        have hUV : u = v := (shardInnerPreimage_inj multimapInnerDomain_no_zero
                          (by omega) (by omega) hULen hVLen hUAll hVAll hPreEq).2
                        subst hUV
                        rcases ihCs vs (fun c hc => hV1 c (List.mem_cons_of_mem _ hc))
                            (fun c hc => hV2 c (List.mem_cons_of_mem _ hc)) hTlEq with rfl | hC
                        · exact .inl rfl
                        · exact .inr (hC.mono (fun _ hx => List.mem_cons_of_mem _ hx)
                            (fun _ hy => List.mem_cons_of_mem _ hy))
                      · exact .inr ⟨_, List.mem_cons_self, _, List.mem_cons_self, hPreEq, hHashEq⟩
                have hCs1Valid : ∀ c ∈ (a1 :: a2 :: more1),
                    c.length < Cbor.limit ∧ ∀ p ∈ c, p.1.length < Cbor.limit ∧ p.2.bytes.length < Cbor.limit := by
                  intro c hc
                  have hLe := list_len_le_flatten_core hc
                  rw [hFlat1] at hLe
                  exact ⟨by omega, fun p hp => hAll1 p (hFlat1 ▸ List.mem_flatten.mpr ⟨c, hc, hp⟩)⟩
                have hCs2Valid : ∀ c ∈ (b1 :: b2 :: more2),
                    c.length < Cbor.limit ∧ ∀ p ∈ c, p.1.length < Cbor.limit ∧ p.2.bytes.length < Cbor.limit := by
                  intro c hc
                  have hLe := list_len_le_flatten_core hc
                  rw [hFlat2] at hLe
                  exact ⟨by omega, fun p hp => hAll2 p (hFlat2 ▸ List.mem_flatten.mpr ⟨c, hc, hp⟩)⟩
                rcases hChunksEq _ _ hCs1Valid hCs2Valid hNextEq with hEqCs | hCol
                · exact .inl (by rw [← hFlat1, hEqCs, hFlat2])
                · exact .inr (hCol.mono
                    (fun _ hx => hPre1Eq ▸ List.mem_append_left _ hx)
                    (fun _ hy => hPre2Eq ▸ List.mem_append_left _ hy))
              · exact .inr (hCol.mono
                  (fun _ hx => hPre1Eq ▸ List.mem_append_right _ hx)
                  (fun _ hy => hPre2Eq ▸ List.mem_append_right _ hy))

/-- **Constructive Prolly Shard-Tree Root Soundness (`shardTreeRootWith_eq_or_collides`):**
For ANY two CBOR-valid `List ZoneShardMeta` with equal `shardTreeRootWith h`
and local length bound on the finite hashed preimages, either `s₁ = s₂` strictly
OR two concrete preimages in `shardTreePreimagesWith h s₁` and
`shardTreePreimagesWith h s₂` collide under `h` (`Blake3.CollidesIn`). -/
theorem shardTreeRootWith_eq_or_collides {h : Bytes → Bytes}
    {s₁ s₂ : List ZoneShardMeta}
    (hBound : ∀ bs ∈ shardTreePreimagesWith h s₁ ++ shardTreePreimagesWith h s₂,
      (h bs).length < Cbor.limit)
    (v₁ : shardsValid s₁ = true) (v₂ : shardsValid s₂ = true)
    (same : shardTreeRootWith h s₁ = shardTreeRootWith h s₂) :
    s₁ = s₂ ∨ Blake3.CollidesIn h (shardTreePreimagesWith h s₁) (shardTreePreimagesWith h s₂) := by
  have hB1 : ∀ bs ∈ shardTreePreimagesWith h s₁, (h bs).length < Cbor.limit :=
    fun bs hbs => hBound bs (List.mem_append_left _ hbs)
  have hB2 : ∀ bs ∈ shardTreePreimagesWith h s₂, (h bs).length < Cbor.limit :=
    fun bs hbs => hBound bs (List.mem_append_right _ hbs)
  have hEmptyWf : (Cbor.Value.array [.uint 0, .array []]).wellFormed = true := by decide
  have hFuelLt : ∀ n, 2 + shardTreeFuel n < Cbor.limit := by
    intro n
    have hLe : shardTreeFuel n ≤ 136 := by dsimp [shardTreeFuel, multimapProfile]; omega
    have hLim : 140 < Cbor.limit := by decide
    omega
  have hLevel1Inj : ∀ {dom : Bytes}, (0 : UInt8) ∉ dom →
      ∀ {xs ys : List ZoneShardMeta}, shardsValid xs = true → shardsValid ys = true →
      shardLevel1Preimage dom xs = shardLevel1Preimage dom ys → xs = ys := by
    intro dom hNZ xs ys hvx hvy hEq
    obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective hNZ hNZ hEq
    have hVal := Cbor.encode_injective (shardLevel1_value_wf hvx) (shardLevel1_value_wf hvy) hEnc
    simp only [Cbor.Value.array.injEq, List.cons.injEq] at hVal
    exact zoneShardMetaToValue_inj hVal.2.1
  have hNe0_1 : ∀ {xs : List ZoneShardMeta}, shardsValid xs = true →
      shardEmptyPreimage ≠ shardLevel1Preimage multimapRootDomain xs := by
    intro xs hvx hEq
    obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective
      multimapRootDomain_no_zero multimapRootDomain_no_zero hEq
    have hVal := Cbor.encode_injective hEmptyWf (shardLevel1_value_wf hvx) hEnc
    simp at hVal
  have hNe0_ge2 : ∀ {L : Nat} {top : List (Bytes × Digest)},
      2 ≤ L → L < Cbor.limit → top.length < Cbor.limit →
      (∀ c ∈ top, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit) →
      shardEmptyPreimage ≠ shardInnerPreimage multimapRootDomain L top := by
    intro L top hGe2 hL hTL hTA hEq
    obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective
      multimapRootDomain_no_zero multimapRootDomain_no_zero hEq
    have hVal := Cbor.encode_injective hEmptyWf (shardInner_value_wf hL hTL hTA) hEnc
    simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.uint.injEq] at hVal
    omega
  have hNe1_ge2 : ∀ {xs : List ZoneShardMeta} {L : Nat} {top : List (Bytes × Digest)},
      shardsValid xs = true → 2 ≤ L → L < Cbor.limit → top.length < Cbor.limit →
      (∀ c ∈ top, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit) →
      shardLevel1Preimage multimapRootDomain xs ≠ shardInnerPreimage multimapRootDomain L top := by
    intro xs L top hvx hGe2 hL hTL hTA hEq
    obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective
      multimapRootDomain_no_zero multimapRootDomain_no_zero hEq
    have hVal := Cbor.encode_injective (shardLevel1_value_wf hvx) (shardInner_value_wf hL hTL hTA) hEnc
    simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.uint.injEq] at hVal
    omega
  have hShardTreeShape : ∀ (s : List ZoneShardMeta),
      (∀ bs ∈ shardTreePreimagesWith h s, (h bs).length < Cbor.limit) →
      shardsValid s = true → s ≠ [] →
      (shardLevel1Preimage multimapRootDomain s ∈ shardTreePreimagesWith h s ∧
        shardTreeRootWith h s = ⟨h (shardLevel1Preimage multimapRootDomain s)⟩) ∨
      ∃ L top, 2 ≤ L ∧ L < Cbor.limit ∧ top.length < Cbor.limit ∧
        (∀ c ∈ top, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit) ∧
        shardInnerPreimage multimapRootDomain L top ∈ shardTreePreimagesWith h s ∧
        shardTreeRootWith h s = ⟨h (shardInnerPreimage multimapRootDomain L top)⟩ := by
    intro s hBs hs hNe
    cases s with
    | nil => exact absurd rfl hNe
    | cons z zs =>
      unfold shardTreeRootWith
      unfold shardTreePreimagesWith at hBs ⊢
      dsimp only at hBs ⊢
      cases hCut : Prolly.cut multimapProfile.limit (fun z => multimapProfile.ends 1 z.maxKey) (z :: zs) with
      | nil => exact .inl ⟨List.mem_cons_self, rfl⟩
      | cons c1 rest =>
        cases rest with
        | nil => exact .inl ⟨List.mem_cons_self, rfl⟩
        | cons c2 more =>
          rw [hCut] at hBs
          dsimp only at hBs
          obtain ⟨hSLen, hSAll⟩ := shardsValid_iff.mp hs
          have hFlat : (c1 :: c2 :: more).flatten = z :: zs := by
            rw [← hCut]; exact Prolly.cut_flatten _ _ _
          have hCutLen : (c1 :: c2 :: more).length ≤ (z :: zs).length := by
            rw [← hCut]; exact Prolly.cut_length _ _ _
          let l1 : List (Bytes × Digest) := (c1 :: c2 :: more).map fun chunk =>
            ((chunk.getLast?.map ZoneShardMeta.maxKey).getD [], Digest.mk (h (shardLevel1Preimage multimapInnerDomain chunk)))
          have hL1Len : l1.length < Cbor.limit := by simp only [l1, List.length_map]; omega
          have hL1All : ∀ c ∈ l1, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit := by
            intro c hc
            obtain ⟨chunk, hChunkIn, rfl⟩ := List.mem_map.mp hc
            refine ⟨?_, hBs _ (List.mem_append_left _ (List.mem_map.mpr ⟨chunk, hChunkIn, rfl⟩))⟩
            cases hLast : chunk.getLast? with
            | none => simp [Cbor.limit]
            | some zm =>
              have hzmIn : zm ∈ z :: zs := by
                rw [← hFlat]; exact List.mem_flatten.mpr ⟨chunk, hChunkIn, getLast?_mem hLast⟩
              simpa using (hSAll zm hzmIn).2.1
          have hBStack : ∀ bs ∈ shardTreeStackPreimagesWith h (shardTreeFuel (z :: zs).length) 2 l1,
              (h bs).length < Cbor.limit :=
            fun bs hbs => hBs bs (List.mem_append_right _ hbs)
          obtain ⟨L, top, hGe2, hUB, hTopLen, hTopAll, hTopMem, hEq⟩ :=
            shardTreeStackWith_shape h (shardTreeFuel (z :: zs).length) 2 l1
              hBStack (hFuelLt _) hL1Len hL1All
          exact .inr ⟨L, top, hGe2, by have := hFuelLt (z :: zs).length; omega,
            hTopLen, hTopAll, List.mem_append_right _ hTopMem, hEq⟩
  cases s₁ with
  | nil =>
    cases s₂ with
    | nil => exact .inl rfl
    | cons z₂ zs₂ =>
      have hNil : shardTreeRootWith h [] = ⟨h shardEmptyPreimage⟩ := rfl
      rw [hNil] at same
      rcases hShardTreeShape (z₂ :: zs₂) hB2 v₂ (by simp) with
        ⟨hMem2, h1⟩ | ⟨L, top, hGe2, hL, hTL, hTA, hMem2, h2⟩
      · rw [h1] at same
        exact .inr ⟨_, List.mem_cons_self, _, hMem2, hNe0_1 v₂, Digest.mk.inj same⟩
      · rw [h2] at same
        exact .inr ⟨_, List.mem_cons_self, _, hMem2, hNe0_ge2 hGe2 hL hTL hTA, Digest.mk.inj same⟩
  | cons z₁ zs₁ =>
    cases s₂ with
    | nil =>
      have hNil : shardTreeRootWith h [] = ⟨h shardEmptyPreimage⟩ := rfl
      rw [hNil] at same
      rcases hShardTreeShape (z₁ :: zs₁) hB1 v₁ (by simp) with
        ⟨hMem1, h1⟩ | ⟨L, top, hGe2, hL, hTL, hTA, hMem1, h2⟩
      · rw [h1] at same
        exact .inr ⟨_, hMem1, _, List.mem_cons_self, Ne.symm (hNe0_1 v₁), Digest.mk.inj same⟩
      · rw [h2] at same
        exact .inr ⟨_, hMem1, _, List.mem_cons_self, Ne.symm (hNe0_ge2 hGe2 hL hTL hTA), Digest.mk.inj same⟩
    | cons z₂ zs₂ =>
      have hStop1Case :
          shardTreeRootWith h (z₁ :: zs₁) = ⟨h (shardLevel1Preimage multimapRootDomain (z₁ :: zs₁))⟩ →
          shardLevel1Preimage multimapRootDomain (z₁ :: zs₁) ∈ shardTreePreimagesWith h (z₁ :: zs₁) →
          z₁ :: zs₁ = z₂ :: zs₂ ∨ Blake3.CollidesIn h
            (shardTreePreimagesWith h (z₁ :: zs₁)) (shardTreePreimagesWith h (z₂ :: zs₂)) := by
        intro h1 hMem1
        rw [h1] at same
        rcases hShardTreeShape (z₂ :: zs₂) hB2 v₂ (by simp) with
          ⟨hMem2, h2⟩ | ⟨L, top, hGe2, hL, hTL, hTA, hMem2, h2⟩
        · rw [h2] at same
          by_cases hP : shardLevel1Preimage multimapRootDomain (z₁ :: zs₁) =
              shardLevel1Preimage multimapRootDomain (z₂ :: zs₂)
          · exact .inl (hLevel1Inj multimapRootDomain_no_zero v₁ v₂ hP)
          · exact .inr ⟨_, hMem1, _, hMem2, hP, Digest.mk.inj same⟩
        · rw [h2] at same
          exact .inr ⟨_, hMem1, _, hMem2, hNe1_ge2 v₁ hGe2 hL hTL hTA, Digest.mk.inj same⟩
      cases hCut1 : Prolly.cut multimapProfile.limit (fun z => multimapProfile.ends 1 z.maxKey) (z₁ :: zs₁) with
      | nil => exact hStop1Case (by simp [shardTreeRootWith, hCut1]) (by simp [shardTreePreimagesWith, hCut1])
      | cons a1 rest1 =>
        cases rest1 with
        | nil => exact hStop1Case (by simp [shardTreeRootWith, hCut1]) (by simp [shardTreePreimagesWith, hCut1])
        | cons a2 more1 =>
          have hStop2Case :
              shardTreeRootWith h (z₂ :: zs₂) = ⟨h (shardLevel1Preimage multimapRootDomain (z₂ :: zs₂))⟩ →
              shardLevel1Preimage multimapRootDomain (z₂ :: zs₂) ∈ shardTreePreimagesWith h (z₂ :: zs₂) →
              z₁ :: zs₁ = z₂ :: zs₂ ∨ Blake3.CollidesIn h
                (shardTreePreimagesWith h (z₁ :: zs₁)) (shardTreePreimagesWith h (z₂ :: zs₂)) := by
            intro h2 hMem2
            rw [h2] at same
            rcases hShardTreeShape (z₁ :: zs₁) hB1 v₁ (by simp) with
              ⟨hMem1, h1⟩ | ⟨L, top, hGe2, hL, hTL, hTA, hMem1, h1⟩
            · rw [h1] at same
              by_cases hP : shardLevel1Preimage multimapRootDomain (z₁ :: zs₁) =
                  shardLevel1Preimage multimapRootDomain (z₂ :: zs₂)
              · exact .inl (hLevel1Inj multimapRootDomain_no_zero v₁ v₂ hP)
              · exact .inr ⟨_, hMem1, _, hMem2, hP, Digest.mk.inj same⟩
            · rw [h1] at same
              exact .inr ⟨_, hMem1, _, hMem2, Ne.symm (hNe1_ge2 v₂ hGe2 hL hTL hTA), Digest.mk.inj same⟩
          cases hCut2 : Prolly.cut multimapProfile.limit (fun z => multimapProfile.ends 1 z.maxKey) (z₂ :: zs₂) with
          | nil => exact hStop2Case (by simp [shardTreeRootWith, hCut2]) (by simp [shardTreePreimagesWith, hCut2])
          | cons b1 rest2 =>
            cases rest2 with
            | nil => exact hStop2Case (by simp [shardTreeRootWith, hCut2]) (by simp [shardTreePreimagesWith, hCut2])
            | cons b2 more2 =>
              obtain ⟨hLen1, hAll1⟩ := shardsValid_iff.mp v₁
              obtain ⟨hLen2, hAll2⟩ := shardsValid_iff.mp v₂
              have hFlat1 : (a1 :: a2 :: more1).flatten = z₁ :: zs₁ := by
                rw [← hCut1]; exact Prolly.cut_flatten _ _ _
              have hFlat2 : (b1 :: b2 :: more2).flatten = z₂ :: zs₂ := by
                rw [← hCut2]; exact Prolly.cut_flatten _ _ _
              have hCutLen1 : (a1 :: a2 :: more1).length ≤ (z₁ :: zs₁).length := by
                rw [← hCut1]; exact Prolly.cut_length _ _ _
              have hCutLen2 : (b1 :: b2 :: more2).length ≤ (z₂ :: zs₂).length := by
                rw [← hCut2]; exact Prolly.cut_length _ _ _
              let l1 : List (Bytes × Digest) := (a1 :: a2 :: more1).map fun chunk =>
                ((chunk.getLast?.map ZoneShardMeta.maxKey).getD [], Digest.mk (h (shardLevel1Preimage multimapInnerDomain chunk)))
              let l2 : List (Bytes × Digest) := (b1 :: b2 :: more2).map fun chunk =>
                ((chunk.getLast?.map ZoneShardMeta.maxKey).getD [], Digest.mk (h (shardLevel1Preimage multimapInnerDomain chunk)))
              have hPre1Eq : shardTreePreimagesWith h (z₁ :: zs₁) =
                  ((a1 :: a2 :: more1).map fun chunk => shardLevel1Preimage multimapInnerDomain chunk) ++
                    shardTreeStackPreimagesWith h (shardTreeFuel (z₁ :: zs₁).length) 2 l1 := by
                simp [shardTreePreimagesWith, hCut1, l1]
              have hPre2Eq : shardTreePreimagesWith h (z₂ :: zs₂) =
                  ((b1 :: b2 :: more2).map fun chunk => shardLevel1Preimage multimapInnerDomain chunk) ++
                    shardTreeStackPreimagesWith h (shardTreeFuel (z₂ :: zs₂).length) 2 l2 := by
                simp [shardTreePreimagesWith, hCut2, l2]
              have hB1' := hB1
              have hB2' := hB2
              rw [hPre1Eq] at hB1'
              rw [hPre2Eq] at hB2'
              have hL1Len : l1.length < Cbor.limit := by simp only [l1, List.length_map]; omega
              have hL2Len : l2.length < Cbor.limit := by simp only [l2, List.length_map]; omega
              have hL1All : ∀ c ∈ l1, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit := by
                intro c hc
                obtain ⟨chunk, hChunkIn, rfl⟩ := List.mem_map.mp hc
                refine ⟨?_, hB1' _ (List.mem_append_left _ (List.mem_map.mpr ⟨chunk, hChunkIn, rfl⟩))⟩
                cases hLast : chunk.getLast? with
                | none => simp [Cbor.limit]
                | some zm =>
                  have hzmIn : zm ∈ z₁ :: zs₁ := by
                    rw [← hFlat1]; exact List.mem_flatten.mpr ⟨chunk, hChunkIn, getLast?_mem hLast⟩
                  simpa using (hAll1 zm hzmIn).2.1
              have hL2All : ∀ c ∈ l2, c.1.length < Cbor.limit ∧ c.2.bytes.length < Cbor.limit := by
                intro c hc
                obtain ⟨chunk, hChunkIn, rfl⟩ := List.mem_map.mp hc
                refine ⟨?_, hB2' _ (List.mem_append_left _ (List.mem_map.mpr ⟨chunk, hChunkIn, rfl⟩))⟩
                cases hLast : chunk.getLast? with
                | none => simp [Cbor.limit]
                | some zm =>
                  have hzmIn : zm ∈ z₂ :: zs₂ := by
                    rw [← hFlat2]; exact List.mem_flatten.mpr ⟨chunk, hChunkIn, getLast?_mem hLast⟩
                  simpa using (hAll2 zm hzmIn).2.1
              have hBStack1 : ∀ bs ∈ shardTreeStackPreimagesWith h (shardTreeFuel (z₁ :: zs₁).length) 2 l1,
                  (h bs).length < Cbor.limit :=
                fun bs hbs => hB1' bs (List.mem_append_right _ hbs)
              have hBStack2 : ∀ bs ∈ shardTreeStackPreimagesWith h (shardTreeFuel (z₂ :: zs₂).length) 2 l2,
                  (h bs).length < Cbor.limit :=
                fun bs hbs => hB2' bs (List.mem_append_right _ hbs)
              have hSameStack :
                  shardTreeStackWith h (shardTreeFuel (z₁ :: zs₁).length) 2 l1 =
                  shardTreeStackWith h (shardTreeFuel (z₂ :: zs₂).length) 2 l2 := by
                simpa [shardTreeRootWith, hCut1, hCut2, l1, l2] using same
              rcases shardTreeStackWith_eq_or_collides h _ _ 2 l1 l2 hBStack1 hBStack2
                  (hFuelLt _) (hFuelLt _) hL1Len hL2Len hL1All hL2All hSameStack with hEqL1 | hCol
              · have hChunksEq :
                    ∀ (cs₁ cs₂ : List (List ZoneShardMeta)),
                      (∀ c ∈ cs₁, shardsValid c = true) →
                      (∀ c ∈ cs₂, shardsValid c = true) →
                      cs₁.map (fun chunk => ((chunk.getLast?.map ZoneShardMeta.maxKey).getD [], Digest.mk (h (shardLevel1Preimage multimapInnerDomain chunk)))) =
                      cs₂.map (fun chunk => ((chunk.getLast?.map ZoneShardMeta.maxKey).getD [], Digest.mk (h (shardLevel1Preimage multimapInnerDomain chunk)))) →
                      cs₁ = cs₂ ∨ Blake3.CollidesIn h
                        (cs₁.map fun chunk => shardLevel1Preimage multimapInnerDomain chunk)
                        (cs₂.map fun chunk => shardLevel1Preimage multimapInnerDomain chunk) := by
                  intro cs₁
                  induction cs₁ with
                  | nil =>
                    intro cs₂ _ _ hM; cases cs₂ with
                    | nil => exact .inl rfl
                    | cons _ _ => cases hM
                  | cons u us ihCs =>
                    intro cs₂ hV1 hV2 hM
                    cases cs₂ with
                    | nil => cases hM
                    | cons v vs =>
                      simp only [List.map_cons, List.cons.injEq, Prod.mk.injEq, Digest.mk.injEq] at hM
                      obtain ⟨⟨_, hHashEq⟩, hTlEq⟩ := hM
                      by_cases hPreEq : shardLevel1Preimage multimapInnerDomain u =
                          shardLevel1Preimage multimapInnerDomain v
                      · have hUV : u = v := hLevel1Inj multimapInnerDomain_no_zero
                          (hV1 u List.mem_cons_self) (hV2 v List.mem_cons_self) hPreEq
                        subst hUV
                        rcases ihCs vs (fun c hc => hV1 c (List.mem_cons_of_mem _ hc))
                            (fun c hc => hV2 c (List.mem_cons_of_mem _ hc)) hTlEq with rfl | hC
                        · exact .inl rfl
                        · exact .inr (hC.mono (fun _ hx => List.mem_cons_of_mem _ hx)
                            (fun _ hy => List.mem_cons_of_mem _ hy))
                      · exact .inr ⟨_, List.mem_cons_self, _, List.mem_cons_self, hPreEq, hHashEq⟩
                have hCs1Valid : ∀ c ∈ (a1 :: a2 :: more1), shardsValid c = true := by
                  intro c hc
                  have hLe := list_len_le_flatten_core hc
                  rw [hFlat1] at hLe
                  exact shardsValid_iff.mpr ⟨by omega, fun zm hzm =>
                    hAll1 zm (hFlat1 ▸ List.mem_flatten.mpr ⟨c, hc, hzm⟩)⟩
                have hCs2Valid : ∀ c ∈ (b1 :: b2 :: more2), shardsValid c = true := by
                  intro c hc
                  have hLe := list_len_le_flatten_core hc
                  rw [hFlat2] at hLe
                  exact shardsValid_iff.mpr ⟨by omega, fun zm hzm =>
                    hAll2 zm (hFlat2 ▸ List.mem_flatten.mpr ⟨c, hc, hzm⟩)⟩
                rcases hChunksEq _ _ hCs1Valid hCs2Valid hEqL1 with hEqCs | hCol
                · exact .inl (by rw [← hFlat1, hEqCs, hFlat2])
                · exact .inr (hCol.mono
                    (fun _ hx => hPre1Eq ▸ List.mem_append_left _ hx)
                    (fun _ hy => hPre2Eq ▸ List.mem_append_left _ hy))
              · exact .inr (hCol.mono
                  (fun _ hx => hPre1Eq ▸ List.mem_append_right _ hx)
                  (fun _ hy => hPre2Eq ▸ List.mem_append_right _ hy))

/-- **Prolly Shard-Tree Root Injectivity (`shardTreeRootWith_injective`):**
Under any injective hash `h` satisfying the local CBOR length bound on the
finite hashed preimages of `s₁` and `s₂`, two CBOR-valid `List ZoneShardMeta`
with equal `shardTreeRootWith h` are strictly identical! -/
theorem shardTreeRootWith_injective {h : Bytes → Bytes} (inj : Blake3.HashInjective h)
    {s₁ s₂ : List ZoneShardMeta}
    (hBound : ∀ bs ∈ shardTreePreimagesWith h s₁ ++ shardTreePreimagesWith h s₂,
      (h bs).length < Cbor.limit)
    (v₁ : shardsValid s₁ = true) (v₂ : shardsValid s₂ = true)
    (same : shardTreeRootWith h s₁ = shardTreeRootWith h s₂) : s₁ = s₂ := by
  rcases shardTreeRootWith_eq_or_collides hBound v₁ v₂ same with rfl | hCol
  · rfl
  · exact absurd hCol (Blake3.not_collidesIn_of_hashInjective inj _ _)

/-- Concrete BLAKE3 constructive collision dichotomy for `shardTreeRoot`. -/
theorem shardTreeRoot_eq_or_collides {s₁ s₂ : List ZoneShardMeta}
    (v₁ : shardsValid s₁ = true) (v₂ : shardsValid s₂ = true)
    (same : shardTreeRoot s₁ = shardTreeRoot s₂) :
    s₁ = s₂ ∨ Blake3.CollidesIn Blake3.hash256 (shardTreePreimages s₁) (shardTreePreimages s₂) :=
  shardTreeRootWith_eq_or_collides
    (fun _ _ => by rw [Blake3.hash256_length]; decide) v₁ v₂ same

/-- Any `isValid` multimap produces a `shardsValid` canonical Prolly leaf-shard
metadata list under any hash `h` satisfying the local CBOR length bound on
`leafShardPreimages m`. -/
theorem prollyLeafShardsWith_shardsValid {h : Bytes → Bytes}
    {m : Multimap}
    (hBound : ∀ bs ∈ leafShardPreimages m, (h bs).length < Cbor.limit)
    (vm : isValid m = true) :
    shardsValid ((prollyLeafShardsWith h m).map Prod.fst) = true := by
  obtain ⟨hMLen, hMRecs⟩ := isValid_iff.mp vm
  have hCutLen : (prollyLeafChunks m).length ≤ m.length := Prolly.cut_length _ _ _
  have hMapLen : ((prollyLeafShardsWith h m).map Prod.fst).length ≤ m.length := by
    rw [List.length_map]
    exact Nat.le_trans (List.length_filterMap_le _ _) hCutLen
  refine shardsValid_iff.mpr ⟨by omega, fun z hz => ?_⟩
  obtain ⟨⟨z', chunk⟩, hPairIn, hZeq⟩ := List.mem_map.mp hz
  dsimp only at hZeq
  subst hZeq
  obtain ⟨rawChunk, hChunkIn, hBuilt⟩ := List.mem_filterMap.mp hPairIn
  obtain ⟨⟨rMin, hrMin, hEqMin⟩, ⟨rMax, hrMax, hEqMax⟩, _, hNid, _⟩ :=
    makeZoneShardPairWith_endpoints hBuilt
  have hFlat : (prollyLeafChunks m).flatten = m := prollyLeafChunks_flatten m
  have hrMinIn : rMin ∈ m := hFlat ▸ List.mem_flatten.mpr ⟨rawChunk, hChunkIn, hrMin⟩
  have hrMaxIn : rMax ∈ m := hFlat ▸ List.mem_flatten.mpr ⟨rawChunk, hChunkIn, hrMax⟩
  have hPreMem : shardPreimage rawChunk ∈ leafShardPreimages m := by
    cases rawChunk with
    | nil => cases hBuilt
    | cons r rs =>
      exact List.mem_filterMap.mpr ⟨r :: rs, hChunkIn, rfl⟩
  exact ⟨hEqMin ▸ (hMRecs rMin hrMinIn).2, hEqMax ▸ (hMRecs rMax hrMaxIn).2,
    hNid ▸ hBound _ hPreMem⟩

/-- Every leaf chunk produced by `prollyLeafShardsWith h m` for an `isValid`
multimap `m` is itself `isValid`. -/
theorem prollyLeafShardsWith_chunk_isValid {h : Bytes → Bytes} {m : Multimap}
    (vm : isValid m = true) {pair : ZoneShardMeta × List Record}
    (hMem : pair ∈ prollyLeafShardsWith h m) :
    isValid pair.2 = true := by
  obtain ⟨hMLen, hMRecs⟩ := isValid_iff.mp vm
  obtain ⟨rawChunk, hChunkIn, hBuilt⟩ := List.mem_filterMap.mp hMem
  obtain ⟨_, _, _, _, hOut⟩ := makeZoneShardPairWith_endpoints hBuilt
  rw [hOut]
  have hFlat : (prollyLeafChunks m).flatten = m := prollyLeafChunks_flatten m
  have hLe := list_len_le_flatten_core hChunkIn
  rw [hFlat] at hLe
  exact isValid_iff.mpr ⟨by omega, fun r hr => hMRecs r (hFlat ▸ List.mem_flatten.mpr ⟨rawChunk, hChunkIn, hr⟩)⟩

/-- Every leaf shard pair produced by `prollyLeafShardsWith h m` has its
`shardPreimage pair.2` in `leafShardPreimages m`. -/
theorem prollyLeafShardsWith_shardPreimage_mem {h : Bytes → Bytes} {m : Multimap}
    {pair : ZoneShardMeta × List Record} (hMem : pair ∈ prollyLeafShardsWith h m) :
    shardPreimage pair.2 ∈ leafShardPreimages m := by
  obtain ⟨rawChunk, hChunkIn, hBuilt⟩ := List.mem_filterMap.mp hMem
  obtain ⟨_, _, _, _, hOut⟩ := makeZoneShardPairWith_endpoints hBuilt
  rw [hOut]
  cases rawChunk with
  | nil => cases hBuilt
  | cons r rs => exact List.mem_filterMap.mpr ⟨r :: rs, hChunkIn, rfl⟩

/-- **Constructive Multimap Root Soundness (`multimapRootWith_eq_or_collides`):**
Two `isValid` multimaps with equal Prolly `multimapRootWith h` (and local CBOR
length bound on `multimapPreimagesWith h a ++ multimapPreimagesWith h b`) are
strictly identical OR yield a concrete `Blake3.CollidesIn h` witness over their
exact finite hashed preimages! -/
theorem multimapRootWith_eq_or_collides {h : Bytes → Bytes}
    {a b : Multimap}
    (hBound : ∀ bs ∈ multimapPreimagesWith h a ++ multimapPreimagesWith h b,
      (h bs).length < Cbor.limit)
    (va : isValid a = true) (vb : isValid b = true)
    (same : multimapRootWith h a = multimapRootWith h b) :
    a = b ∨ Blake3.CollidesIn h (multimapPreimagesWith h a) (multimapPreimagesWith h b) := by
  have hBLeafA : ∀ bs ∈ leafShardPreimages a, (h bs).length < Cbor.limit :=
    fun bs hbs => hBound bs (List.mem_append_left _ (List.mem_append_left _ hbs))
  have hBLeafB : ∀ bs ∈ leafShardPreimages b, (h bs).length < Cbor.limit :=
    fun bs hbs => hBound bs (List.mem_append_right _ (List.mem_append_left _ hbs))
  have hBTree : ∀ bs ∈ shardTreePreimagesWith h ((prollyLeafShardsWith h a).map Prod.fst) ++
      shardTreePreimagesWith h ((prollyLeafShardsWith h b).map Prod.fst),
      (h bs).length < Cbor.limit := by
    intro bs hbs
    rcases List.mem_append.mp hbs with h1 | h2
    · exact hBound bs (List.mem_append_left _ (List.mem_append_right _ h1))
    · exact hBound bs (List.mem_append_right _ (List.mem_append_right _ h2))
  rcases shardTreeRootWith_eq_or_collides hBTree
      (prollyLeafShardsWith_shardsValid hBLeafA va)
      (prollyLeafShardsWith_shardsValid hBLeafB vb) same with hMetaEq | hCol
  · have hPairsEq : ∀ (ps₁ ps₂ : List (ZoneShardMeta × List Record)),
        (∀ p ∈ ps₁, isValid p.2 = true ∧ p.1.nodeId = shardDigestWith h p.2 ∧
          shardPreimage p.2 ∈ leafShardPreimages a) →
        (∀ p ∈ ps₂, isValid p.2 = true ∧ p.1.nodeId = shardDigestWith h p.2 ∧
          shardPreimage p.2 ∈ leafShardPreimages b) →
        ps₁.map Prod.fst = ps₂.map Prod.fst →
        ps₁.map Prod.snd = ps₂.map Prod.snd ∨
          Blake3.CollidesIn h (leafShardPreimages a) (leafShardPreimages b) := by
      intro ps₁
      induction ps₁ with
      | nil =>
        intro ps₂ _ _ hM; cases ps₂ with
        | nil => exact .inl rfl
        | cons _ _ => cases hM
      | cons p1 rest1 ih =>
        intro ps₂ hV1 hV2 hM
        cases ps₂ with
        | nil => cases hM
        | cons p2 rest2 =>
          simp only [List.map_cons, List.cons.injEq] at hM
          obtain ⟨hZ, hTl⟩ := hM
          have ⟨hVal1, hDig1, hMem1⟩ := hV1 p1 List.mem_cons_self
          have ⟨hVal2, hDig2, hMem2⟩ := hV2 p2 List.mem_cons_self
          have hSameDig : shardDigestWith h p1.2 = shardDigestWith h p2.2 := by
            rw [← hDig1, hZ, hDig2]
          rcases shardDigestWith_eq_or_collides hVal1 hVal2 hSameDig with hChunkEq | hCol
          · rcases ih rest2 (fun p hp => hV1 p (List.mem_cons_of_mem _ hp))
                (fun p hp => hV2 p (List.mem_cons_of_mem _ hp)) hTl with hRestEq | hCol
            · exact .inl (by simp [hChunkEq, hRestEq])
            · exact .inr hCol
          · exact .inr ⟨_, hMem1, _, hMem2, hCol⟩
    have hPsOk : ∀ {m : Multimap}, isValid m = true →
        ∀ p ∈ prollyLeafShardsWith h m,
          isValid p.2 = true ∧ p.1.nodeId = shardDigestWith h p.2 ∧
          shardPreimage p.2 ∈ leafShardPreimages m := by
      intro m vm p hp
      obtain ⟨raw, _, hBuilt⟩ := List.mem_filterMap.mp hp
      obtain ⟨_, _, _, hNid, hOut⟩ := makeZoneShardPairWith_endpoints hBuilt
      exact ⟨prollyLeafShardsWith_chunk_isValid vm hp, by rw [hOut]; exact hNid,
        prollyLeafShardsWith_shardPreimage_mem hp⟩
    rcases hPairsEq _ _ (hPsOk va) (hPsOk vb) hMetaEq with hSndEq | hCol
    · have hFlatEq := congrArg List.flatten hSndEq
      rw [prollyLeafShards_flatten, prollyLeafShards_flatten] at hFlatEq
      exact .inl hFlatEq
    · exact .inr (hCol.mono
        (fun _ hx => List.mem_append_left _ hx)
        (fun _ hy => List.mem_append_left _ hy))
  · exact .inr (hCol.mono
      (fun _ hx => List.mem_append_right _ hx)
      (fun _ hy => List.mem_append_right _ hy))

/-- Under any injective hash function `h` satisfying the local CBOR length bound
on `multimapPreimagesWith h a ++ multimapPreimagesWith h b`, two `isValid`
multimaps producing the same Prolly `multimapRootWith h` are strictly identical. -/
theorem multimapRootWith_injective {h : Bytes → Bytes} (inj : Blake3.HashInjective h)
    {a b : Multimap}
    (hBound : ∀ bs ∈ multimapPreimagesWith h a ++ multimapPreimagesWith h b,
      (h bs).length < Cbor.limit)
    (va : isValid a = true) (vb : isValid b = true)
    (same : multimapRootWith h a = multimapRootWith h b) : a = b := by
  rcases multimapRootWith_eq_or_collides hBound va vb same with rfl | hCol
  · rfl
  · exact absurd hCol (Blake3.not_collidesIn_of_hashInjective inj _ _)

/-- Direct alias of `multimapRootWith_injective` for `isValid` multimaps. -/
theorem multimapRootWith_injective_of_isValid {h : Bytes → Bytes} (inj : Blake3.HashInjective h)
    {a b : Multimap}
    (hBound : ∀ bs ∈ multimapPreimagesWith h a ++ multimapPreimagesWith h b,
      (h bs).length < Cbor.limit)
    (va : isValid a = true) (vb : isValid b = true)
    (same : multimapRootWith h a = multimapRootWith h b) : a = b :=
  multimapRootWith_injective inj hBound va vb same

/-- Concrete constructive collision dichotomy for BLAKE3 `multimapRoot`:
two `isValid` multimaps with equal Prolly BLAKE3 root are strictly identical OR
yield an explicit `Blake3.CollidesIn Blake3.hash256` witness over their exact
finite preimage lists `multimapPreimages a` and `multimapPreimages b`! -/
theorem multimapRoot_eq_or_collides {a b : Multimap}
    (va : isValid a = true) (vb : isValid b = true)
    (same : multimapRoot a = multimapRoot b) :
    a = b ∨ Blake3.CollidesIn Blake3.hash256 (multimapPreimages a) (multimapPreimages b) :=
  multimapRootWith_eq_or_collides
    (fun _ _ => by rw [Blake3.hash256_length]; decide) va vb same

/-- **Non-Vacuity Witness for `shardTreeRootWith_injective` and
`multimapRootWith_injective`:** instantiates BOTH theorems simultaneously with
`h := id` (`Blake3.hashInjective_id`) on two **distinct** concrete non-empty
`isValid` multimaps `m₁ ≠ m₂`, proving non-tautologically that
`multimapRootWith id m₁ ≠ multimapRootWith id m₂` and
`shardTreeRootWith id s₁ ≠ shardTreeRootWith id s₂` (zero pigeonhole vacuity). -/
theorem multimapRootWith_injective_nonvacuous :
    let d32 : Digest := ⟨List.replicate 32 0x01⟩
    let rec1 : Record :=
      { rkey := { ns := ascii "refs", key := ascii "main", variantId := d32 }
        val :=
          { contentId := d32
            unsignedPayloadHash := d32
            writerTokenId := d32
            metadata := []
            originClaims := []
            attestedAt := 1
            kind := .live } }
    let rec2 : Record :=
      { rkey := { ns := ascii "refs", key := ascii "dev", variantId := d32 }
        val :=
          { contentId := d32
            unsignedPayloadHash := d32
            writerTokenId := d32
            metadata := []
            originClaims := []
            attestedAt := 1
            kind := .live } }
    let m₁ : Multimap := [rec1]
    let m₂ : Multimap := [rec2]
    let s₁ := (prollyLeafShardsWith id m₁).map Prod.fst
    let s₂ := (prollyLeafShardsWith id m₂).map Prod.fst
    m₁ ≠ m₂ ∧ s₁ ≠ s₂ ∧
      isValid m₁ = true ∧ isValid m₂ = true ∧
      (∀ bs ∈ multimapPreimagesWith id m₁ ++ multimapPreimagesWith id m₂,
        (id bs).length < Cbor.limit) ∧
      multimapRootWith id m₁ ≠ multimapRootWith id m₂ ∧
      shardTreeRootWith id s₁ ≠ shardTreeRootWith id s₂ := by
  intro d32 rec1 rec2 m₁ m₂ s₁ s₂
  have hCutSingleton : ∀ {α : Type} (limit : Nat) (ends : α → Bool) (x : α),
      Prolly.cut limit ends [x] = [[x]] := by
    intro α limit ends x
    unfold Prolly.cut Prolly.cutFrom Prolly.closed Prolly.residue Prolly.lastNode
    cases Prolly.cuts limit ends [] x <;> rfl
  have hHeadLe : ∀ maj n, (Cbor.head maj n).length ≤ 9 := by
    intro maj n
    unfold Cbor.head
    repeat (split <;> try simp [Cbor.bigEndian])
  have hLeafChunks1 : prollyLeafChunks m₁ = [[rec1]] := hCutSingleton _ _ rec1
  have hLeafChunks2 : prollyLeafChunks m₂ = [[rec2]] := hCutSingleton _ _ rec2
  have hLeafPre1 : leafShardPreimages m₁ = [shardPreimage [rec1]] := by
    simp [leafShardPreimages, hLeafChunks1]
  have hLeafPre2 : leafShardPreimages m₂ = [shardPreimage [rec2]] := by
    simp [leafShardPreimages, hLeafChunks2]
  let z1 : ZoneShardMeta :=
    ⟨compositeKey rec1.rkey.ns rec1.rkey.key,
     compositeKey rec1.rkey.ns rec1.rkey.key,
     ⟨shardPreimage [rec1]⟩⟩
  let z2 : ZoneShardMeta :=
    ⟨compositeKey rec2.rkey.ns rec2.rkey.key,
     compositeKey rec2.rkey.ns rec2.rkey.key,
     ⟨shardPreimage [rec2]⟩⟩
  have hShards1 : s₁ = [z1] := by
    simp [s₁, prollyLeafShardsWith, hLeafChunks1, makeZoneShardPairWith, shardDigestWith, z1]
  have hShards2 : s₂ = [z2] := by
    simp [s₂, prollyLeafShardsWith, hLeafChunks2, makeZoneShardPairWith, shardDigestWith, z2]
  have hTreePre1 : shardTreePreimagesWith id [z1] = [shardLevel1Preimage multimapRootDomain [z1]] := by
    unfold shardTreePreimagesWith; dsimp only; rw [hCutSingleton]
  have hTreePre2 : shardTreePreimagesWith id [z2] = [shardLevel1Preimage multimapRootDomain [z2]] := by
    unfold shardTreePreimagesWith; dsimp only; rw [hCutSingleton]
  have hVal1 : isValid m₁ = true := by decide
  have hVal2 : isValid m₂ = true := by decide
  have hLen1Small : (shardPreimage [rec1]).length < 1000 := by
    simp only [shardPreimage, shardDomain, shardLayout, recordLayout, entryValueLayout,
      Format.digestValue, EntryKind.toNat, Cbor.encode, Cbor.encodeItems, Cbor.head,
      Cbor.bigEndian, ascii, d32, rec1, List.map, List.length_append,
      List.length_cons, List.length_nil, List.length_replicate]
    decide
  have hLen2Small : (shardPreimage [rec2]).length < 1000 := by
    simp only [shardPreimage, shardDomain, shardLayout, recordLayout, entryValueLayout,
      Format.digestValue, EntryKind.toNat, Cbor.encode, Cbor.encodeItems, Cbor.head,
      Cbor.bigEndian, ascii, d32, rec2, List.map, List.length_append,
      List.length_cons, List.length_nil, List.length_replicate]
    decide
  have hLim : 2000 < Cbor.limit := by decide
  have hDomLen : multimapRootDomain.length = 24 := by decide
  have hLen1 : (shardPreimage [rec1]).length < Cbor.limit := by omega
  have hLen2 : (shardPreimage [rec2]).length < Cbor.limit := by omega
  have hTreeLen1 : (shardLevel1Preimage multimapRootDomain [z1]).length < Cbor.limit := by
    have hCkLen : (compositeKey rec1.rkey.ns rec1.rkey.key).length = 9 := by decide
    simp only [shardLevel1Preimage, zoneShardMetaToValue, Format.digestValue,
      Cbor.encode, Cbor.encodeItems, List.map, List.length_append,
      List.length_cons, List.length_nil, z1, hDomLen, hCkLen]
    have h1 := hHeadLe 4 (0 + 1 + 1)
    have h2 := hHeadLe 0 1
    have h3 := hHeadLe 4 (0 + 1)
    have h4 := hHeadLe 4 (0 + 1 + 1 + 1)
    have h5 := hHeadLe 2 9
    have h6 := hHeadLe 2 (shardPreimage [rec1]).length
    omega
  have hTreeLen2 : (shardLevel1Preimage multimapRootDomain [z2]).length < Cbor.limit := by
    have hCkLen : (compositeKey rec2.rkey.ns rec2.rkey.key).length = 8 := by decide
    simp only [shardLevel1Preimage, zoneShardMetaToValue, Format.digestValue,
      Cbor.encode, Cbor.encodeItems, List.map, List.length_append,
      List.length_cons, List.length_nil, z2, hDomLen, hCkLen]
    have h1 := hHeadLe 4 (0 + 1 + 1)
    have h2 := hHeadLe 0 1
    have h3 := hHeadLe 4 (0 + 1)
    have h4 := hHeadLe 4 (0 + 1 + 1 + 1)
    have h5 := hHeadLe 2 8
    have h6 := hHeadLe 2 (shardPreimage [rec2]).length
    omega
  have hBoundM : ∀ bs ∈ multimapPreimagesWith id m₁ ++ multimapPreimagesWith id m₂,
      (id bs).length < Cbor.limit := by
    intro bs hbs
    simp only [multimapPreimagesWith, hLeafPre1, hLeafPre2,
      show (prollyLeafShardsWith id m₁).map Prod.fst = [z1] from hShards1,
      show (prollyLeafShardsWith id m₂).map Prod.fst = [z2] from hShards2,
      hTreePre1, hTreePre2, List.mem_append, List.mem_singleton] at hbs
    rcases hbs with (rfl | rfl) | (rfl | rfl)
    · exact hLen1
    · exact hTreeLen1
    · exact hLen2
    · exact hTreeLen2
  have hBoundTree : ∀ bs ∈ shardTreePreimagesWith id s₁ ++ shardTreePreimagesWith id s₂,
      (id bs).length < Cbor.limit := by
    intro bs hbs
    rw [hShards1, hShards2, hTreePre1, hTreePre2] at hbs
    simp only [List.mem_append, List.mem_singleton] at hbs
    rcases hbs with rfl | rfl
    · exact hTreeLen1
    · exact hTreeLen2
  have hShardsVal1 : shardsValid s₁ = true :=
    prollyLeafShardsWith_shardsValid (fun bs hbs => by
      rw [hLeafPre1, List.mem_singleton] at hbs; subst hbs; exact hLen1) hVal1
  have hShardsVal2 : shardsValid s₂ = true :=
    prollyLeafShardsWith_shardsValid (fun bs hbs => by
      rw [hLeafPre2, List.mem_singleton] at hbs; subst hbs; exact hLen2) hVal2
  have hMNe : m₁ ≠ m₂ := by decide
  have hSNe : s₁ ≠ s₂ := by
    rw [hShards1, hShards2]
    intro hEq
    have hMinEq := congrArg (fun xs => xs.map ZoneShardMeta.minKey) hEq
    have hNeMin : [compositeKey rec1.rkey.ns rec1.rkey.key] ≠
        [compositeKey rec2.rkey.ns rec2.rkey.key] := by decide
    exact hNeMin hMinEq
  exact ⟨hMNe, hSNe, hVal1, hVal2, hBoundM,
    fun hEq => hMNe (multimapRootWith_injective Blake3.hashInjective_id hBoundM hVal1 hVal2 hEq),
    fun hEq => hSNe (shardTreeRootWith_injective Blake3.hashInjective_id hBoundTree hShardsVal1 hShardsVal2 hEq)⟩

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

/-! ## Canonical `pack-dir` Prolly Tree, Shard Layout, & `packDirRoot`

Defines the exact canonical storage format for `<domain>/pack-dir/<nodeId64>.cbor`
objects and `Manifest.packDirRoot`:

1. A canonical `PackDir` table (`List (Digest × PackDirEntry)`) is sorted
   strictly ascending by `objId.bytes` (guaranteeing no duplicate object IDs).
2. `prollyPackDirShards` cuts a canonical `PackDir` into content-defined Prolly
   leaf shards via `Prolly.cut multimapProfile.limit` keyed on `objId.bytes`.
3. Each leaf shard encodes canonically via `packDirShardLayout` (`Exact`), and
   its object ID (`<domain>/pack-dir/<shardId64>.cbor`) is
   `packDirShardDigest rows = BLAKE3("terrane-pack-dir-shard-v1\0" ++ encode rows)`.
4. `packDirTreeRoot` commits to the ordered shard metadata directory
   `List PackDirShardMeta` via
   `BLAKE3("terrane-pack-dir-root-v1\0" ++ packDirIndexLayout.encode metas)`,
   stored under `<domain>/pack-dir/<packDirRoot64>.cbor`.
5. `lookupPackDirShard` verifies both the root index digest against
   `manifest.packDirRoot` and the fetched leaf shard digest against
   `meta.shardId`, giving an exact verified `Digest → Option PackDirEntry` lookup
   (`lookupPackDir_exact`, `packDirRootWith_injective`).
-/

/-- Domain separation tag for `<domain>/pack-dir/<shardId64>.cbor` leaf shards. -/
def packDirShardDomain : Bytes := ascii "terrane-pack-dir-shard-v1"

theorem packDirShardDomain_no_zero : (0 : UInt8) ∉ packDirShardDomain := by decide

/-- Domain separation tag for `<domain>/pack-dir/<packDirRoot64>.cbor` root index. -/
def packDirRootDomain : Bytes := ascii "terrane-pack-dir-root-v1"

theorem packDirRootDomain_no_zero : (0 : UInt8) ∉ packDirRootDomain := by decide

/-- Sorted object-to-pack directory mapping `objId ↦ PackDirEntry`. -/
abbrev PackDir := List (Digest × PackDirEntry)

/-- Strict ascending key order on `PackDir` rows by `objId.bytes`. -/
def packDirCanonical : PackDir → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => decide (a.1.bytes < b.1.bytes) && packDirCanonical (b :: rest)

/-- Inserts or replaces `(objId, entry)` in a `PackDir` preserving strict
ascending `objId.bytes` order and uniqueness. -/
def insertPackDir (objId : Digest) (entry : PackDirEntry) : PackDir → PackDir
  | [] => [(objId, entry)]
  | (k, v) :: rest =>
    if objId == k then (objId, entry) :: rest
    else if objId.bytes < k.bytes then (objId, entry) :: (k, v) :: rest
    else (k, v) :: insertPackDir objId entry rest

/-- Canonicalizes an arbitrary list of `(objId, PackDirEntry)` pairs into a
strictly sorted, duplicate-free `PackDir`. -/
def normalizePackDir (rows : PackDir) : PackDir :=
  rows.foldl (fun acc row => insertPackDir row.1 row.2 acc) []

/-- `insertPackDir` preserves strict ascending `objId.bytes` order (`packDirCanonical`). -/
theorem insertPackDir_canonical (objId : Digest) (entry : PackDirEntry) :
    ∀ {pd : PackDir}, packDirCanonical pd = true →
      packDirCanonical (insertPackDir objId entry pd) = true
  | [], _ => rfl
  | [(k, v)], _ => by
    unfold insertPackDir
    split
    · rfl
    · next hNe =>
      split
      · next hLt => simp [packDirCanonical, hLt]
      · next hNotLt =>
        have hNeBytes : objId.bytes ≠ k.bytes := by
          intro hEq
          apply hNe
          simp only [beq_iff_eq]
          cases objId; cases k; exact congrArg Digest.mk hEq
        have hGt : k.bytes < objId.bytes := by
          rcases bytes_lt_trichotomy objId.bytes k.bytes with h1 | h2 | h3
          · exact absurd h1 hNotLt
          · exact absurd h2 hNeBytes
          · exact h3
        simp [packDirCanonical, insertPackDir, hGt]
  | (k₁, v₁) :: (k₂, v₂) :: rest, hCan => by
    simp only [packDirCanonical, Bool.and_eq_true, decide_eq_true_eq] at hCan
    obtain ⟨h12, hTailCan⟩ := hCan
    unfold insertPackDir
    split
    · next hEq =>
      have hkEq : objId = k₁ := beq_iff_eq.mp hEq
      subst hkEq
      simp [packDirCanonical, h12, hTailCan]
    · next hNe =>
      split
      · next hLt =>
        simp [packDirCanonical, hLt, h12, hTailCan]
      · next hNotLt =>
        have hNeBytes : objId.bytes ≠ k₁.bytes := by
          intro hEq
          apply hNe
          simp only [beq_iff_eq]
          cases objId; cases k₁; exact congrArg Digest.mk hEq
        have hGt1 : k₁.bytes < objId.bytes := by
          rcases bytes_lt_trichotomy objId.bytes k₁.bytes with h1 | h2 | h3
          · exact absurd h1 hNotLt
          · exact absurd h2 hNeBytes
          · exact h3
        have hRec := insertPackDir_canonical objId entry hTailCan
        have hHeadLt : ∀ row, (insertPackDir objId entry ((k₂, v₂) :: rest)).head? = some row →
            k₁.bytes < row.1.bytes := by
          intro row hHd
          unfold insertPackDir at hHd
          split at hHd
          · simp only [List.head?_cons, Option.some.injEq] at hHd
            subst hHd; exact hGt1
          · split at hHd
            · simp only [List.head?_cons, Option.some.injEq] at hHd
              subst hHd; exact hGt1
            · simp only [List.head?_cons, Option.some.injEq] at hHd
              subst hHd; exact h12
        cases hIns : insertPackDir objId entry ((k₂, v₂) :: rest) with
        | nil => rfl
        | cons hd tl =>
          have hK1Hd : k₁.bytes < hd.1.bytes := hHeadLt hd (by simp [hIns])
          rw [hIns] at hRec
          simp [packDirCanonical, hK1Hd, hRec]

/-- `normalizePackDir` always produces a strictly sorted, duplicate-free `PackDir`. -/
theorem normalizePackDir_canonical (rows : PackDir) :
    packDirCanonical (normalizePackDir rows) = true := by
  have hFold : ∀ (rs acc : PackDir), packDirCanonical acc = true →
      packDirCanonical (rs.foldl (fun a row => insertPackDir row.1 row.2 a) acc) = true := by
    intro rs
    induction rs with
    | nil => intro _ h; exact h
    | cons r tl ih =>
      intro acc hAcc
      exact ih (insertPackDir r.1 r.2 acc) (insertPackDir_canonical r.1 r.2 hAcc)
  exact hFold rows [] rfl

/-- Exact CBOR row encoder/decoder `[digest32B, packDirEntry]` inside a
`pack-dir` leaf shard. -/
private def packDirRowToValue (row : Digest × PackDirEntry) : Cbor.Value :=
  .array [Format.digestValue row.1, packDirEntryLayout.toValue row.2]

private def packDirRowFromValue : Cbor.Value → Option (Digest × PackDirEntry)
  | .array [idV, entryV] =>
    (Format.readDigest idV).bind fun id =>
      (packDirEntryLayout.fromValue entryV).map fun entry => (id, entry)
  | _ => none

private theorem packDirRowFromValue_exact (v : Cbor.Value) (row : Digest × PackDirEntry)
    (h : packDirRowFromValue v = some row) : packDirRowToValue row = v := by
  unfold packDirRowFromValue at h
  split at h
  · simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨id, hId, entry, hE, rfl⟩ := h
    simp [packDirRowToValue, Format.digestValue_of_readDigest hId,
      packDirEntryLayout_exact _ _ hE]
  · cases h

private def readCborItems {α : Type} (f : Cbor.Value → Option α) :
    List Cbor.Value → Option (List α)
  | [] => some []
  | v :: vs => (f v).bind fun x => (readCborItems f vs).map (x :: ·)

private theorem readCborItems_exact {α : Type} {f : Cbor.Value → Option α} {g : α → Cbor.Value}
    (hf : ∀ v x, f v = some x → g x = v) :
    ∀ vs xs, readCborItems f vs = some xs → xs.map g = vs
  | [], xs, h => by cases h; rfl
  | v :: vs, xs, h => by
    unfold readCborItems at h
    simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨x, hx, rest, hRest, rfl⟩ := h
    simp [hf v x hx, readCborItems_exact hf vs rest hRest]

/-- Canonical CBOR `Format.Layout` for a `pack-dir` Prolly leaf shard
(`<domain>/pack-dir/<shardId64>.cbor`): `[ [objId32B, packDirEntry], ... ]`. -/
def packDirShardLayout : Format.Layout PackDir where
  toValue rows := .array (rows.map packDirRowToValue)
  fromValue
    | .array vs => readCborItems packDirRowFromValue vs
    | _ => none

/-- `packDirShardLayout` is exact. -/
theorem packDirShardLayout_exact : packDirShardLayout.Exact := by
  intro v rows h
  unfold packDirShardLayout at h
  dsimp only at h
  split at h
  · rename_i vs
    simp [packDirShardLayout, readCborItems_exact packDirRowFromValue_exact vs rows h]
  · cases h

/-- Domain-separated preimage of a `pack-dir` leaf shard. -/
def packDirShardPreimage (rows : PackDir) : Bytes :=
  packDirShardDomain ++ 0x00 :: packDirShardLayout.encode rows

/-- Digest of a `pack-dir` leaf shard under hash function `h`. -/
def packDirShardDigestWith (h : Bytes → Bytes) (rows : PackDir) : Digest :=
  ⟨h (packDirShardPreimage rows)⟩

/-- BLAKE3-256 digest of a `pack-dir` leaf shard (`<domain>/pack-dir/<shardId64>.cbor`). -/
def packDirShardDigest (rows : PackDir) : Digest :=
  packDirShardDigestWith Blake3.hash256 rows

/-- Metadata entry in the `pack-dir` root index for one Prolly leaf shard. -/
structure PackDirShardMeta where
  /-- Smallest object ID in this leaf shard (inclusive). -/
  minObjId : Digest
  /-- Largest object ID in this leaf shard (inclusive). -/
  maxObjId : Digest
  /-- Content-addressed shard digest (`packDirShardDigest rows`). -/
  shardId : Digest
  /-- Number of `(objId, PackDirEntry)` rows in this shard. -/
  rowCount : Nat
  deriving DecidableEq, Repr

private def packDirShardMetaToValue (m : PackDirShardMeta) : Cbor.Value :=
  .array [
    Format.digestValue m.minObjId,
    Format.digestValue m.maxObjId,
    Format.digestValue m.shardId,
    .uint m.rowCount
  ]

private def packDirShardMetaFromValue : Cbor.Value → Option PackDirShardMeta
  | .array [minV, maxV, idV, .uint count] =>
    (Format.readDigest minV).bind fun minId =>
      (Format.readDigest maxV).bind fun maxId =>
        (Format.readDigest idV).map fun sid =>
          ⟨minId, maxId, sid, count⟩
  | _ => none

private theorem packDirShardMetaFromValue_exact (v : Cbor.Value) (m : PackDirShardMeta)
    (h : packDirShardMetaFromValue v = some m) : packDirShardMetaToValue m = v := by
  unfold packDirShardMetaFromValue at h
  split at h
  · simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨minId, hMin, maxId, hMax, sid, hSid, rfl⟩ := h
    simp [packDirShardMetaToValue, Format.digestValue_of_readDigest hMin,
      Format.digestValue_of_readDigest hMax, Format.digestValue_of_readDigest hSid]
  · cases h

/-- Canonical CBOR `Format.Layout` for the `pack-dir` root index object
(`<domain>/pack-dir/<packDirRoot64>.cbor`): an array of `PackDirShardMeta`
entries in ascending `minObjId` order. -/
def packDirIndexLayout : Format.Layout (List PackDirShardMeta) where
  toValue metas := .array (metas.map packDirShardMetaToValue)
  fromValue
    | .array vs => readCborItems packDirShardMetaFromValue vs
    | _ => none

/-- `packDirIndexLayout` is exact. -/
theorem packDirIndexLayout_exact : packDirIndexLayout.Exact := by
  intro v metas h
  unfold packDirIndexLayout at h
  dsimp only at h
  split at h
  · rename_i vs
    simp [packDirIndexLayout, readCborItems_exact packDirShardMetaFromValue_exact vs metas h]
  · cases h

/-- Prolly boundary predicate on `PackDir` rows keyed on `objId.bytes`. -/
def packDirBoundary (row : Digest × PackDirEntry) : Bool :=
  multimapProfile.ends 0 row.1.bytes

/-- Content-defined Prolly leaf chunks of a `PackDir`. -/
def prollyPackDirChunks (pd : PackDir) : List PackDir :=
  Prolly.cut multimapProfile.limit packDirBoundary pd

/-- Flattening `prollyPackDirChunks pd` always recovers `pd` identically. -/
theorem prollyPackDirChunks_flatten (pd : PackDir) :
    (prollyPackDirChunks pd).flatten = pd :=
  Prolly.cut_flatten multimapProfile.limit packDirBoundary pd

/-- Builds the canonical `(PackDirShardMeta, PackDir)` leaf shards for `pd`
under hash function `h`. -/
def prollyPackDirShardsWith (h : Bytes → Bytes) (pd : PackDir) :
    List (PackDirShardMeta × PackDir) :=
  (prollyPackDirChunks pd).filterMap fun chunk =>
    match chunk, chunk.getLast? with
    | first :: _, some last =>
      some (⟨first.1, last.1, packDirShardDigestWith h chunk, chunk.length⟩, chunk)
    | _, _ => none

/-- Builds the canonical BLAKE3-256 `(PackDirShardMeta, PackDir)` leaf shards. -/
def prollyPackDirShards (pd : PackDir) : List (PackDirShardMeta × PackDir) :=
  prollyPackDirShardsWith Blake3.hash256 pd

/-- Domain-separated preimage of the `pack-dir` root index. -/
def packDirRootPreimage (metas : List PackDirShardMeta) : Bytes :=
  packDirRootDomain ++ 0x00 :: packDirIndexLayout.encode metas

/-- Root digest of a `pack-dir` index `metas` under hash function `h`. -/
def packDirIndexRootWith (h : Bytes → Bytes) (metas : List PackDirShardMeta) : Digest :=
  ⟨h (packDirRootPreimage metas)⟩

/-- Canonical `Manifest.packDirRoot` computed from a `PackDir` under hash `h`. -/
def packDirTreeRootWith (h : Bytes → Bytes) (pd : PackDir) : Digest :=
  packDirIndexRootWith h ((prollyPackDirShardsWith h pd).map Prod.fst)

/-- Canonical BLAKE3-256 `Manifest.packDirRoot` for a `PackDir`. -/
def packDirTreeRoot (pd : PackDir) : Digest :=
  packDirTreeRootWith Blake3.hash256 pd

/-- Verified object-to-pack lookup through a `pack-dir` root index and
content-addressed `<domain>/pack-dir/<shardId64>.cbor` leaf shard store:
1. Authenticates `metas` against `expectedRoot` (`Manifest.packDirRoot`),
2. Locates the shard whose `[minObjId, maxObjId]` range covers `objId`,
3. Fetches the leaf shard, verifies `packDirShardDigest rows == meta.shardId`,
   and returns `rows.lookup objId`. -/
def lookupPackDirShard (expectedRoot : Digest) (metas : List PackDirShardMeta)
    (fetchShard : Digest → Option PackDir) (objId : Digest) : Option PackDirEntry :=
  if packDirIndexRootWith Blake3.hash256 metas != expectedRoot then
    none
  else
    match metas.find? fun m =>
        !decide (objId.bytes < m.minObjId.bytes) && !decide (m.maxObjId.bytes < objId.bytes) with
    | none => none
    | some sm =>
      match fetchShard sm.shardId with
      | none => none
      | some rows =>
        if packDirShardDigest rows == sm.shardId then
          rows.lookup objId
        else none

private theorem prollyPackDirShardsWith_map_snd (h : Bytes → Bytes) (pd : PackDir) :
    ((prollyPackDirShardsWith h pd).map Prod.snd).flatten = pd := by
  have hNonEmpty : ∀ c ∈ prollyPackDirChunks pd, c ≠ [] :=
    Prolly.cut_nonempty multimapProfile.limit packDirBoundary pd
  have hGo : ∀ cs : List PackDir, (∀ c ∈ cs, c ≠ []) →
      (cs.filterMap fun chunk =>
        match chunk, chunk.getLast? with
        | first :: _, some last =>
          some ((⟨first.1, last.1, packDirShardDigestWith h chunk, chunk.length⟩ : PackDirShardMeta), chunk)
        | _, _ => none).map Prod.snd = cs := by
    intro cs hNe
    induction cs with
    | nil => rfl
    | cons c rest ih =>
      have hcNe : c ≠ [] := hNe c List.mem_cons_self
      cases hc : c with
      | nil => exact absurd hc hcNe
      | cons first tl =>
        have hLast : (first :: tl).getLast?.isSome = true := by
          simp [List.getLast?_eq_some_getLast]
        obtain ⟨last, hLastEq⟩ := Option.isSome_iff_exists.mp hLast
        simp only [List.filterMap_cons, hLastEq, List.map_cons]
        congr 1
        exact ih fun x hx => hNe x (List.mem_cons_of_mem _ hx)
  rw [prollyPackDirShardsWith, hGo (prollyPackDirChunks pd) hNonEmpty]
  exact prollyPackDirChunks_flatten pd

private theorem prollyPackDirShardsWith_shardId_valid (h : Bytes → Bytes)
    {pd : PackDir} {m : PackDirShardMeta} {c : PackDir}
    (hMem : (m, c) ∈ prollyPackDirShardsWith h pd) :
    m.shardId = packDirShardDigestWith h c ∧
      (∀ row ∈ c, row ∈ pd) := by
  unfold prollyPackDirShardsWith at hMem
  rw [List.mem_filterMap] at hMem
  obtain ⟨chunk, hChunk, hEq⟩ := hMem
  cases hC : chunk with
  | nil => rw [hC] at hEq; cases hEq
  | cons first tl =>
    rw [hC] at hEq
    cases hLast : (first :: tl).getLast? with
    | none => rw [hLast] at hEq; cases hEq
    | some last =>
      rw [hLast] at hEq
      cases hEq
      refine ⟨rfl, fun row hRow => ?_⟩
      rw [← prollyPackDirChunks_flatten pd]
      exact List.mem_flatten.mpr ⟨first :: tl, hC ▸ hChunk, hRow⟩

/-- **Injectivity of `packDirTreeRootWith` (`packDirRootWith_injective`):**
Under any injective hash function `h`, two `PackDir` tables whose leaf shards
and root index are layout-valid have equal `packDirTreeRootWith h` ONLY IF
they are identical (`pd₁ = pd₂`). -/
theorem packDirRootWith_injective {h : Bytes → Bytes} (hInj : Function.Injective h)
    {pd₁ pd₂ : PackDir}
    (hIdx₁ : packDirIndexLayout.Valid ((prollyPackDirShardsWith h pd₁).map Prod.fst))
    (hIdx₂ : packDirIndexLayout.Valid ((prollyPackDirShardsWith h pd₂).map Prod.fst))
    (hSh₁ : ∀ p ∈ prollyPackDirShardsWith h pd₁, packDirShardLayout.Valid p.2)
    (hSh₂ : ∀ p ∈ prollyPackDirShardsWith h pd₂, packDirShardLayout.Valid p.2)
    (hEq : packDirTreeRootWith h pd₁ = packDirTreeRootWith h pd₂) :
    pd₁ = pd₂ := by
  have hPreEq : packDirRootPreimage ((prollyPackDirShardsWith h pd₁).map Prod.fst) =
      packDirRootPreimage ((prollyPackDirShardsWith h pd₂).map Prod.fst) :=
    hInj (congrArg Digest.bytes hEq)
  have hEncEq : packDirIndexLayout.encode ((prollyPackDirShardsWith h pd₁).map Prod.fst) =
      packDirIndexLayout.encode ((prollyPackDirShardsWith h pd₂).map Prod.fst) := by
    unfold packDirRootPreimage at hPreEq
    exact List.cons.inj (List.append_cancel_left hPreEq) |>.2
  have hMetasEq : (prollyPackDirShardsWith h pd₁).map Prod.fst =
      (prollyPackDirShardsWith h pd₂).map Prod.fst := by
    have hDec := congrArg packDirIndexLayout.decode hEncEq
    rw [packDirIndexLayout.decode_encode hIdx₁, packDirIndexLayout.decode_encode hIdx₂] at hDec
    exact Option.some.inj hDec
  have hSndEq : ∀ (xs ys : List (PackDirShardMeta × PackDir)),
      xs.map Prod.fst = ys.map Prod.fst →
      (∀ p ∈ xs, p.1.shardId = packDirShardDigestWith h p.2 ∧ packDirShardLayout.Valid p.2) →
      (∀ p ∈ ys, p.1.shardId = packDirShardDigestWith h p.2 ∧ packDirShardLayout.Valid p.2) →
      xs.map Prod.snd = ys.map Prod.snd := by
    intro xs
    induction xs with
    | nil =>
      intro ys hM _ _
      cases ys with
      | nil => rfl
      | cons _ _ => cases hM
    | cons x xrest ih =>
      intro ys hM hx hy
      cases ys with
      | nil => cases hM
      | cons y yrest =>
        simp only [List.map_cons, List.cons.injEq] at hM ⊢
        obtain ⟨hHeadM, hTailM⟩ := hM
        have ⟨hSidX, hValX⟩ := hx x List.mem_cons_self
        have ⟨hSidY, hValY⟩ := hy y List.mem_cons_self
        have hDigEq : packDirShardDigestWith h x.2 = packDirShardDigestWith h y.2 := by
          rw [← hSidX, ← hSidY, hHeadM]
        have hShPreEq : packDirShardPreimage x.2 = packDirShardPreimage y.2 :=
          hInj (congrArg Digest.bytes hDigEq)
        have hShEncEq : packDirShardLayout.encode x.2 = packDirShardLayout.encode y.2 := by
          unfold packDirShardPreimage at hShPreEq
          exact List.cons.inj (List.append_cancel_left hShPreEq) |>.2
        have hChunkEq : x.2 = y.2 := by
          have hDec := congrArg packDirShardLayout.decode hShEncEq
          rw [packDirShardLayout.decode_encode hValX, packDirShardLayout.decode_encode hValY] at hDec
          exact Option.some.inj hDec
        exact ⟨hChunkEq, ih yrest hTailM
          (fun p hp => hx p (List.mem_cons_of_mem _ hp))
          (fun p hp => hy p (List.mem_cons_of_mem _ hp))⟩
  have hChunksEq := hSndEq (prollyPackDirShardsWith h pd₁) (prollyPackDirShardsWith h pd₂) hMetasEq
    (fun p hp => ⟨(prollyPackDirShardsWith_shardId_valid h hp).1, hSh₁ p hp⟩)
    (fun p hp => ⟨(prollyPackDirShardsWith_shardId_valid h hp).1, hSh₂ p hp⟩)
  rw [← prollyPackDirShardsWith_map_snd h pd₁, ← prollyPackDirShardsWith_map_snd h pd₂, hChunksEq]

/-- Exact finite list of domain-separated preimages hashed while computing
`packDirTreeRootWith h pd`: the root-index preimage followed by every leaf shard
preimage. -/
def packDirPreimagesWith (h : Bytes → Bytes) (pd : PackDir) : List Bytes :=
  packDirRootPreimage ((prollyPackDirShardsWith h pd).map Prod.fst) ::
    (prollyPackDirShardsWith h pd).map fun p => packDirShardPreimage p.2

/-- Exact finite list of BLAKE3-256 preimages hashed by `packDirTreeRoot pd`. -/
def packDirPreimages (pd : PackDir) : List Bytes :=
  packDirPreimagesWith Blake3.hash256 pd

/-- **Constructive Finite-Preimage `packDirTreeRootWith` Soundness
(`packDirTreeRootWith_eq_or_collides`):**
Two layout-valid `PackDir` tables with identical `packDirTreeRootWith h` are
EITHER identical (`pd₁ = pd₂`) OR yield a concrete hash collision inside
`Blake3.CollidesIn h (packDirPreimagesWith h pd₁) (packDirPreimagesWith h pd₂)`. -/
theorem packDirTreeRootWith_eq_or_collides (h : Bytes → Bytes) {pd₁ pd₂ : PackDir}
    (hIdx₁ : packDirIndexLayout.Valid ((prollyPackDirShardsWith h pd₁).map Prod.fst))
    (hIdx₂ : packDirIndexLayout.Valid ((prollyPackDirShardsWith h pd₂).map Prod.fst))
    (hSh₁ : ∀ p ∈ prollyPackDirShardsWith h pd₁, packDirShardLayout.Valid p.2)
    (hSh₂ : ∀ p ∈ prollyPackDirShardsWith h pd₂, packDirShardLayout.Valid p.2)
    (hEq : packDirTreeRootWith h pd₁ = packDirTreeRootWith h pd₂) :
    pd₁ = pd₂ ∨ Blake3.CollidesIn h (packDirPreimagesWith h pd₁) (packDirPreimagesWith h pd₂) := by
  by_cases hRootPre :
      packDirRootPreimage ((prollyPackDirShardsWith h pd₁).map Prod.fst) =
        packDirRootPreimage ((prollyPackDirShardsWith h pd₂).map Prod.fst)
  · have hEncEq : packDirIndexLayout.encode ((prollyPackDirShardsWith h pd₁).map Prod.fst) =
        packDirIndexLayout.encode ((prollyPackDirShardsWith h pd₂).map Prod.fst) := by
      unfold packDirRootPreimage at hRootPre
      exact (List.cons.inj (List.append_cancel_left hRootPre)).2
    have hMetasEq : (prollyPackDirShardsWith h pd₁).map Prod.fst =
        (prollyPackDirShardsWith h pd₂).map Prod.fst := by
      have hDec := congrArg packDirIndexLayout.decode hEncEq
      rw [packDirIndexLayout.decode_encode hIdx₁, packDirIndexLayout.decode_encode hIdx₂] at hDec
      exact Option.some.inj hDec
    have hGo : ∀ (xs ys : List (PackDirShardMeta × PackDir)),
        xs.map Prod.fst = ys.map Prod.fst →
        (∀ p ∈ xs, p.1.shardId = packDirShardDigestWith h p.2 ∧ packDirShardLayout.Valid p.2) →
        (∀ p ∈ ys, p.1.shardId = packDirShardDigestWith h p.2 ∧ packDirShardLayout.Valid p.2) →
        xs.map Prod.snd = ys.map Prod.snd ∨
          Blake3.CollidesIn h (xs.map fun p => packDirShardPreimage p.2)
            (ys.map fun p => packDirShardPreimage p.2) := by
      intro xs
      induction xs with
      | nil =>
        intro ys hM _ _
        cases ys with
        | nil => exact .inl rfl
        | cons _ _ => cases hM
      | cons x xrest ih =>
        intro ys hM hx hy
        cases ys with
        | nil => cases hM
        | cons y yrest =>
          simp only [List.map_cons, List.cons.injEq] at hM
          obtain ⟨hHeadM, hTailM⟩ := hM
          have ⟨hSidX, hValX⟩ := hx x List.mem_cons_self
          have ⟨hSidY, hValY⟩ := hy y List.mem_cons_self
          have hDigEq : h (packDirShardPreimage x.2) = h (packDirShardPreimage y.2) := by
            have hD : packDirShardDigestWith h x.2 = packDirShardDigestWith h y.2 := by
              rw [← hSidX, ← hSidY, hHeadM]
            exact congrArg Digest.bytes hD
          by_cases hShPre : packDirShardPreimage x.2 = packDirShardPreimage y.2
          · have hShEncEq : packDirShardLayout.encode x.2 = packDirShardLayout.encode y.2 := by
              unfold packDirShardPreimage at hShPre
              exact (List.cons.inj (List.append_cancel_left hShPre)).2
            have hChunkEq : x.2 = y.2 := by
              have hDec := congrArg packDirShardLayout.decode hShEncEq
              rw [packDirShardLayout.decode_encode hValX, packDirShardLayout.decode_encode hValY] at hDec
              exact Option.some.inj hDec
            rcases ih yrest hTailM
              (fun p hp => hx p (List.mem_cons_of_mem _ hp))
              (fun p hp => hy p (List.mem_cons_of_mem _ hp)) with hTailEq | hTailCol
            · exact .inl (by simp [hChunkEq, hTailEq])
            · obtain ⟨a, ha, b, hb, hNe, hH⟩ := hTailCol
              exact .inr ⟨a, List.mem_cons_of_mem _ ha, b, List.mem_cons_of_mem _ hb, hNe, hH⟩
          · exact .inr ⟨packDirShardPreimage x.2, List.mem_cons_self,
              packDirShardPreimage y.2, List.mem_cons_self, hShPre, hDigEq⟩
    rcases hGo (prollyPackDirShardsWith h pd₁) (prollyPackDirShardsWith h pd₂) hMetasEq
      (fun p hp => ⟨(prollyPackDirShardsWith_shardId_valid h hp).1, hSh₁ p hp⟩)
      (fun p hp => ⟨(prollyPackDirShardsWith_shardId_valid h hp).1, hSh₂ p hp⟩) with hChunksEq | hShCol
    · left
      rw [← prollyPackDirShardsWith_map_snd h pd₁, ← prollyPackDirShardsWith_map_snd h pd₂, hChunksEq]
    · right
      obtain ⟨a, ha, b, hb, hNe, hH⟩ := hShCol
      exact ⟨a, List.mem_cons_of_mem _ ha, b, List.mem_cons_of_mem _ hb, hNe, hH⟩
  · right
    exact ⟨packDirRootPreimage ((prollyPackDirShardsWith h pd₁).map Prod.fst), List.mem_cons_self,
      packDirRootPreimage ((prollyPackDirShardsWith h pd₂).map Prod.fst), List.mem_cons_self,
      hRootPre, congrArg Digest.bytes hEq⟩

/-- Concrete BLAKE3-256 specialization of `packDirTreeRootWith_eq_or_collides`. -/
theorem packDirTreeRoot_eq_or_collides {pd₁ pd₂ : PackDir}
    (hIdx₁ : packDirIndexLayout.Valid ((prollyPackDirShards pd₁).map Prod.fst))
    (hIdx₂ : packDirIndexLayout.Valid ((prollyPackDirShards pd₂).map Prod.fst))
    (hSh₁ : ∀ p ∈ prollyPackDirShards pd₁, packDirShardLayout.Valid p.2)
    (hSh₂ : ∀ p ∈ prollyPackDirShards pd₂, packDirShardLayout.Valid p.2)
    (hEq : packDirTreeRoot pd₁ = packDirTreeRoot pd₂) :
    pd₁ = pd₂ ∨ Blake3.CollidesIn Blake3.hash256 (packDirPreimages pd₁) (packDirPreimages pd₂) :=
  packDirTreeRootWith_eq_or_collides Blake3.hash256 hIdx₁ hIdx₂ hSh₁ hSh₂ hEq

private theorem chunks_singleton_eq {α : Type} {cs : List (List α)} {x : α}
    (hFlat : cs.flatten = [x]) (hNe : ∀ c ∈ cs, c ≠ []) : cs = [[x]] := by
  cases cs with
  | nil => simp at hFlat
  | cons c rest =>
    have hcNe : c ≠ [] := hNe c List.mem_cons_self
    cases c with
    | nil => exact absurd rfl hcNe
    | cons a tl =>
      simp only [List.flatten_cons, List.cons_append, List.cons.injEq] at hFlat
      obtain ⟨rfl, hRest⟩ := hFlat
      cases tl with
      | cons _ _ => simp at hRest
      | nil =>
        cases rest with
        | nil => rfl
        | cons c2 more =>
          have hc2Ne : c2 ≠ [] := hNe c2 (List.mem_cons_of_mem _ List.mem_cons_self)
          cases c2 with
          | nil => exact absurd rfl hc2Ne
          | cons _ _ => simp at hRest

/-- **Non-vacuity witness for `packDirTreeRootWith_eq_or_collides`:**
Exhibits a concrete 32-byte hash function `h` and two distinct non-empty
canonical `PackDir` tables `pd₁ ≠ pd₂` for which EVERY layout-validity
hypothesis (`hIdx₁`, `hIdx₂`, `hSh₁`, `hSh₂`) holds simultaneously,
`¬ Blake3.CollidesIn h (packDirPreimagesWith h pd₁) (packDirPreimagesWith h pd₂)`,
and `packDirTreeRootWith h pd₁ ≠ packDirTreeRootWith h pd₂` (via
`packDirTreeRootWith_eq_or_collides`). -/
theorem packDirTreeRootWith_injective_nonvacuous :
    ∃ (h : Bytes → Bytes) (pd₁ pd₂ : PackDir),
      packDirCanonical pd₁ = true ∧ packDirCanonical pd₂ = true ∧
      pd₁ ≠ pd₂ ∧
      packDirIndexLayout.Valid ((prollyPackDirShardsWith h pd₁).map Prod.fst) ∧
      packDirIndexLayout.Valid ((prollyPackDirShardsWith h pd₂).map Prod.fst) ∧
      (∀ p ∈ prollyPackDirShardsWith h pd₁, packDirShardLayout.Valid p.2) ∧
      (∀ p ∈ prollyPackDirShardsWith h pd₂, packDirShardLayout.Valid p.2) ∧
      ¬ Blake3.CollidesIn h (packDirPreimagesWith h pd₁) (packDirPreimagesWith h pd₂) ∧
      packDirTreeRootWith h pd₁ ≠ packDirTreeRootWith h pd₂ := by
  let d₁ : Digest := ⟨List.replicate 32 0x01⟩
  let d₂ : Digest := ⟨List.replicate 32 0x02⟩
  let pId : Digest := ⟨List.replicate 32 0x10⟩
  let nonce : Bytes := List.replicate 16 0x20
  let e : PackDirEntry := ⟨.main .public pId nonce, 0, 64⟩
  let pd₁ : PackDir := [(d₁, e)]
  let pd₂ : PackDir := [(d₂, e)]
  let shPre₁ : Bytes := packDirShardPreimage pd₁
  let shPre₂ : Bytes := packDirShardPreimage pd₂
  let sid₁ : Digest := ⟨List.replicate 32 0xA1⟩
  let sid₂ : Digest := ⟨List.replicate 32 0xA2⟩
  let m₁ : PackDirShardMeta := ⟨d₁, d₁, sid₁, 1⟩
  let m₂ : PackDirShardMeta := ⟨d₂, d₂, sid₂, 1⟩
  let rPre₁ : Bytes := packDirRootPreimage [m₁]
  let rPre₂ : Bytes := packDirRootPreimage [m₂]
  let h : Bytes → Bytes := fun bs =>
    if bs == shPre₁ then sid₁.bytes
    else if bs == shPre₂ then sid₂.bytes
    else if bs == rPre₁ then List.replicate 32 0xB1
    else List.replicate 32 0xB2
  have hChunks₁ : prollyPackDirChunks pd₁ = [pd₁] :=
    chunks_singleton_eq (prollyPackDirChunks_flatten pd₁)
      (Prolly.cut_nonempty multimapProfile.limit packDirBoundary pd₁)
  have hChunks₂ : prollyPackDirChunks pd₂ = [pd₂] :=
    chunks_singleton_eq (prollyPackDirChunks_flatten pd₂)
      (Prolly.cut_nonempty multimapProfile.limit packDirBoundary pd₂)
  have hSh₁Eq : prollyPackDirShardsWith h pd₁ = [(m₁, pd₁)] := by
    unfold prollyPackDirShardsWith
    rw [hChunks₁]
    simp only [List.filterMap_cons, List.filterMap_nil, packDirShardDigestWith]
    have hVal : h (packDirShardPreimage pd₁) = sid₁.bytes := by decide
    simp [hVal, m₁, pd₁]
  have hSh₂Eq : prollyPackDirShardsWith h pd₂ = [(m₂, pd₂)] := by
    unfold prollyPackDirShardsWith
    rw [hChunks₂]
    simp only [List.filterMap_cons, List.filterMap_nil, packDirShardDigestWith]
    have hVal : h (packDirShardPreimage pd₂) = sid₂.bytes := by decide
    simp [hVal, m₂, pd₂]
  have hIdx₁ : packDirIndexLayout.Valid ((prollyPackDirShardsWith h pd₁).map Prod.fst) := by
    rw [hSh₁Eq]; simp only [List.map_cons, List.map_nil]; constructor <;> decide
  have hIdx₂ : packDirIndexLayout.Valid ((prollyPackDirShardsWith h pd₂).map Prod.fst) := by
    rw [hSh₂Eq]; simp only [List.map_cons, List.map_nil]; constructor <;> decide
  have hValSh₁ : ∀ p ∈ prollyPackDirShardsWith h pd₁, packDirShardLayout.Valid p.2 := by
    rw [hSh₁Eq]; intro p hp; rw [List.mem_singleton] at hp; subst hp; constructor <;> decide
  have hValSh₂ : ∀ p ∈ prollyPackDirShardsWith h pd₂, packDirShardLayout.Valid p.2 := by
    rw [hSh₂Eq]; intro p hp; rw [List.mem_singleton] at hp; subst hp; constructor <;> decide
  have hNoCol : ¬ Blake3.CollidesIn h (packDirPreimagesWith h pd₁) (packDirPreimagesWith h pd₂) := by
    unfold packDirPreimagesWith
    rw [hSh₁Eq, hSh₂Eq]
    simp only [List.map_cons, List.map_nil]
    rintro ⟨a, ha, b, hb, hNe, hH⟩
    simp only [List.mem_cons, List.not_mem_nil, or_false] at ha hb
    rcases ha with rfl | rfl <;> rcases hb with rfl | rfl <;>
      exact absurd hH (by decide)
  have hPdNe : pd₁ ≠ pd₂ := by decide
  have hRootNe : packDirTreeRootWith h pd₁ ≠ packDirTreeRootWith h pd₂ := by
    intro hEq
    rcases packDirTreeRootWith_eq_or_collides h hIdx₁ hIdx₂ hValSh₁ hValSh₂ hEq with hSame | hCol
    · exact hPdNe hSame
    · exact hNoCol hCol
  exact ⟨h, pd₁, pd₂, rfl, rfl, hPdNe, hIdx₁, hIdx₂, hValSh₁, hValSh₂, hNoCol, hRootNe⟩

private theorem packDir_bytes_lt_asymm {a b : Bytes} (h : a < b) : ¬ (b < a) :=
  fun hba => bytes_lt_irrefl a (bytes_lt_trans h hba)

private theorem packDirCanonical_tail {a : Digest × PackDirEntry} {rest : PackDir}
    (h : packDirCanonical (a :: rest) = true) : packDirCanonical rest = true := by
  cases rest with
  | nil => rfl
  | cons b tl =>
    simp only [packDirCanonical, Bool.and_eq_true] at h
    exact h.2

private theorem packDirCanonical_head_lt {a : Digest × PackDirEntry} {rest : PackDir}
    (h : packDirCanonical (a :: rest) = true) :
    ∀ x ∈ rest, a.1.bytes < x.1.bytes := by
  induction rest generalizing a with
  | nil => intro _ hx; cases hx
  | cons b tl ih =>
    simp only [packDirCanonical, Bool.and_eq_true, decide_eq_true_eq] at h
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hTl
    · exact h.1
    · exact bytes_lt_trans h.1 (ih h.2 x hTl)

private theorem packDirCanonical_append {xs ys : PackDir}
    (h : packDirCanonical (xs ++ ys) = true) :
    packDirCanonical xs = true ∧ packDirCanonical ys = true ∧
      ∀ x ∈ xs, ∀ y ∈ ys, x.1.bytes < y.1.bytes := by
  induction xs with
  | nil => exact ⟨rfl, h, fun _ hx => by cases hx⟩
  | cons a tl ih =>
    have hAllLt : ∀ z ∈ tl ++ ys, a.1.bytes < z.1.bytes :=
      packDirCanonical_head_lt h
    obtain ⟨hTlCan, hYsCan, hCross⟩ := ih (packDirCanonical_tail h)
    have hACan : packDirCanonical (a :: tl) = true := by
      cases tl with
      | nil => rfl
      | cons b rest =>
        simp only [packDirCanonical, Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨hAllLt b (List.mem_append_left _ List.mem_cons_self), hTlCan⟩
    refine ⟨hACan, hYsCan, fun x hx y hy => ?_⟩
    rcases List.mem_cons.mp hx with rfl | hXTl
    · exact hAllLt y (List.mem_append_right _ hy)
    · exact hCross x hXTl y hy

private theorem packDir_lookup_append_left {xs ys : PackDir} {k : Digest}
    (hNone : ys.lookup k = none) : (xs ++ ys).lookup k = xs.lookup k := by
  induction xs with
  | nil => exact hNone
  | cons a tl ih =>
    simp only [List.cons_append, List.lookup]
    split
    · rfl
    · exact ih

private theorem packDir_lookup_append_right {xs ys : PackDir} {k : Digest}
    (hNone : xs.lookup k = none) : (xs ++ ys).lookup k = ys.lookup k := by
  induction xs with
  | nil => rfl
  | cons a tl ih =>
    simp only [List.cons_append, List.lookup] at hNone ⊢
    split at hNone
    · cases hNone
    · exact ih hNone

private theorem packDir_lookup_none_of_not_in_range {c : PackDir} {first last : Digest × PackDirEntry}
    {k : Digest} (hCan : packDirCanonical c = true)
    (hHead : c.head? = some first) (hLast : c.getLast? = some last)
    (hOut : k.bytes < first.1.bytes ∨ last.1.bytes < k.bytes) :
    c.lookup k = none := by
  refine List.lookup_eq_none_iff.mpr fun p hp => bne_iff_ne.mpr fun hEq => ?_
  cases c with
  | nil => cases hHead
  | cons a tl =>
    cases hHead
    have hFirstLe : first.1.bytes = p.1.bytes ∨ first.1.bytes < p.1.bytes := by
      rcases List.mem_cons.mp hp with rfl | hTl
      · exact .inl rfl
      · exact .inr (packDirCanonical_head_lt hCan p hTl)
    have hLastGe : p.1.bytes = last.1.bytes ∨ p.1.bytes < last.1.bytes := by
      have hSplit : ∀ (l : PackDir), l.getLast? = some last → ∃ pre, l = pre ++ [last] := by
        intro l
        induction l with
        | nil => intro h; cases h
        | cons x xs ih =>
          intro h
          cases xs with
          | nil => cases h; exact ⟨[], rfl⟩
          | cons y ys =>
            obtain ⟨pre, hPre⟩ := ih (by simpa [List.getLast?] using h)
            exact ⟨x :: pre, by simp [hPre]⟩
      obtain ⟨pre, hPre⟩ := hSplit (first :: tl) hLast
      rw [hPre] at hp hCan
      rcases List.mem_append.mp hp with hInPre | hInLast
      · obtain ⟨_, _, hCross⟩ := packDirCanonical_append hCan
        exact .inr (hCross p hInPre last List.mem_cons_self)
      · simp only [List.mem_singleton] at hInLast
        subst hInLast
        exact .inl rfl
    have hkEq : k.bytes = p.1.bytes := congrArg Digest.bytes hEq
    rcases hOut with hLtFirst | hGtLast
    · rw [hkEq] at hLtFirst
      rcases hFirstLe with hSame | hGt
      · rw [hSame] at hLtFirst; exact bytes_lt_irrefl _ hLtFirst
      · exact packDir_bytes_lt_asymm hLtFirst hGt
    · rw [hkEq] at hGtLast
      rcases hLastGe with hSame | hLt
      · rw [hSame] at hGtLast; exact bytes_lt_irrefl _ hGtLast
      · exact packDir_bytes_lt_asymm hGtLast hLt

/-- **Exact Verified `pack-dir` Lookup (`lookupPackDir_exact`):**
For any canonical `pd : PackDir`, given its Prolly leaf shards
`shards := prollyPackDirShards pd`, root index `metas := shards.map Prod.fst`,
root digest `packDirTreeRoot pd`, and any shard store `fetchShard` serving each
shard `p ∈ shards` at its content-addressed `p.1.shardId`,
`lookupPackDirShard (packDirTreeRoot pd) metas fetchShard objId` ALWAYS returns
the EXACT same result as `pd.lookup objId`! -/
theorem lookupPackDir_exact {pd : PackDir} {fetchShard : Digest → Option PackDir}
    (hCan : packDirCanonical pd = true)
    (hFetch : ∀ p ∈ prollyPackDirShards pd, fetchShard p.1.shardId = some p.2)
    (objId : Digest) :
    lookupPackDirShard (packDirTreeRoot pd) ((prollyPackDirShards pd).map Prod.fst)
      fetchShard objId = pd.lookup objId := by
  unfold lookupPackDirShard
  have hRoot : (packDirIndexRootWith Blake3.hash256 ((prollyPackDirShards pd).map Prod.fst) !=
      packDirTreeRoot pd) = false := by
    simp [packDirTreeRoot, packDirTreeRootWith, prollyPackDirShards]
  rw [hRoot]
  simp only [Bool.false_eq_true, ↓reduceIte]
  have hAllValid : ∀ p ∈ prollyPackDirShards pd,
      p.1.shardId = packDirShardDigest p.2 ∧
      (∃ first, p.2.head? = some first ∧ first.1 = p.1.minObjId) ∧
      (∃ last, p.2.getLast? = some last ∧ last.1 = p.1.maxObjId) := by
    intro p hp
    unfold prollyPackDirShards prollyPackDirShardsWith at hp
    rw [List.mem_filterMap] at hp
    obtain ⟨chunk, _, hEq⟩ := hp
    cases hC : chunk with
    | nil => rw [hC] at hEq; cases hEq
    | cons first tl =>
      rw [hC] at hEq
      cases hLast : (first :: tl).getLast? with
      | none => rw [hLast] at hEq; cases hEq
      | some last =>
        rw [hLast] at hEq
        cases hEq
        exact ⟨rfl, ⟨first, rfl, rfl⟩, ⟨last, hLast, rfl⟩⟩
  have hFlat : ((prollyPackDirShards pd).map Prod.snd).flatten = pd :=
    prollyPackDirShardsWith_map_snd Blake3.hash256 pd
  have hCanFlat : packDirCanonical ((prollyPackDirShards pd).map Prod.snd).flatten = true := by
    rw [hFlat]; exact hCan
  have hGo : ∀ (xs : List (PackDirShardMeta × PackDir)),
      packDirCanonical (xs.map Prod.snd).flatten = true →
      (∀ p ∈ xs,
        fetchShard p.1.shardId = some p.2 ∧
        p.1.shardId = packDirShardDigest p.2 ∧
        (∃ first, p.2.head? = some first ∧ first.1 = p.1.minObjId) ∧
        (∃ last, p.2.getLast? = some last ∧ last.1 = p.1.maxObjId)) →
      (match (xs.map Prod.fst).find? fun m =>
          !decide (objId.bytes < m.minObjId.bytes) && !decide (m.maxObjId.bytes < objId.bytes) with
        | none => none
        | some sm =>
          match fetchShard sm.shardId with
          | none => none
          | some rows =>
            if packDirShardDigest rows == sm.shardId then rows.lookup objId else none) =
        (xs.map Prod.snd).flatten.lookup objId := by
    intro xs
    induction xs with
    | nil => intro _ _; rfl
    | cons hd tl ih =>
      intro hCanXs hProps
      simp only [List.map_cons, List.flatten_cons, List.find?_cons] at hCanXs ⊢
      obtain ⟨hHdCan, hTlCan, hCross⟩ := packDirCanonical_append hCanXs
      obtain ⟨hFd, hSid, ⟨first, hFirst, hMinEq⟩, ⟨last, hLast, hMaxEq⟩⟩ :=
        hProps hd List.mem_cons_self
      have hPred : (!decide (objId.bytes < hd.1.minObjId.bytes) &&
          !decide (hd.1.maxObjId.bytes < objId.bytes)) = true ∨
          (!decide (objId.bytes < hd.1.minObjId.bytes) &&
          !decide (hd.1.maxObjId.bytes < objId.bytes)) = false := by
        cases (!decide (objId.bytes < hd.1.minObjId.bytes) &&
          !decide (hd.1.maxObjId.bytes < objId.bytes)) <;> simp
      rcases hPred with hHit | hMiss
      · rw [hHit]
        dsimp only
        rw [hFd]
        simp only [hSid, beq_self_eq_true, ↓reduceIte]
        have hNotGtMax : ¬ (hd.1.maxObjId.bytes < objId.bytes) := by
          simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_false_iff_not] at hHit
          exact hHit.2
        have hTlNone : (tl.map Prod.snd).flatten.lookup objId = none := by
          refine List.lookup_eq_none_iff.mpr fun p hp => bne_iff_ne.mpr fun hEq => ?_
          have hLastMem : last ∈ hd.2 := List.mem_of_getLast? hLast
          have hLt : last.1.bytes < p.1.bytes := hCross last hLastMem p hp
          rw [hMaxEq, ← congrArg Digest.bytes hEq] at hLt
          exact hNotGtMax hLt
        exact (packDir_lookup_append_left hTlNone).symm
      · rw [hMiss]
        have hOut : objId.bytes < first.1.bytes ∨ last.1.bytes < objId.bytes := by
          rw [hMinEq, hMaxEq]
          by_cases h1 : objId.bytes < hd.1.minObjId.bytes
          · exact .inl h1
          · by_cases h2 : hd.1.maxObjId.bytes < objId.bytes
            · exact .inr h2
            · simp [h1, h2] at hMiss
        have hHdNone : hd.2.lookup objId = none :=
          packDir_lookup_none_of_not_in_range hHdCan hFirst hLast hOut
        rw [packDir_lookup_append_right hHdNone]
        exact ih hTlCan fun p hp => hProps p (List.mem_cons_of_mem _ hp)
  have hRes := hGo (prollyPackDirShards pd) hCanFlat fun p hp =>
    ⟨hFetch p hp, hAllValid p hp⟩
  rwa [hFlat] at hRes

end Terrane.Multimap
