import Terrane.Provenance.Labels
import Terrane.Multimap.Manifest
import Terrane.Format.Token

/-!
# Negative Exclusions (Recalls, Quarantines & Revocations), Authenticated Freshness & Anti-Resurrection

Positive matches are strictly subordinated to negative exclusions (recalls,
quarantines, and token revocations) via **deny-overrides** precedence.

## Key security invariants

1. **Keyed on canonical unsigned digests or `tokenId` (never raw signature bytes).**
   A `RecallTarget` matches `contentId`, canonical `unsignedPayloadHash`, or
   issuer-bound `writerTokenId` (carrying `tokenExpiry`). Mutating raw signature
   bytes cannot evade a recall (`recall_signature_malleability_immune`).
2. **CBOR `< Cbor.limit` Well-Formedness & Injectivity:**
   `RecallEntry.wellFormed`, `Snapshot.wellFormed`, and `Timestamp.wellFormed`
   enforce `(v).wellFormed` (`< 2^64` on all `Nat` fields), `domainValid`,
   32-byte digest/signer lengths, 64-byte signature lengths, and
   `issuedAt ≤ expiresAt` — closing the CBOR `2^64` wrap-around exploit
   (`Snapshot.preimage_injective`, `Timestamp.preimage_injective`).
3. **Canonical `RecallSet.root` (`RecallSet.root_canonical`):**
   `canonicalizeRecalls` sorts and deduplicates well-formed recall entries so
   any two recall sets with the same underlying set of well-formed entries
   produce the exact same Merkle root (order- and duplicate-independent).
4. **Full Manifest Binding inside Authenticated `Snapshot`:**
   Every `Snapshot` binds `manifestHash : Digest` (covering `watermarks`,
   `packDirRoot`, `compactorEpoch`, and `createdAt`), signed under trusted
   `snapshotKeys` in BOTH `.strict` and `.monotonic` modes. `localFloorSeq` is
   enforced orthogonally in BOTH modes (`freshness_no_rollback`).
5. **Oracle-Free Recall Anti-Resurrection:**
   * `.contentDigest` and `.unsignedPayload` tombstones NEVER auto-prune
     (`content_recall_never_pruned`), closing future-writer resurrection.
   * `.tokenId id tokenExpiry` tombstones prune ONLY when
     `r.recalledAt + listLag + grace ≤ now`,
     `tokenExpiry + max listLag grace ≤ now`, and zero matching variants appear
     in listed L1 or listed L0 WALs (no omniscient writer oracle!).
-/

namespace Terrane.Provenance

open Terrane.Domains (Domain)
open Terrane.Ident (ascii)

/-- Candidate variant evaluated by the provenance router.
`rawSignature` is explicitly separated from `(contentId, unsignedPayloadHash,
writerTokenId)` so recall matching never keys on raw signature bytes. -/
structure Variant where
  ns : Bytes
  key : Bytes
  variantId : Digest
  contentId : Digest
  unsignedPayloadHash : Digest
  writerTokenId : Digest
  rawSignature : Bytes
  labels : List ScopedLabel
  attestedAt : Nat
  metadata : Bytes
  /-- Whether this variant carries a live realization or an explicit deletion
  tombstone (defaults to `.live`). -/
  kind : EntryKind := .live
  deriving DecidableEq, Repr

/-- Target of a negative exclusion (recall, quarantine, or revocation).
Intentionally excludes raw signature bytes. `.tokenId` records the revoked
token's issuer-bound `tokenExpiry` so tombstone GC requires no omniscient
active-writer oracle. -/
inductive RecallTarget where
  | contentDigest (contentId : Digest)
  | unsignedPayload (payloadHash : Digest)
  | tokenId (id : Digest) (tokenExpiry : Nat)
  deriving DecidableEq, Repr

/-- One active recall / quarantine / revocation record. -/
structure RecallEntry where
  target : RecallTarget
  reason : Bytes
  recalledAt : Nat
  deriving DecidableEq, Repr

/-- Whether a single recall entry matches `v`. -/
def RecallEntry.matches (r : RecallEntry) (v : Variant) : Bool :=
  match r.target with
  | .contentDigest d => v.contentId == d
  | .unsignedPayload d => v.unsignedPayloadHash == d
  | .tokenId id _ => v.writerTokenId == id

/-- Complete active recall & revocation set committed atomically inside an L1
`Snapshot`. -/
structure RecallSet where
  entries : List RecallEntry
  deriving DecidableEq, Repr

/-- Domain separation tag for recall set Merkle root computation. -/
def recallDomain : Bytes := ascii "terrane-recall-v1"

theorem recallDomain_no_zero : (0 : UInt8) ∉ recallDomain := by decide

/-- Canonical CBOR encoding of one `RecallEntry`. -/
def recallEntryValue (r : RecallEntry) : Cbor.Value :=
  let targetVal :=
    match r.target with
    | .contentDigest d => Cbor.Value.array [.uint 0, .bytes d.bytes]
    | .unsignedPayload d => Cbor.Value.array [.uint 1, .bytes d.bytes]
    | .tokenId d exp => Cbor.Value.array [.uint 2, .bytes d.bytes, .uint exp]
  .array [targetVal, .bytes r.reason, .uint r.recalledAt]

/-- Well-formedness of a `RecallEntry`: CBOR `< Cbor.limit` on all `Nat` fields
and byte lengths, plus 32-byte digest length. -/
def RecallEntry.wellFormed (r : RecallEntry) : Bool :=
  (recallEntryValue r).wellFormed &&
    match r.target with
    | .contentDigest d => d.bytes.length == 32
    | .unsignedPayload d => d.bytes.length == 32
    | .tokenId d _ => d.bytes.length == 32

/-- Canonical byte key for sorting & deduplicating recall entries. -/
def recallEntryBytes (r : RecallEntry) : Bytes :=
  Cbor.encode (recallEntryValue r)

/-- Well-formed recall entries determine every field injectively via
`recallEntryBytes` (closing CBOR `2^64` wrap-around on `recalledAt` and
`tokenExpiry`). -/
theorem recallEntryBytes_injective {a b : RecallEntry}
    (wa : a.wellFormed = true) (wb : b.wellFormed = true)
    (same : recallEntryBytes a = recallEntryBytes b) : a = b := by
  simp only [RecallEntry.wellFormed, Bool.and_eq_true] at wa wb
  have hVal := Cbor.encode_injective wa.1 wb.1 same
  unfold recallEntryValue at hVal
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.bytes.injEq,
    Cbor.Value.uint.injEq] at hVal
  obtain ⟨hTarget, hReason, hRecAt, _⟩ := hVal
  have hTargetEq : a.target = b.target := by
    cases ha : a.target <;> cases hb : b.target <;> simp [ha, hb] at hTarget
    · case contentDigest.contentDigest da db =>
      cases da; cases db; simp only at hTarget; exact congrArg (RecallTarget.contentDigest ∘ Digest.mk) hTarget
    · case unsignedPayload.unsignedPayload da db =>
      cases da; cases db; simp only at hTarget; exact congrArg (RecallTarget.unsignedPayload ∘ Digest.mk) hTarget
    · case tokenId.tokenId da ea db eb =>
      cases da; cases db; simp only at hTarget
      obtain ⟨hD, hE⟩ := hTarget
      subst hD; subst hE; rfl
  cases a; cases b
  simp only at hTargetEq hReason hRecAt
  subst hTargetEq; subst hReason; subst hRecAt
  rfl

private def insertRecall (r : RecallEntry) : List RecallEntry → List RecallEntry
  | [] => [r]
  | hd :: tl =>
    let rb := recallEntryBytes r
    let hb := recallEntryBytes hd
    if rb < hb then r :: hd :: tl
    else if rb == hb then hd :: tl
    else hd :: insertRecall r tl

/-- Canonically sorts and deduplicates a `RecallSet`'s entries so `root` is
order- and duplicate-independent. -/
def canonicalizeRecalls (entries : List RecallEntry) : List RecallEntry :=
  entries.foldl (fun acc r => insertRecall r acc) []

private theorem bytes_trichotomy (a b : Bytes) : a < b ∨ a = b ∨ b < a := by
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

private theorem insertRecall_mem {r x : RecallEntry} {xs : List RecallEntry}
    (wr : r.wellFormed = true) (wxs : ∀ y ∈ xs, y.wellFormed = true) :
    x ∈ insertRecall r xs ↔ x = r ∨ x ∈ xs := by
  induction xs with
  | nil => simp [insertRecall]
  | cons hd tl ih =>
    have wHd := wxs hd List.mem_cons_self
    have wTl : ∀ y ∈ tl, y.wellFormed = true := fun y hy => wxs y (List.mem_cons_of_mem _ hy)
    unfold insertRecall
    dsimp only
    split
    · simp [List.mem_cons]
    · split
      · rename_i hEq
        have hSame : r = hd := recallEntryBytes_injective wr wHd (beq_iff_eq.mp hEq)
        subst hSame
        simp only [List.mem_cons]
        constructor
        · intro h; exact .inr h
        · rintro (rfl | h); exact .inl rfl; exact h
      · simp only [List.mem_cons, ih wTl]
        constructor
        · rintro (rfl | rfl | h)
          · exact .inr (.inl rfl)
          · exact .inl rfl
          · exact .inr (.inr h)
        · rintro (rfl | rfl | h)
          · exact .inr (.inl rfl)
          · exact .inl rfl
          · exact .inr (.inr h)

private theorem insertRecall_pairwise {r : RecallEntry} {xs : List RecallEntry}
    (wr : r.wellFormed = true) (wxs : ∀ y ∈ xs, y.wellFormed = true)
    (sorted : xs.Pairwise (fun a b => recallEntryBytes a < recallEntryBytes b)) :
    (insertRecall r xs).Pairwise (fun a b => recallEntryBytes a < recallEntryBytes b) := by
  induction xs with
  | nil => simp [insertRecall]
  | cons hd tl ih =>
    have ⟨hHdTl, hTl⟩ := List.pairwise_cons.mp sorted
    have wTl : ∀ y ∈ tl, y.wellFormed = true := fun y hy => wxs y (List.mem_cons_of_mem _ hy)
    unfold insertRecall
    dsimp only
    split
    · rename_i hLt
      refine List.pairwise_cons.mpr ⟨?_, sorted⟩
      intro y hy
      rcases List.mem_cons.mp hy with rfl | hInTl
      · exact hLt
      · exact List.lt_trans hLt (hHdTl y hInTl)
    · rename_i hNotLt
      split
      · exact sorted
      · rename_i hNe
        have hGt : recallEntryBytes hd < recallEntryBytes r := by
          rcases bytes_trichotomy (recallEntryBytes r) (recallEntryBytes hd) with h1 | h2 | h3
          · exact absurd h1 hNotLt
          · exact absurd (beq_iff_eq.mpr h2) hNe
          · exact h3
        refine List.pairwise_cons.mpr ⟨?_, ih wTl hTl⟩
        intro y hy
        rcases (insertRecall_mem wr wTl).mp hy with rfl | hInTl
        · exact hGt
        · exact hHdTl y hInTl

private theorem pairwise_strict_unique {xs ys : List RecallEntry}
    (wxs : ∀ x ∈ xs, x.wellFormed = true) (wys : ∀ y ∈ ys, y.wellFormed = true)
    (sxs : xs.Pairwise (fun a b => recallEntryBytes a < recallEntryBytes b))
    (sys : ys.Pairwise (fun a b => recallEntryBytes a < recallEntryBytes b))
    (same : ∀ x, x ∈ xs ↔ x ∈ ys) : xs = ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => rfl
    | cons y _ => exact absurd ((same y).mpr List.mem_cons_self) (by simp)
  | cons x xs' ih =>
    cases ys with
    | nil => exact absurd ((same x).mp List.mem_cons_self) (by simp)
    | cons y ys' =>
      have ⟨hXRest, hXs'⟩ := List.pairwise_cons.mp sxs
      have ⟨hYRest, hYs'⟩ := List.pairwise_cons.mp sys
      have hxInY := (same x).mp List.mem_cons_self
      have hyInX := (same y).mpr List.mem_cons_self
      have hEq : x = y := by
        rcases List.mem_cons.mp hxInY with rfl | hxYs'
        · rfl
        · rcases List.mem_cons.mp hyInX with rfl | hyXs'
          · rfl
          · exact absurd (List.lt_trans (hYRest x hxYs') (hXRest y hyXs')) (List.lt_irrefl _)
      subst hEq
      have hRest : ∀ z, z ∈ xs' ↔ z ∈ ys' := by
        intro z
        have hNotX : z ∈ xs' → z ≠ x := fun hz hEq => by
          subst hEq; exact List.lt_irrefl _ (hXRest z hz)
        have hNotY : z ∈ ys' → z ≠ x := fun hz hEq => by
          subst hEq; exact List.lt_irrefl _ (hYRest z hz)
        constructor
        · intro hz
          rcases List.mem_cons.mp ((same z).mp (List.mem_cons_of_mem _ hz)) with rfl | h
          · exact absurd rfl (hNotX hz)
          · exact h
        · intro hz
          rcases List.mem_cons.mp ((same z).mpr (List.mem_cons_of_mem _ hz)) with rfl | h
          · exact absurd rfl (hNotY hz)
          · exact h
      exact congrArg (x :: ·) (ih (fun a ha => wxs a (List.mem_cons_of_mem _ ha))
        (fun a ha => wys a (List.mem_cons_of_mem _ ha)) hXs' hYs' hRest)

private theorem foldl_insertRecall_inv {xs acc : List RecallEntry}
    (wxs : ∀ x ∈ xs, x.wellFormed = true) (wacc : ∀ a ∈ acc, a.wellFormed = true)
    (sacc : acc.Pairwise (fun a b => recallEntryBytes a < recallEntryBytes b)) :
    let res := xs.foldl (fun a r => insertRecall r a) acc
    (∀ y ∈ res, y.wellFormed = true) ∧
      res.Pairwise (fun a b => recallEntryBytes a < recallEntryBytes b) ∧
      (∀ y, y ∈ res ↔ y ∈ xs ∨ y ∈ acc) := by
  induction xs generalizing acc with
  | nil => exact ⟨wacc, sacc, fun y => by simp⟩
  | cons hd tl ih =>
    have wHd := wxs hd List.mem_cons_self
    have wTl : ∀ x ∈ tl, x.wellFormed = true := fun x hx => wxs x (List.mem_cons_of_mem _ hx)
    have wNext : ∀ y ∈ insertRecall hd acc, y.wellFormed = true := fun y hy => by
      rcases (insertRecall_mem wHd wacc).mp hy with rfl | h
      · exact wHd
      · exact wacc y h
    have sNext := insertRecall_pairwise wHd wacc sacc
    obtain ⟨hW, hS, hMem⟩ := ih wTl wNext sNext
    refine ⟨hW, hS, fun y => ?_⟩
    simp only [List.foldl_cons, hMem, insertRecall_mem wHd wacc, List.mem_cons]
    constructor
    · rintro (hTl | rfl | hAcc)
      · exact .inl (.inr hTl)
      · exact .inl (.inl rfl)
      · exact .inr hAcc
    · rintro ((rfl | hTl) | hAcc)
      · exact .inr (.inl rfl)
      · exact .inl hTl
      · exact .inr (.inr hAcc)

/-- Merkle commitment over the canonically sorted, deduplicated active recall set. -/
def RecallSet.root (rs : RecallSet) : Digest :=
  ⟨Blake3.hash256 (recallDomain ++ 0x00 ::
    Cbor.encode (.array ((canonicalizeRecalls rs.entries).map recallEntryValue)))⟩

/-- **Canonical Order- & Duplicate-Independence of `RecallSet.root`:**
Any two recall sets containing the same underlying set of well-formed entries
(in any order, with arbitrary duplicates) produce the EXACT same `RecallSet.root`! -/
theorem RecallSet.root_canonical {a b : RecallSet}
    (wa : ∀ r ∈ a.entries, r.wellFormed = true)
    (wb : ∀ r ∈ b.entries, r.wellFormed = true)
    (sameSet : ∀ r, r ∈ a.entries ↔ r ∈ b.entries) :
    a.root = b.root := by
  obtain ⟨wCa, sCa, mCa⟩ := foldl_insertRecall_inv wa (fun _ h => by cases h) List.Pairwise.nil
  obtain ⟨wCb, sCb, mCb⟩ := foldl_insertRecall_inv wb (fun _ h => by cases h) List.Pairwise.nil
  have hCanEq : canonicalizeRecalls a.entries = canonicalizeRecalls b.entries := by
    refine pairwise_strict_unique wCa wCb sCa sCb fun r => ?_
    simp only [canonicalizeRecalls, mCa, mCb, List.not_mem_nil, or_false, sameSet]
  unfold RecallSet.root
  rw [hCanEq]

private theorem insertRecall_length_le (r : RecallEntry) (xs : List RecallEntry) :
    (insertRecall r xs).length ≤ xs.length + 1 := by
  induction xs with
  | nil => simp [insertRecall]
  | cons hd tl ih =>
    unfold insertRecall
    dsimp only
    split
    · simp
    · split
      · simp
      · simp only [List.length_cons]
        omega

private theorem foldl_insertRecall_length_le (xs acc : List RecallEntry) :
    (xs.foldl (fun a r => insertRecall r a) acc).length ≤ xs.length + acc.length := by
  induction xs generalizing acc with
  | nil => simp
  | cons hd tl ih =>
    simp only [List.foldl_cons, List.length_cons]
    have h1 := ih (insertRecall hd acc)
    have h2 := insertRecall_length_le hd acc
    omega

private theorem canonicalizeRecalls_length_le (xs : List RecallEntry) :
    (canonicalizeRecalls xs).length ≤ xs.length := by
  simpa [canonicalizeRecalls] using foldl_insertRecall_length_le xs []

private theorem wellFormedItems_map_recallEntryValue {xs : List RecallEntry}
    (wxs : ∀ r ∈ xs, r.wellFormed = true) :
    Cbor.wellFormedItems (xs.map recallEntryValue) = true := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
    have wHd := wxs hd List.mem_cons_self
    simp only [RecallEntry.wellFormed, Bool.and_eq_true] at wHd
    simp only [List.map_cons, Cbor.wellFormedItems, Bool.and_eq_true]
    exact ⟨wHd.1, ih fun r hr => wxs r (List.mem_cons_of_mem _ hr)⟩

private theorem recallEntryValue_injective {a b : RecallEntry}
    (wa : a.wellFormed = true) (wb : b.wellFormed = true)
    (same : recallEntryValue a = recallEntryValue b) : a = b :=
  recallEntryBytes_injective wa wb (congrArg Cbor.encode same)

private theorem map_recallEntryValue_injective {xs ys : List RecallEntry}
    (wxs : ∀ r ∈ xs, r.wellFormed = true) (wys : ∀ r ∈ ys, r.wellFormed = true)
    (same : xs.map recallEntryValue = ys.map recallEntryValue) : xs = ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => rfl
    | cons _ _ => simp at same
  | cons x xs' ih =>
    cases ys with
    | nil => simp at same
    | cons y ys' =>
      simp only [List.map_cons, List.cons.injEq] at same
      have hxy := recallEntryValue_injective (wxs x List.mem_cons_self) (wys y List.mem_cons_self) same.1
      subst hxy
      exact congrArg (x :: ·) (ih (fun r hr => wxs r (List.mem_cons_of_mem _ hr))
        (fun r hr => wys r (List.mem_cons_of_mem _ hr)) same.2)

/-- Recall-set root preimage before hashing. -/
def RecallSet.rootPreimage (rs : RecallSet) : Bytes :=
  recallDomain ++ 0x00 :: Cbor.encode (.array ((canonicalizeRecalls rs.entries).map recallEntryValue))

/-- Canonical recall-set root under an arbitrary byte-string hash function `h`. -/
def RecallSet.rootWith (h : Bytes → Bytes) (rs : RecallSet) : Digest :=
  ⟨h rs.rootPreimage⟩

/-- Under any injective hash function `h`, two well-formed `RecallSet`s (each
within `Cbor.limit` entries) with equal `rootWith h` contain the exact same set
of recall entries. -/
theorem RecallSet.rootWith_mem_iff {h : Bytes → Bytes} (inj : Blake3.HashInjective h)
    {a b : RecallSet}
    (wa : ∀ r ∈ a.entries, r.wellFormed = true)
    (wb : ∀ r ∈ b.entries, r.wellFormed = true)
    (la : a.entries.length < Cbor.limit)
    (lb : b.entries.length < Cbor.limit)
    (hRoot : a.rootWith h = b.rootWith h) :
    ∀ r, r ∈ a.entries ↔ r ∈ b.entries := by
  have hPre : a.rootPreimage = b.rootPreimage := inj (congrArg Digest.bytes hRoot)
  obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective recallDomain_no_zero recallDomain_no_zero hPre
  obtain ⟨wCa, _, mCa⟩ := foldl_insertRecall_inv wa (fun _ h => by cases h) List.Pairwise.nil
  obtain ⟨wCb, _, mCb⟩ := foldl_insertRecall_inv wb (fun _ h => by cases h) List.Pairwise.nil
  have hRecDepth : ∀ r : RecallEntry, (recallEntryValue r).depth ≤ 3 := fun r => by
    cases r with | mk t _ _ => cases t <;> simp [recallEntryValue, Cbor.Value.depth, Cbor.depthItems]
  have hWfA : (Cbor.Value.array ((canonicalizeRecalls a.entries).map recallEntryValue)).wellFormed = true := by
    have hD : Cbor.depthItems ((canonicalizeRecalls a.entries).map recallEntryValue) ≤ 3 :=
      Cbor.depthItems_map_le recallEntryValue _ 3 fun r _ => hRecDepth r
    simp only [Cbor.Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq, List.length_map]
    exact ⟨⟨Nat.lt_of_le_of_lt (canonicalizeRecalls_length_le a.entries) la,
        by simp [Cbor.maxCborDepth]; omega⟩,
      wellFormedItems_map_recallEntryValue wCa⟩
  have hWfB : (Cbor.Value.array ((canonicalizeRecalls b.entries).map recallEntryValue)).wellFormed = true := by
    have hD : Cbor.depthItems ((canonicalizeRecalls b.entries).map recallEntryValue) ≤ 3 :=
      Cbor.depthItems_map_le recallEntryValue _ 3 fun r _ => hRecDepth r
    simp only [Cbor.Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq, List.length_map]
    exact ⟨⟨Nat.lt_of_le_of_lt (canonicalizeRecalls_length_le b.entries) lb,
        by simp [Cbor.maxCborDepth]; omega⟩,
      wellFormedItems_map_recallEntryValue wCb⟩
  have hVal := Cbor.encode_injective hWfA hWfB hEnc
  simp only [Cbor.Value.array.injEq] at hVal
  have hCanEq := map_recallEntryValue_injective wCa wCb hVal
  intro r
  have hA : r ∈ List.foldl (fun a r => insertRecall r a) [] a.entries ↔ r ∈ a.entries := by
    simpa using mCa r
  have hB : r ∈ List.foldl (fun a r => insertRecall r a) [] b.entries ↔ r ∈ b.entries := by
    simpa using mCb r
  rw [← hA, hCanEq, hB]

/-- Concrete pair-collision dichotomy for `RecallSet.root`: equal BLAKE3 roots
imply identical recall entry sets unless the two exact `rootPreimage`s collide
under `Blake3.hash256`. -/
theorem RecallSet.root_mem_iff_or_collides {a b : RecallSet}
    (wa : ∀ r ∈ a.entries, r.wellFormed = true)
    (wb : ∀ r ∈ b.entries, r.wellFormed = true)
    (la : a.entries.length < Cbor.limit)
    (lb : b.entries.length < Cbor.limit)
    (hRoot : a.root = b.root) :
    (∀ r, r ∈ a.entries ↔ r ∈ b.entries) ∨
      Blake3.Collides Blake3.hash256 a.rootPreimage b.rootPreimage := by
  by_cases hPre : a.rootPreimage = b.rootPreimage
  · exact .inl (RecallSet.rootWith_mem_iff Blake3.hashInjective_id wa wb la lb
      (congrArg Digest.mk hPre))
  · exact .inr ⟨hPre, congrArg Digest.bytes hRoot⟩

/-- Whether `v` is recalled, quarantined, or produced by a revoked token in `rs`. -/
def isRecalled (rs : RecallSet) (v : Variant) : Bool :=
  rs.entries.any fun r => r.matches v

/-- Whether `rs` contains an active `.tokenId` recall revoking caller token
identity `tokId`. -/
def RecallSet.isTokenRevoked (rs : RecallSet) (tokId : Digest) : Bool :=
  rs.entries.any fun r =>
    match r.target with
    | .tokenId id _ => id == tokId
    | _ => false

/-- Characterization of `RecallSet.isTokenRevoked`. -/
theorem RecallSet.isTokenRevoked_iff (rs : RecallSet) (tokId : Digest) :
    rs.isTokenRevoked tokId = true ↔
      ∃ r ∈ rs.entries, ∃ exp, r.target = .tokenId tokId exp := by
  simp only [RecallSet.isTokenRevoked, List.any_eq_true]
  constructor
  · rintro ⟨r, hr, hMatch⟩
    cases hT : r.target with
    | contentDigest _ => rw [hT] at hMatch; cases hMatch
    | unsignedPayload _ => rw [hT] at hMatch; cases hMatch
    | tokenId id exp =>
      rw [hT] at hMatch
      have hEq : id = tokId := beq_iff_eq.mp hMatch
      subst hEq
      exact ⟨r, hr, exp, hT⟩
  · rintro ⟨r, hr, exp, hT⟩
    exact ⟨r, hr, by simp [hT]⟩

/-- Combining recall sets preserves `.tokenId` revocation membership. -/
theorem RecallSet.isTokenRevoked_append (a b : RecallSet) (tokId : Digest) :
    (RecallSet.mk (a.entries ++ b.entries)).isTokenRevoked tokId =
      (a.isTokenRevoked tokId || b.isTokenRevoked tokId) := by
  simp [RecallSet.isTokenRevoked, List.any_append]

/-- **Signature-Malleability Immunity:** Changing raw signature bytes on a
variant while preserving its canonical `(contentId, unsignedPayloadHash,
writerTokenId)` NEVER evades a recall or revocation. -/
theorem recall_signature_malleability_immune (rs : RecallSet) (v : Variant) (newSig : Bytes) :
    isRecalled rs { v with rawSignature := newSig } = isRecalled rs v := by
  unfold isRecalled
  congr 1

/-! ## Authenticated Atomic Snapshot (Full Manifest Binding) + Short-TTL Timestamp -/

/-- Domain separation tag for authenticated L1 Snapshot signatures and digests. -/
def snapshotDomain : Bytes := ascii "terrane-snapshot-v1"

/-- Domain separation tag for short-TTL TUF-style Timestamp signatures. -/
def timestampDomain : Bytes := ascii "terrane-timestamp-v1"

theorem snapshotDomain_no_zero : (0 : UInt8) ∉ snapshotDomain := by decide
theorem timestampDomain_no_zero : (0 : UInt8) ∉ timestampDomain := by decide

/-- Authenticated atomic L1 snapshot committing to `(catalogId, domain, manifestSeq,
catalogRoot, recallRoot, manifestHash)` and signed under a trusted snapshot
authority key. Binding `catalogId` blocks cross-store replay between distinct
stores (while DR `restore` preserves `catalogId` and rotates `uuid` to fence
leases); binding `manifestHash` prevents pairing a signed `Snapshot` with a
tampered `Manifest` (e.g., forged `watermarks` or `packDirRoot`). -/
structure Snapshot where
  catalogId : Bytes
  domain : Domain
  manifestSeq : Nat
  catalogRoot : Digest
  recalls : RecallSet
  /-- Committed Merkle root; valid snapshots satisfy `recallRoot = recalls.root`. -/
  recallRoot : Digest
  /-- Domain-separated BLAKE3 digest of the full `Multimap.Manifest`
  (binding `catalogId`, `watermarks`, `packDirRoot`, `compactorEpoch`, `createdAt`). -/
  manifestHash : Digest
  /-- Snapshot authority public key (32B Ed25519). -/
  signer : Bytes
  /-- Strict Ed25519 signature over `Snapshot.preimage`. -/
  signature : Bytes
  deriving DecidableEq, Repr

/-- Bridges a `Multimap.Manifest` and `RecallSet` into an authenticated
`Snapshot` (binding exact `catalogId`, `domain`, `manifestSeq`, `treeRoot`,
`recallRoot`, and full `Multimap.manifestHash m`). -/
def Snapshot.ofManifest (m : Multimap.Manifest) (recalls : RecallSet)
    (signer signature : Bytes) : Snapshot :=
  ⟨m.catalogId, m.domain, m.seq, m.treeRoot, recalls, m.recallRoot, Multimap.manifestHash m,
    signer, signature⟩

/-- Canonical CBOR value signed by `snap.signer`. -/
def Snapshot.value (snap : Snapshot) : Cbor.Value :=
  .array [
    .bytes snap.catalogId,
    Format.Token.domainValue snap.domain,
    .uint snap.manifestSeq,
    .bytes snap.catalogRoot.bytes,
    .bytes snap.recallRoot.bytes,
    .bytes snap.manifestHash.bytes,
    .bytes snap.signer
  ]

/-- Canonical preimage signed by `snap.signer` (binds `catalogId`, `domain`, and
full `manifestHash`!). -/
def Snapshot.preimage (snap : Snapshot) : Bytes :=
  snapshotDomain ++ 0x00 :: Cbor.encode snap.value

/-- Well-formedness of a `Snapshot`: enforces CBOR `< Cbor.limit` bounds on all
`Nat` fields and byte lengths (closing CBOR `2^64` wrap-around!), 16B `catalogId`,
valid domain, `0 < manifestSeq < Format.Keys.seqLimit`, 32-byte digests/signer,
64-byte signature, well-formed recall entries, and canonical recall-entry ordering
(`recalls.entries == canonicalizeRecalls recalls.entries`). -/
def Snapshot.wellFormed (snap : Snapshot) : Bool :=
  snap.value.wellFormed &&
    (snap.catalogId.length == Wal.catalogIdBytes) &&
    Format.Token.domainValid snap.domain &&
    decide (0 < snap.manifestSeq) &&
    decide (snap.manifestSeq < Format.Keys.seqLimit) &&
    (snap.catalogRoot.bytes.length == 32) &&
    (snap.recallRoot.bytes.length == 32) &&
    (snap.manifestHash.bytes.length == 32) &&
    (snap.signer.length == 32) &&
    (snap.signature.length == 64) &&
    decide (snap.recalls.entries.length < Cbor.limit) &&
    (snap.recalls.entries.all RecallEntry.wellFormed) &&
    (snap.recalls.entries == canonicalizeRecalls snap.recalls.entries)

/-- Two well-formed `Snapshot`s with the same `Snapshot.preimage` agree on
`catalogId`, `domain`, `manifestSeq`, `catalogRoot`, `recallRoot`, `manifestHash`,
and `signer`! -/
theorem Snapshot.preimage_injective {a b : Snapshot}
    (wa : a.wellFormed = true) (wb : b.wellFormed = true)
    (same : a.preimage = b.preimage) :
    a.catalogId = b.catalogId ∧ a.domain = b.domain ∧ a.manifestSeq = b.manifestSeq ∧
      a.catalogRoot = b.catalogRoot ∧ a.recallRoot = b.recallRoot ∧
      a.manifestHash = b.manifestHash ∧ a.signer = b.signer := by
  simp only [Snapshot.wellFormed, Bool.and_eq_true] at wa wb
  obtain ⟨_, enc⟩ :=
    Ident.zero_terminated_injective snapshotDomain_no_zero snapshotDomain_no_zero same
  have hVal := Cbor.encode_injective wa.1.1.1.1.1.1.1.1.1.1.1.1 wb.1.1.1.1.1.1.1.1.1.1.1.1 enc
  unfold Snapshot.value at hVal
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.uint.injEq,
    Cbor.Value.bytes.injEq] at hVal
  obtain ⟨hStore, hDom, hSeq, hCat, hRec, hMan, hSig, _⟩ := hVal
  have hDomEq : a.domain = b.domain := by
    have h := congrArg Format.Token.domainOf hDom
    rw [Format.Token.domain_roundtrip wa.1.1.1.1.1.1.1.1.1.1.2,
      Format.Token.domain_roundtrip wb.1.1.1.1.1.1.1.1.1.1.2] at h
    exact Option.some.inj h
  have hCatEq : a.catalogRoot = b.catalogRoot := by
    cases ha : a.catalogRoot; cases hb : b.catalogRoot
    rw [ha, hb] at hCat; exact congrArg Digest.mk hCat
  have hRecEq : a.recallRoot = b.recallRoot := by
    cases ha : a.recallRoot; cases hb : b.recallRoot
    rw [ha, hb] at hRec; exact congrArg Digest.mk hRec
  have hManEq : a.manifestHash = b.manifestHash := by
    cases ha : a.manifestHash; cases hb : b.manifestHash
    rw [ha, hb] at hMan; exact congrArg Digest.mk hMan
  exact ⟨hStore, hDomEq, hSeq, hCatEq, hRecEq, hManEq, hSig⟩

/-- Canonical digest of an authenticated `Snapshot` (includes `catalogId`,
`domain`, and full `manifestHash`). -/
def Snapshot.digest (snap : Snapshot) : Digest :=
  ⟨Blake3.hash256 snap.preimage⟩

/-- Short-TTL signed Timestamp refreshed by the maintenance daemon, binding
`(catalogId, domain, snapshotSeq, snapshotHash, issuedAt, expiresAt)`. -/
structure Timestamp where
  catalogId : Bytes
  domain : Domain
  snapshotSeq : Nat
  snapshotHash : Digest
  issuedAt : Nat
  expiresAt : Nat
  signer : Bytes
  signature : Bytes
  deriving DecidableEq, Repr

/-- Canonical CBOR value signed by the Timestamp authority key. -/
def Timestamp.value (ts : Timestamp) : Cbor.Value :=
  .array [
    .bytes ts.catalogId,
    Format.Token.domainValue ts.domain,
    .uint ts.snapshotSeq,
    .bytes ts.snapshotHash.bytes,
    .uint ts.issuedAt,
    .uint ts.expiresAt,
    .bytes ts.signer
  ]

/-- Canonical preimage signed by the Timestamp authority key (binds `catalogId`
and `domain`!). -/
def Timestamp.preimage (ts : Timestamp) : Bytes :=
  timestampDomain ++ 0x00 :: Cbor.encode ts.value

/-- Well-formedness of a `Timestamp`: enforces CBOR `< Cbor.limit` bounds on
`snapshotSeq`, `issuedAt`, `expiresAt` (closing the `2^64` wrap-around exploit!),
16B `catalogId`, valid domain, `0 < snapshotSeq < Format.Keys.seqLimit`, 32-byte
hash/signer, 64-byte signature, and `issuedAt ≤ expiresAt`. -/
def Timestamp.wellFormed (ts : Timestamp) : Bool :=
  ts.value.wellFormed &&
    (ts.catalogId.length == Wal.catalogIdBytes) &&
    Format.Token.domainValid ts.domain &&
    decide (0 < ts.snapshotSeq) &&
    decide (ts.snapshotSeq < Format.Keys.seqLimit) &&
    (ts.snapshotHash.bytes.length == 32) &&
    (ts.signer.length == 32) &&
    (ts.signature.length == 64) &&
    decide (ts.issuedAt ≤ ts.expiresAt)

/-- Two well-formed `Timestamp`s with the same `Timestamp.preimage` agree on
`catalogId`, `domain`, `snapshotSeq`, `snapshotHash`, `issuedAt`, `expiresAt`,
and `signer`! -/
theorem Timestamp.preimage_injective {a b : Timestamp}
    (wa : a.wellFormed = true) (wb : b.wellFormed = true)
    (same : a.preimage = b.preimage) :
    a.catalogId = b.catalogId ∧ a.domain = b.domain ∧ a.snapshotSeq = b.snapshotSeq ∧
      a.snapshotHash = b.snapshotHash ∧ a.issuedAt = b.issuedAt ∧
      a.expiresAt = b.expiresAt ∧ a.signer = b.signer := by
  simp only [Timestamp.wellFormed, Bool.and_eq_true] at wa wb
  obtain ⟨_, enc⟩ :=
    Ident.zero_terminated_injective timestampDomain_no_zero timestampDomain_no_zero same
  have hVal := Cbor.encode_injective wa.1.1.1.1.1.1.1.1 wb.1.1.1.1.1.1.1.1 enc
  unfold Timestamp.value at hVal
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.uint.injEq,
    Cbor.Value.bytes.injEq] at hVal
  obtain ⟨hStore, hDom, hSeq, hHash, hIss, hExp, hSig, _⟩ := hVal
  have hDomEq : a.domain = b.domain := by
    have h := congrArg Format.Token.domainOf hDom
    rw [Format.Token.domain_roundtrip wa.1.1.1.1.1.1.2,
      Format.Token.domain_roundtrip wb.1.1.1.1.1.1.2] at h
    exact Option.some.inj h
  have hHashEq : a.snapshotHash = b.snapshotHash := by
    cases ha : a.snapshotHash; cases hb : b.snapshotHash
    rw [ha, hb] at hHash; exact congrArg Digest.mk hHash
  exact ⟨hStore, hDomEq, hSeq, hHashEq, hIss, hExp, hSig⟩

/-- Reader freshness mode (combined with an orthogonal `localFloorSeq` enforced
in BOTH modes!):
* `strict maxAge`: fail-closed mode requiring a fresh signed `Timestamp`.
* `monotonic`: daemonless mode accepting an authenticated `Snapshot` without
  requiring a live `Timestamp`. -/
inductive FreshnessMode where
  | strict (maxAge : Nat)
  | monotonic
  deriving DecidableEq, Repr

/-- Evaluates whether `snap` (paired with optional `ts`) is:
1. well-formed (`snap.wellFormed`, closing CBOR `2^64` wrap-around!),
2. bound to `(expectedCatalogId, domain)` with exact `snap.recallRoot = snap.recalls.root`,
3. cryptographically authenticated under `snapshotKeys` (REQUIRED in BOTH
   `strict` and `monotonic` modes!),
4. at or above the orthogonal rollback floor `localFloorSeq ≤ snap.manifestSeq`
   (REQUIRED in BOTH `strict` and `monotonic` modes!), AND
5. under `.strict maxAge`, accompanied by a well-formed, valid, fresh,
   store- and domain-bound signed `Timestamp` matching `snap.digest` and
   `snap.manifestSeq`. -/
def checkFreshness (sigScheme : Format.Commit.Scheme)
    (snapshotKeys tsKeys : List Bytes) (expectedCatalogId : Bytes) (domain : Domain)
    (mode : FreshnessMode) (localFloorSeq now : Nat)
    (snap : Snapshot) (ts : Option Timestamp) : Bool :=
  snap.wellFormed &&
    decide (snap.catalogId = expectedCatalogId) &&
    decide (snap.domain = domain) &&
    (snap.recallRoot == snap.recalls.root) &&
    decide (snap.signer ∈ snapshotKeys) &&
    sigScheme.verify snap.signer snap.preimage snap.signature &&
    decide (localFloorSeq ≤ snap.manifestSeq) &&
    match mode with
    | .strict maxAge =>
      match ts with
      | none => false
      | some t =>
        t.wellFormed &&
          decide (t.catalogId = expectedCatalogId) &&
          decide (t.domain = domain) &&
          decide (t.signer ∈ tsKeys) &&
          (t.snapshotSeq == snap.manifestSeq) &&
          (t.snapshotHash == snap.digest) &&
          decide (t.issuedAt ≤ now) &&
          decide (now ≤ t.expiresAt) &&
          decide (now ≤ t.issuedAt + maxAge) &&
          sigScheme.verify t.signer t.preimage t.signature
    | .monotonic => true

/-- **Cross-Store Snapshot Replay Rejected:** A `Snapshot` signed for a foreign
store (`snap.catalogId ≠ expectedCatalogId`, e.g. from another store's bucket)
is ALWAYS rejected under BOTH `.strict` and `.monotonic` modes! -/
theorem cross_store_snapshot_rejected (sigScheme : Format.Commit.Scheme)
    (snapshotKeys tsKeys : List Bytes) (expectedCatalogId : Bytes) (domain : Domain)
    (mode : FreshnessMode) (floor now : Nat) (snap : Snapshot) (ts : Option Timestamp)
    (wrongStore : snap.catalogId ≠ expectedCatalogId) :
    checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain mode floor now snap ts = false := by
  simp [checkFreshness, decide_eq_false wrongStore]

/-- **Snapshot Authentication Required in ALL Modes (including `.monotonic`):**
An unauthenticated, malformed, or forged `Snapshot` is ALWAYS rejected even
under `.monotonic`! -/
theorem unauthenticated_snapshot_fails (sigScheme : Format.Commit.Scheme)
    (snapshotKeys tsKeys : List Bytes) (expectedCatalogId : Bytes) (domain : Domain)
    (mode : FreshnessMode) (floor now : Nat) (snap : Snapshot) (ts : Option Timestamp)
    (forged : snap.wellFormed = false ∨ snap.signer ∉ snapshotKeys ∨
      sigScheme.verify snap.signer snap.preimage snap.signature = false) :
    checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain mode floor now snap ts = false := by
  rcases forged with hWf | hKey | hSig
  · simp [checkFreshness, hWf]
  · simp [checkFreshness, hKey]
  · simp [checkFreshness, hSig]

/-- **Orthogonal Monotonic Rollback Protection in ALL Modes:**
Any snapshot with `snap.manifestSeq < floor` is rejected under BOTH `.strict`
and `.monotonic`! -/
theorem freshness_no_rollback (sigScheme : Format.Commit.Scheme)
    (snapshotKeys tsKeys : List Bytes) (expectedCatalogId : Bytes) (domain : Domain)
    (mode : FreshnessMode) (floor now : Nat) (snap : Snapshot) (ts : Option Timestamp)
    (rolledBack : snap.manifestSeq < floor) :
    checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain mode floor now snap ts = false := by
  have hF : decide (floor ≤ snap.manifestSeq) = false := by simp; omega
  simp [checkFreshness, hF]

/-- Under `.strict maxAge`, a missing Timestamp ALWAYS fails closed. -/
theorem strict_missing_timestamp_fails (sigScheme : Format.Commit.Scheme)
    (snapshotKeys tsKeys : List Bytes) (expectedCatalogId : Bytes) (domain : Domain)
    (maxAge floor now : Nat) (snap : Snapshot) :
    checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain (.strict maxAge) floor now snap none = false := by
  simp [checkFreshness]

/-- Under `.strict maxAge`, a malformed or stale Timestamp (`t.wellFormed = false`,
`expiresAt < now`, or `issuedAt + maxAge < now`) ALWAYS fails closed. -/
theorem strict_stale_timestamp_fails (sigScheme : Format.Commit.Scheme)
    (snapshotKeys tsKeys : List Bytes) (expectedCatalogId : Bytes) (domain : Domain)
    (maxAge floor now : Nat) (snap : Snapshot) (t : Timestamp)
    (stale : t.wellFormed = false ∨ t.expiresAt < now ∨ t.issuedAt + maxAge < now) :
    checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain (.strict maxAge) floor now snap (some t) = false := by
  rcases stale with hWf | hExp | hAge
  · simp [checkFreshness, hWf]
  · have h1 : decide (now ≤ t.expiresAt) = false := by simp; omega
    simp [checkFreshness, h1]
  · have h2 : decide (now ≤ t.issuedAt + maxAge) = false := by simp; omega
    simp [checkFreshness, h2]

/-- Under `.monotonic`, a well-formed store-bound authenticated atomic snapshot
at or above `floor` is accepted even when the maintenance daemon is offline
(`ts = none`). -/
theorem monotonic_authenticated_offline_ok (sigScheme : Format.Commit.Scheme)
    (snapshotKeys tsKeys : List Bytes) (expectedCatalogId : Bytes) (domain : Domain)
    (floor now : Nat) (snap : Snapshot)
    (hWf : snap.wellFormed = true)
    (hStore : snap.catalogId = expectedCatalogId)
    (hDom : snap.domain = domain)
    (hRoot : snap.recallRoot = snap.recalls.root)
    (hKey : snap.signer ∈ snapshotKeys)
    (hSig : sigScheme.verify snap.signer snap.preimage snap.signature = true)
    (hFloor : floor ≤ snap.manifestSeq) :
    checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain .monotonic floor now snap none = true := by
  simp [checkFreshness, hWf, hStore, hDom, hRoot, hKey, hSig, hFloor]

/-- **Reader `localFloorSeq` Blocks Cross-Epoch Sequence Rollback / Genesis Reset:**
Even if a compromised higher-epoch compactor attempts a cross-epoch `seq` reset
(e.g. writing `m` at `ep = 2, seq = 1` or `ep = 3, seq = 2` after a reader
already observed `localFloorSeq = 10`), ANY `Snapshot` bound to `m`
(`snap.manifestSeq = m.seq`) fails `checkFreshness` under EVERY `FreshnessMode`
(`.strict` and `.monotonic`)! -/
theorem snapshot_floor_blocks_cross_epoch_seq_rollback
    (sigScheme : Format.Commit.Scheme) (snapshotKeys tsKeys : List Bytes)
    (expectedCatalogId : Bytes) (domain : Domain) (mode : FreshnessMode)
    (localFloorSeq now : Nat) (m : Multimap.Manifest) (snap : Snapshot) (ts : Option Timestamp)
    (hBound : snap.manifestSeq = m.seq)
    (hRollback : m.seq < localFloorSeq) :
    checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain mode
      localFloorSeq now snap ts = false := by
  have hNotLe : ¬ (localFloorSeq ≤ snap.manifestSeq) := by omega
  simp [checkFreshness, hNotLe]

/-! ## Oracle-Free Persistent Recall Tombstones & Anti-Resurrection -/

/-- Complete observable drain status checked before pruning ANY recall tombstone:
covers listed compacted L1 variants, listed L0 WAL variants, and the trusted
object-store time parameters `(now, listLag, grace)` — with ZERO omniscient
writer oracles! -/
structure DrainState where
  /-- Variants still present in listed compacted L1 manifests. -/
  l1Variants : List Variant
  /-- Variants still present in listed L0 WAL segments. -/
  listedWalVariants : List Variant
  /-- Current trusted object-store server time. -/
  now : Nat
  /-- Object-store listing lag bound `listLag`. -/
  listLag : Nat
  /-- GC grace window `grace`. -/
  grace : Nat
  deriving DecidableEq, Repr

/-- Oracle-free tombstone GC predicate:
* `.contentDigest _` and `.unsignedPayload _`: **NEVER auto-pruned** (`false`),
  because any future writer could otherwise re-publish the recalled content.
* `.tokenId _ tokenExpiry`: prunable ONLY when:
  1. per-entry `r.recalledAt + drain.listLag + drain.grace ≤ drain.now`,
  2. `tokenExpiry + max drain.listLag drain.grace ≤ drain.now` (so no valid
     segment under the revoked token can remain un-listed or be newly written),
  3. ZERO matching variants remain in `drain.l1Variants`, AND
  4. ZERO matching variants remain in `drain.listedWalVariants`. -/
def mayPruneTombstone (r : RecallEntry) (drain : DrainState) : Bool :=
  match r.target with
  | .contentDigest _ | .unsignedPayload _ => false
  | .tokenId _ tokenExpiry =>
    decide (r.recalledAt + drain.listLag + drain.grace ≤ drain.now) &&
    decide (tokenExpiry + max drain.listLag drain.grace ≤ drain.now) &&
    (drain.l1Variants.all fun v => !r.matches v) &&
    (drain.listedWalVariants.all fun v => !r.matches v)

/-- Prunes only tombstones that have satisfied `mayPruneTombstone`. -/
def pruneRecalls (rs : RecallSet) (drain : DrainState) : RecallSet :=
  ⟨rs.entries.filter fun r => !mayPruneTombstone r drain⟩

/-- Content-digest and unsigned-payload recalls are NEVER auto-pruned. -/
theorem content_recall_never_pruned (r : RecallEntry) (drain : DrainState)
    (hContent : (∃ d, r.target = .contentDigest d) ∨ (∃ d, r.target = .unsignedPayload d)) :
    mayPruneTombstone r drain = false := by
  rcases hContent with ⟨d, h⟩ | ⟨d, h⟩ <;> simp [mayPruneTombstone, h]

/-- A token-revocation tombstone is NEVER pruned before both its own
`recalledAt + listLag + grace` horizon AND `tokenExpiry + max listLag grace`
have elapsed. -/
theorem token_recall_not_pruned_before_expiry_and_grace (r : RecallEntry) (drain : DrainState)
    {id : Digest} {tokenExpiry : Nat}
    (hTok : r.target = .tokenId id tokenExpiry)
    (tooEarly : drain.now < r.recalledAt + drain.listLag + drain.grace ∨
      drain.now < tokenExpiry + max drain.listLag drain.grace) :
    mayPruneTombstone r drain = false := by
  rcases tooEarly with h1 | h2
  · have hf : decide (r.recalledAt + drain.listLag + drain.grace ≤ drain.now) = false := by
      simp; omega
    simp [mayPruneTombstone, hTok, hf]
  · have hf : decide (tokenExpiry + max drain.listLag drain.grace ≤ drain.now) = false := by
      simp; omega
    simp [mayPruneTombstone, hTok, hf]

/-- Constructs a token-revocation `RecallEntry` whose `tokenExpiry` is derived
directly from the issuer-signed `Authz.RootBlock.expiry` (NEVER from an
attenuated `Caveat.before` timestamp), preventing premature tombstone pruning
and token resurrection by a compromised root holder. -/
def mkTokenRecall (hash : Hash) (authScheme : Authz.Scheme) (root : Authz.RootBlock)
    (reason : Bytes) (recalledAt : Nat) : RecallEntry :=
  ⟨.tokenId (hash .token (authScheme.encode (.root root))) root.expiry, reason, recalledAt⟩

/-- A token-revocation `RecallEntry` safely covers `root` iff `root` is
wire-well-formed (`Format.Token.Message.wellFormed (.root root)`), its target
`tokenId` equals `hash .token (authScheme.encode (.root root))` (binding the
revocation entry cryptographically to `root`, so no fake `dummyRoot` with
`expiry = 0` can stand in for a real token root), and its recorded
`tokenExpiry` is at least `root.expiry` (never an attenuated caveat bound). -/
def tokenRecallCoversRoot (hash : Hash) (authScheme : Authz.Scheme)
    (root : Authz.RootBlock) (r : RecallEntry) : Prop :=
  (Format.Token.Message.root root).wellFormed = true ∧
    ∀ id exp, r.target = .tokenId id exp →
      id = hash .token (authScheme.encode (.root root)) ∧ root.expiry ≤ exp

/-- Executable boolean check equivalent to `tokenRecallCoversRoot`. -/
def tokenRecallCoversRootBool (hash : Hash) (authScheme : Authz.Scheme)
    (root : Authz.RootBlock) (r : RecallEntry) : Bool :=
  (Format.Token.Message.root root).wellFormed &&
    match r.target with
    | .tokenId id exp =>
      (id == hash .token (authScheme.encode (.root root))) && decide (root.expiry ≤ exp)
    | _ => true

/-- `tokenRecallCoversRootBool = true` iff `tokenRecallCoversRoot` holds. -/
theorem tokenRecallCoversRootBool_iff (hash : Hash) (authScheme : Authz.Scheme)
    (root : Authz.RootBlock) (r : RecallEntry) :
    tokenRecallCoversRootBool hash authScheme root r = true ↔
      tokenRecallCoversRoot hash authScheme root r := by
  unfold tokenRecallCoversRootBool tokenRecallCoversRoot
  cases ht : r.target with
  | contentDigest _ => simp
  | unsignedPayload _ => simp
  | tokenId id exp =>
    simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq]
    constructor
    · rintro ⟨hwf, hid, hexp⟩
      refine ⟨hwf, fun id' exp' h => ?_⟩
      cases h
      exact ⟨hid, hexp⟩
    · rintro ⟨hwf, h⟩
      exact ⟨hwf, h id exp rfl⟩

/-- Any token revocation constructed via `mkTokenRecall` for a wire-well-formed
`root` satisfies `tokenRecallCoversRoot` and CANNOT be pruned before
`root.expiry + max listLag grace` (even if an attacker presents an attenuated
token carrying a shorter `Caveat.before` timestamp!). -/
theorem token_recall_bound_to_root_expiry (hash : Hash) (authScheme : Authz.Scheme)
    (root : Authz.RootBlock) (hRootWf : (Format.Token.Message.root root).wellFormed = true)
    (reason : Bytes) (recalledAt : Nat) (drain : DrainState)
    (beforeRootExpiry : drain.now < root.expiry + max drain.listLag drain.grace) :
    let r := mkTokenRecall hash authScheme root reason recalledAt
    tokenRecallCoversRoot hash authScheme root r ∧ mayPruneTombstone r drain = false := by
  refine ⟨⟨hRootWf, fun _ _ h => ?_⟩, ?_⟩
  · simp only [mkTokenRecall, RecallTarget.tokenId.injEq] at h
    exact ⟨h.1.symm, h.2 ▸ Nat.le_refl _⟩
  · exact token_recall_not_pruned_before_expiry_and_grace _ drain rfl (.inr beforeRootExpiry)

/-- **No Fake-Root Bypass for Token Recalls:**
Under a collision-free `hash` and the concrete CBOR token encoding
`Format.Token.scheme verify env`, if `realRoot` is wire-well-formed and `r`
targets `realRoot`'s `tokenId` with an attenuated expiry `exp < realRoot.expiry`,
then **no** `Authz.RootBlock` whatsoever (not even a forged `dummyRoot` with
`expiry = 0`) can satisfy `tokenRecallCoversRoot`. -/
theorem tokenRecallCoversRoot_no_fake_root {hash : Hash} (cf : CollisionFree hash)
    (verify : Authz.Key → Bytes → Authz.Signature → Bool) (env : Format.Token.Envelope)
    {realRoot : Authz.RootBlock} (hRealWf : (Format.Token.Message.root realRoot).wellFormed = true)
    {r : RecallEntry} {exp : Nat}
    (hTarget : r.target =
      .tokenId (hash .token ((Format.Token.scheme verify env).encode (.root realRoot))) exp)
    (hAtten : exp < realRoot.expiry) :
    ∀ fakeRoot : Authz.RootBlock,
      ¬ tokenRecallCoversRoot hash (Format.Token.scheme verify env) fakeRoot r := by
  intro fakeRoot ⟨hFakeWf, hCov⟩
  obtain ⟨hIdEq, hExpLe⟩ := hCov _ _ hTarget
  have hEncEq : (Format.Token.scheme verify env).encode (.root realRoot) =
      (Format.Token.scheme verify env).encode (.root fakeRoot) :=
    (cf _ _ _ _ hIdEq).2
  have hPreEq : Authz.Preimage.root realRoot = Authz.Preimage.root fakeRoot :=
    Format.Token.encode_injective verify env hRealWf hFakeWf hEncEq
  cases hPreEq
  omega

/-- **Anti-Resurrection Theorem (Across L1 + Listed WALs):**
As long as recall tombstones are pruned ONLY via `pruneRecalls`, ANY variant
`v` present in compacted L1 (`drain.l1Variants`) OR in listed L0 WALs
(`drain.listedWalVariants`) that was recalled in `rs` STILL evaluates to
`isRecalled (pruneRecalls rs drain) v = true` — neither L1 retention nor WAL
replay can EVER resurrect a recalled variant! -/
theorem anti_resurrection (rs : RecallSet) (drain : DrainState) {v : Variant}
    (present : v ∈ drain.l1Variants ∨ v ∈ drain.listedWalVariants)
    (wasRecalled : isRecalled rs v = true) :
    isRecalled (pruneRecalls rs drain) v = true := by
  simp only [isRecalled, List.any_eq_true] at wasRecalled ⊢
  obtain ⟨r, hrMem, hrMatch⟩ := wasRecalled
  have hNotPruned : mayPruneTombstone r drain = false := by
    unfold mayPruneTombstone
    cases r.target with
    | contentDigest _ => rfl
    | unsignedPayload _ => rfl
    | tokenId _ _ =>
      rcases present with hL1 | hWal
      · have hFalse : (drain.l1Variants.all fun w => !r.matches w) = false :=
          List.all_eq_false.mpr ⟨v, hL1, by simp [hrMatch]⟩
        simp [hFalse]
      · have hFalse : (drain.listedWalVariants.all fun w => !r.matches w) = false :=
          List.all_eq_false.mpr ⟨v, hWal, by simp [hrMatch]⟩
        simp [hFalse]
  exact ⟨r, List.mem_filter.mpr ⟨hrMem, by simp [hNotPruned]⟩, hrMatch⟩

/-! ## Concrete `Format.Layout` Wire Codecs for `RecallEntry`, `Snapshot`, & `Timestamp` -/

private theorem domainValue_of_domainOf_recall {v : Cbor.Value} {d : Domain}
    (h : Format.Token.domainOf v = some d) : Format.Token.domainValue d = v := by
  unfold Format.Token.domainOf at h
  split at h
  · cases h; rfl
  · split at h
    · cases h; rfl
    · cases h
  · cases h

private def recallTargetValue : RecallTarget → Cbor.Value
  | .contentDigest d => .array [.uint 0, .bytes d.bytes]
  | .unsignedPayload d => .array [.uint 1, .bytes d.bytes]
  | .tokenId d exp => .array [.uint 2, .bytes d.bytes, .uint exp]

private def readRecallTarget : Cbor.Value → Option RecallTarget
  | .array [.uint 0, digV] => (Format.readDigest digV).map .contentDigest
  | .array [.uint 1, digV] => (Format.readDigest digV).map .unsignedPayload
  | .array [.uint 2, digV, .uint exp] => (Format.readDigest digV).map fun d => .tokenId d exp
  | _ => none

private theorem readRecallTarget_exact {v : Cbor.Value} {t : RecallTarget}
    (h : readRecallTarget v = some t) : recallTargetValue t = v := by
  unfold readRecallTarget at h
  split at h
  · obtain ⟨d, hd, rfl⟩ := Option.map_eq_some_iff.mp h
    have hEq : Cbor.Value.bytes d.bytes = _ := Format.digestValue_of_readDigest hd
    simp only [recallTargetValue, hEq]
  · obtain ⟨d, hd, rfl⟩ := Option.map_eq_some_iff.mp h
    have hEq : Cbor.Value.bytes d.bytes = _ := Format.digestValue_of_readDigest hd
    simp only [recallTargetValue, hEq]
  · obtain ⟨d, hd, rfl⟩ := Option.map_eq_some_iff.mp h
    have hEq : Cbor.Value.bytes d.bytes = _ := Format.digestValue_of_readDigest hd
    simp only [recallTargetValue, hEq]
  · cases h

/-- Concrete canonical CBOR `Format.Layout` for `RecallEntry` matching
`recallEntryValue` byte-for-byte. -/
def recallEntryLayout : Format.Layout RecallEntry where
  toValue := recallEntryValue
  fromValue
    | .array [targetV, .bytes reason, .uint recAt] =>
      (readRecallTarget targetV).map fun target => ⟨target, reason, recAt⟩
    | _ => none

theorem recallEntryLayout_exact : recallEntryLayout.Exact := by
  intro v r h
  simp only [recallEntryLayout] at h ⊢
  split at h
  · rename_i targetV reason recAt
    obtain ⟨target, hT, rfl⟩ := Option.map_eq_some_iff.mp h
    have hTargetEq := readRecallTarget_exact hT
    change Cbor.Value.array [recallTargetValue target, .bytes reason, .uint recAt] = _
    rw [hTargetEq]
  · cases h

/-- Encodes a `RecallEntry` to canonical CBOR bytes. -/
def encodeRecallEntry (r : RecallEntry) : Bytes := recallEntryLayout.encode r

/-- Decodes a `RecallEntry` from canonical CBOR bytes. -/
def decodeRecallEntry (bs : Bytes) : Option RecallEntry := recallEntryLayout.decode bs

theorem decodeRecallEntry_eq_some_iff {bs : Bytes} {r : RecallEntry} :
    decodeRecallEntry bs = some r ↔ recallEntryLayout.Valid r ∧ encodeRecallEntry r = bs :=
  Format.Layout.decode_eq_some_iff recallEntryLayout_exact bs r

/-- Concrete canonical CBOR `Format.Layout` for a signed `Snapshot`
(carrying the full `recalls` list alongside its authenticated `recallRoot`
commitment and `manifestHash`). -/
def snapshotLayout : Format.Layout Snapshot where
  toValue s :=
    .array [
      .bytes s.catalogId,
      Format.Token.domainValue s.domain,
      .uint s.manifestSeq,
      .bytes s.catalogRoot.bytes,
      .array (s.recalls.entries.map recallEntryValue),
      .bytes s.recallRoot.bytes,
      .bytes s.manifestHash.bytes,
      .bytes s.signer,
      .bytes s.signature
    ]
  fromValue
    | .array [.bytes sid, domV, .uint seq, catV, .array recVs, recRootV, manHashV,
        .bytes signer, .bytes sig] =>
      if sid.length == Wal.catalogIdBytes && decide (0 < seq) && decide (seq < Format.Keys.seqLimit) then
        match Format.Token.domainOf domV, Format.readDigest catV,
            Format.traverse recallEntryLayout.fromValue recVs,
            Format.readDigest recRootV, Format.readDigest manHashV with
        | some dom, some cat, some recs, some recRoot, some manHash =>
          if (signer.length == 32) && (sig.length == 64) &&
              (recs == canonicalizeRecalls recs) && (recRoot == (RecallSet.mk recs).root) then
            some ⟨sid, dom, seq, cat, ⟨recs⟩, recRoot, manHash, signer, sig⟩
          else none
        | _, _, _, _, _ => none
      else none
    | _ => none

theorem snapshotLayout_exact : snapshotLayout.Exact := by
  intro v s h
  simp only [snapshotLayout] at h ⊢
  split at h
  · rename_i sid domV seq catV recVs recRootV manHashV signer sig
    split at h
    · split at h
      · rename_i dom cat recs recRoot manHash hDom hCat hRecs hRecRoot hManHash
        split at h
        · cases h
          have hDomEq := domainValue_of_domainOf_recall hDom
          have hCatEq : Cbor.Value.bytes cat.bytes = catV := Format.digestValue_of_readDigest hCat
          have hRecRootEq : Cbor.Value.bytes recRoot.bytes = recRootV :=
            Format.digestValue_of_readDigest hRecRoot
          have hManEq : Cbor.Value.bytes manHash.bytes = manHashV :=
            Format.digestValue_of_readDigest hManHash
          have hRecsEq : recs.map recallEntryValue = recVs :=
            Format.traverse_inv recallEntryLayout_exact hRecs
          simp only [hDomEq, hCatEq, hRecsEq, hRecRootEq, hManEq]
        · cases h
      · cases h
    · cases h
  · cases h

/-- Encodes a signed `Snapshot` to canonical CBOR bytes. -/
def encodeSnapshot (s : Snapshot) : Bytes := snapshotLayout.encode s

/-- Decodes a signed `Snapshot` from canonical CBOR bytes. -/
def decodeSnapshot (bs : Bytes) : Option Snapshot := snapshotLayout.decode bs

theorem decodeSnapshot_eq_some_iff {bs : Bytes} {s : Snapshot} :
    decodeSnapshot bs = some s ↔ snapshotLayout.Valid s ∧ encodeSnapshot s = bs :=
  Format.Layout.decode_eq_some_iff snapshotLayout_exact bs s

/-- Concrete canonical CBOR `Format.Layout` for a signed `Timestamp`
(`[Timestamp.value, signature]`, enforcing 16B `catalogId` and `issuedAt ≤ expiresAt`). -/
def timestampLayout : Format.Layout Timestamp where
  toValue ts := .array [ts.value, .bytes ts.signature]
  fromValue
    | .array [.array [.bytes sid, domV, .uint seq, hashV, .uint iss, .uint exp, .bytes signer],
        .bytes sig] =>
      if sid.length == Wal.catalogIdBytes && decide (0 < seq) && decide (seq < Format.Keys.seqLimit) then
        match Format.Token.domainOf domV, Format.readDigest hashV with
        | some dom, some sh =>
          if (signer.length == 32) && (sig.length == 64) && decide (iss ≤ exp) then
            some ⟨sid, dom, seq, sh, iss, exp, signer, sig⟩
          else none
        | _, _ => none
      else none
    | _ => none

theorem timestampLayout_exact : timestampLayout.Exact := by
  intro v ts h
  simp only [timestampLayout] at h ⊢
  split at h
  · rename_i sid domV seq hashV iss exp signer sig
    split at h
    · split at h
      · rename_i dom sh hDom hSh
        split at h
        · cases h
          have hDomEq := domainValue_of_domainOf_recall hDom
          have hShEq : Cbor.Value.bytes sh.bytes = hashV := Format.digestValue_of_readDigest hSh
          simp only [Timestamp.value, hDomEq, hShEq]
        · cases h
      · cases h
    · cases h
  · cases h

/-- Encodes a signed `Timestamp` to canonical CBOR bytes. -/
def encodeTimestamp (ts : Timestamp) : Bytes := timestampLayout.encode ts

/-- Decodes a signed `Timestamp` from canonical CBOR bytes. -/
def decodeTimestamp (bs : Bytes) : Option Timestamp := timestampLayout.decode bs

theorem decodeTimestamp_eq_some_iff {bs : Bytes} {ts : Timestamp} :
    decodeTimestamp bs = some ts ↔ timestampLayout.Valid ts ∧ encodeTimestamp ts = bs :=
  Format.Layout.decode_eq_some_iff timestampLayout_exact bs ts

end Terrane.Provenance
