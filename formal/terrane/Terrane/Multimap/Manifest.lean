import Terrane.Multimap.Core
import Terrane.Wal.Overlay
import Terrane.Format.KeyListing

/-!
# Immutable L1 Manifests, External Content-Addressed Hotcache, and Optional Compaction

Compacted L1 state is published as immutable, sequentially numbered manifests:

```text
<domain>/manifests/<epoch20>-<seq20>.manifest         immutable L1 manifest (create-if-absent)
<domain>/manifests/_latest                            best-effort hint pointer (never required)
<domain>/catalog/hotcache/<digest64>.cbor             bundled Hotcache metadata + Bloom
<domain>/catalog/shards/<nodeId64>.cbor               external multimap shard
<domain>/catalog/pack-dir/<nodeId64>.cbor             consolidated pack-directory node
<domain>/provenance/snapshots/<epoch20>-<seq20>.cbor  signed Snapshot
<domain>/provenance/timestamp.cbor                    signed Timestamp role
<domain>/provenance/endorsements/<target64>/<id64>.cbor  signed Endorsement
<domain>/leases/compact                               per-domain compaction lease (store_now)
```

## Design guarantees

1. **Canonical `manifestHash` & zombie-safe `resolveLatestManifest`.**
   `manifestHash` commits canonically (with CBOR `< Cbor.limit` well-formedness)
   to EVERY field of `Manifest`: `(domain, seq, treeRoot, packDirRoot,
   watermarks, recallRoot, compactorEpoch, createdAt)`, so `Provenance.Snapshot`
   authenticates the entire manifest (including `watermarks` and `packDirRoot`).
   `resolveLatestManifest` filters to `domain` + `wellFormed` + `isTrusted`,
   sorts ascending by `seq`, and folds `acceptManifest`, skipping any zombie
   compactor with regressed `compactorEpoch` or regressed watermarks!
2. **External content-addressed Hotcache (zero inline multimap copy!).**
   `Hotcache` stores ONLY compact `ZoneShardMeta` (`minKey, maxKey, nodeId`) and
   a concrete bitset Bloom filter — NEVER inline record payloads. `hotcacheLookup`
   guards `hc.root == manifest.treeRoot`, `0 < hc.bloomBits`, and
   `hc.bloom.length == hc.bloomBits`, fetches matching shards from an external
   `fetchShard : Digest → Option (List Record)` store, verifies
   `shardDigest rs == z.nodeId` (failing closed `none` on missing or tampered
   shards), and proves `hotcache_lookup_equiv` against `fullTreeLookup`.
3. **Server-time compaction lease (`leases/compact`, matching `Format.Records.Lease`).**
   Enforces 16-byte `store` UUID, `validUtf8 holder`, `0 < margin`, `margin < term`,
   and `< Cbor.limit` bounds.
4. **Bootstrappable, non-deleting `CompactorOp`.** Includes `createLease` and
   `createLatestHint` for fresh stores while NEVER emitting `Request.delete`
   (`compactor_never_deletes`).
5. **WAL-to-L1 bridge & `KeyCompatible` proof.** `recordOfAttributed_keyCompatible`
   proves that under BLAKE3 collision freedom, any two records produced by
   `recordOfAttributed` sharing the same `RecordKey` agree on all immutable
   payload fields (`EntryValue.Compatible`), discharging `merge_comm`!
-/

namespace Terrane.Multimap

open Terrane.Domains (Domain)
open Terrane.Format.Keys
open Terrane.Ident (ascii)

/-- Whether a manifest's `(writerId, Watermark)` list is strictly sorted by
`writerId` (ensuring at most one watermark per writer). -/
def watermarksSorted : List (Bytes × Wal.Watermark) → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => decide (a.1 < b.1) && watermarksSorted (b :: rest)

/-- One immutable numbered L1 manifest (`manifests/<epoch20>-<seq20>.manifest`). -/
structure Manifest where
  /-- 16-byte catalog identity from `STORE`, preventing cross-store manifest
  replay between distinct stores (DR `restore` preserves `catalogId` and
  rotates `uuid` to fence leases). -/
  catalogId : Bytes
  /-- Disclosure domain owning this manifest. -/
  domain : Domain
  /-- Strictly increasing L1 manifest sequence number (epoch). -/
  seq : Nat
  /-- Sequence number of the direct predecessor manifest in the authenticated
  chain (`0` iff `seq = 1`). -/
  prevSeq : Nat := 0
  /-- Cryptographic digest (`manifestHash`) of the direct predecessor manifest
  (`Wal.genesisHash` iff `seq = 1`). -/
  prevManifestHash : Digest := Wal.genesisHash
  /-- Prolly tree root digest of the compacted multimap (`multimapRoot`). -/
  treeRoot : Digest
  /-- Root digest of consolidated `pack-dir/`. -/
  packDirRoot : Digest
  /-- Sorted, unique per-writer compacted WAL watermarks `(writerId, watermark)`. -/
  watermarks : List (Bytes × Wal.Watermark)
  /-- Merkle root of the active Recall / Quarantine / Revocation set. -/
  recallRoot : Digest
  /-- Canonical BLAKE3 commitment to the bundled `Hotcache` (`hotcacheDigest`),
  preventing an untrusted bucket/MitM from serving a forged all-false Bloom
  filter! -/
  hotcacheHash : Digest := Wal.genesisHash
  /-- Monotonic epoch of the compactor that produced this manifest. -/
  compactorEpoch : Nat
  /-- Creation timestamp anchored strictly to object-store server time (`store_now`). -/
  createdAt : Nat
  deriving DecidableEq, Repr

/-- Domain separation tag for canonical L1 catalog manifest digests (strictly
distinct from `Ident.Kind.manifest`'s `"terrane-manifest-v1"`). -/
def manifestDomain : Bytes := ascii "terrane-catalog-manifest-v1"

/-- Canonical CBOR encoding of a `Manifest` committing to ALL fields including
`catalogId`, `prevSeq`, `prevManifestHash`, `watermarks`, `packDirRoot`,
`hotcacheHash`, `compactorEpoch`, and `createdAt`. -/
def manifestValue (m : Manifest) : Cbor.Value :=
  .array [
    .bytes m.catalogId,
    Format.Token.domainValue m.domain,
    .uint m.seq,
    .uint m.prevSeq,
    .bytes m.prevManifestHash.bytes,
    .bytes m.treeRoot.bytes,
    .bytes m.packDirRoot.bytes,
    .array (m.watermarks.map fun p => .array [.bytes p.1, .uint p.2.seq, .bytes p.2.walHash.bytes]),
    .bytes m.recallRoot.bytes,
    .bytes m.hotcacheHash.bytes,
    .uint m.compactorEpoch,
    .uint m.createdAt
  ]

/-- Well-formedness of one `(writerId, Watermark)` entry in an L1 manifest:
valid non-wildcard UTF-8 writer name, `seq < seqLimit`, 32-byte `walHash`, and
`seq = 0 → walHash = Wal.genesisHash` (forbidding poisoned `seq = 0` watermarks). -/
def watermarkWellFormed (p : Bytes × Wal.Watermark) : Bool :=
  Wal.validWriterName p.1 &&
    decide (p.2.seq < seqLimit) &&
    (p.2.walHash.bytes.length == 32) &&
    (!(p.2.seq == 0) || (p.2.walHash == Wal.genesisHash))

/-- Whether a manifest's `(seq, prevSeq, prevManifestHash)` chain-link fields
are well-formed: genesis (`seq = 1`) carries `(0, Wal.genesisHash)`, while
every successor (`1 < seq`) carries `0 < prevSeq < seq` and a 32-byte
`prevManifestHash`. -/
def manifestPrevLinkValid (seq prevSeq : Nat) (prevHash : Digest) : Bool :=
  if seq == 1 then
    (prevSeq == 0) && (prevHash == Wal.genesisHash)
  else
    decide (0 < prevSeq) && decide (prevSeq < seq) && (prevHash.bytes.length == 32)

/-- Canonical well-formedness check on `Manifest`: CBOR `< Cbor.limit` bounds on
all `Nat` fields, `0 < m.seq < seqLimit` (reserving `seq = 0` strictly as the
empty-store sentinel), `0 < m.compactorEpoch < seqLimit` (matching the 20-digit
epoch prefix in `<domain>/manifests/<epoch20>-<seq20>.manifest`), valid
`(prevSeq, prevManifestHash)` chain link, 16-byte `catalogId`, valid domain,
sorted unique watermarks (each passing `watermarkWellFormed`), and 32-byte digests. -/
def Manifest.wellFormed (m : Manifest) : Bool :=
  (manifestValue m).wellFormed &&
    (m.catalogId.length == Wal.catalogIdBytes) &&
    Format.Token.domainValid m.domain &&
    decide (0 < m.seq) &&
    decide (m.seq < seqLimit) &&
    decide (0 < m.compactorEpoch) &&
    decide (m.compactorEpoch < seqLimit) &&
    manifestPrevLinkValid m.seq m.prevSeq m.prevManifestHash &&
    watermarksSorted m.watermarks &&
    (m.treeRoot.bytes.length == 32) &&
    (m.packDirRoot.bytes.length == 32) &&
    (m.recallRoot.bytes.length == 32) &&
    (m.hotcacheHash.bytes.length == 32) &&
    (m.watermarks.all watermarkWellFormed)

/-- Domain-separated BLAKE3 digest of a `Manifest`. -/
def manifestHash (m : Manifest) : Digest :=
  ⟨Blake3.hash256 (manifestDomain ++ 0x00 :: Cbor.encode (manifestValue m))⟩

/-- Whether `m.packDirRoot` commits to the canonical Prolly `pack-dir` table `pd`
(`packDirTreeRoot pd`). -/
def Manifest.packDirMatches (m : Manifest) (pd : PackDir) : Bool :=
  m.packDirRoot == packDirTreeRoot pd

private theorem manifestWellFormed_prevSeq_lt {m : Manifest} (hWf : m.wellFormed = true) :
    m.prevSeq < m.seq := by
  simp only [Manifest.wellFormed, manifestPrevLinkValid, Bool.and_eq_true, decide_eq_true_eq,
    beq_iff_eq] at hWf
  have hPos : 0 < m.seq := hWf.1.1.1.1.1.1.1.1.1.1.2
  have hLink := hWf.1.1.1.1.1.1.2
  split at hLink
  · rename_i hSeq1
    simp only [Bool.and_eq_true, beq_iff_eq] at hLink
    omega
  · simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hLink
    exact hLink.1.2

private theorem watermarks_map_inj : ∀ {xs ys : List (Bytes × Wal.Watermark)},
    xs.map (fun p => Cbor.Value.array [.bytes p.1, .uint p.2.seq, .bytes p.2.walHash.bytes]) =
      ys.map (fun p => Cbor.Value.array [.bytes p.1, .uint p.2.seq, .bytes p.2.walHash.bytes]) →
    xs = ys
  | [], [], _ => rfl
  | _ :: _, [], h => by cases h
  | [], _ :: _, h => by cases h
  | (w₁, ⟨s₁, ⟨h₁⟩⟩) :: xs, (w₂, ⟨s₂, ⟨h₂⟩⟩) :: ys, h => by
    simp only [List.map_cons, List.cons.injEq, Cbor.Value.array.injEq, Cbor.Value.bytes.injEq,
      Cbor.Value.uint.injEq] at h
    obtain ⟨⟨rfl, rfl, rfl, _⟩, hRest⟩ := h
    rw [watermarks_map_inj hRest]

/-- Well-formed manifests determine every field injectively through `Cbor.encode
(manifestValue m)` (closing CBOR `2^64` wrap-around!). -/
theorem manifestValue_encode_injective {a b : Manifest}
    (wa : a.wellFormed = true) (wb : b.wellFormed = true)
    (same : Cbor.encode (manifestValue a) = Cbor.encode (manifestValue b)) : a = b := by
  simp only [Manifest.wellFormed, Bool.and_eq_true] at wa wb
  have hVal := Cbor.encode_injective wa.1.1.1.1.1.1.1.1.1.1.1.1.1 wb.1.1.1.1.1.1.1.1.1.1.1.1.1 same
  unfold manifestValue at hVal
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.uint.injEq,
    Cbor.Value.bytes.injEq] at hVal
  obtain ⟨hStore, hDom, hSeq, hPrevSeq, hPrevHash, hTree, hPack, hWm, hRec, hHc, hEp, hCr, _⟩ := hVal
  have hDomEq : a.domain = b.domain := by
    have h := congrArg Format.Token.domainOf hDom
    rw [Format.Token.domain_roundtrip wa.1.1.1.1.1.1.1.1.1.1.1.2,
      Format.Token.domain_roundtrip wb.1.1.1.1.1.1.1.1.1.1.1.2] at h
    exact Option.some.inj h
  have hWmEq : a.watermarks = b.watermarks := watermarks_map_inj hWm
  cases a with | mk sid₁ d₁ s₁ ps₁ ph₁ t₁ p₁ w₁ r₁ hc₁ e₁ c₁ =>
  cases b with | mk sid₂ d₂ s₂ ps₂ ph₂ t₂ p₂ w₂ r₂ hc₂ e₂ c₂ =>
  cases ph₁; cases ph₂; cases t₁; cases t₂; cases p₁; cases p₂; cases r₁; cases r₂; cases hc₁; cases hc₂
  simp only at hStore hDomEq hSeq hPrevSeq hPrevHash hTree hPack hWmEq hRec hHc hEp hCr
  subst hStore; subst hDomEq; subst hSeq; subst hPrevSeq; subst hPrevHash
  subst hTree; subst hPack; subst hWmEq; subst hRec; subst hHc; subst hEp; subst hCr
  rfl

/-- Renders `<domain>/manifests/<20-digit-epoch>-<20-digit-seq>.manifest`. -/
def manifestKey (domain : Domain) (epoch seq : Nat) : Bytes :=
  manifestsPrefix domain ++ seqText epoch ++ [0x2D] ++ seqText seq ++ manifestSuffix

/-- Renders best-effort hint `<domain>/manifests/_latest`. -/
def latestHintKey (domain : Domain) : Bytes :=
  manifestsPrefix domain ++ latestPart

/-- `manifestKey domain epoch seq` agrees with `(CatalogKey.manifest domain epoch seq).render`. -/
theorem manifestKey_eq_render (domain : Domain) (epoch seq : Nat) :
    manifestKey domain epoch seq = (CatalogKey.manifest domain epoch seq).render := by
  unfold manifestKey manifestsPrefix CatalogKey.render CatalogKey.parts CatalogKey.domain?
    CatalogKey.relParts
  cases domain <;> simp [domainParts, SlashPath.join, List.append_assoc]

/-- `(epoch, seq)`-keyed manifest keys sort lexicographically in `(epoch, seq)` order. -/
theorem manifestKey_order {domain : Domain} {e₁ e₂ s₁ s₂ : Nat}
    (he₁ : e₁ < seqLimit) (he₂ : e₂ < seqLimit)
    (hs₁ : s₁ < seqLimit) (hs₂ : s₂ < seqLimit) :
    manifestKey domain e₁ s₁ < manifestKey domain e₂ s₂ ↔
      e₁ < e₂ ∨ (e₁ = e₂ ∧ s₁ < s₂) := by
  rw [manifestKey_eq_render, manifestKey_eq_render]
  exact CatalogKey.manifest_lex_order domain he₁ he₂ hs₁ hs₂

/-- Create-if-absent commit of `manifests/<epoch>-<seq>.manifest`. -/
def commitManifest (bucket : Store.Bucket Bytes Bytes) (domain : Domain) (epoch seq : Nat)
    (payload : Bytes) : Store.Answer Bytes × Store.Bucket Bytes Bytes :=
  bucket.apply (.create (manifestKey domain epoch seq) payload)

/-- Once `manifests/<epoch>-<seq>.manifest` is created, no concurrent compactor can
overwrite it. -/
theorem manifest_create_once {bucket : Store.Bucket Bytes Bytes} {domain : Domain}
    {epoch seq : Nat} {existing : Store.Entry Bytes}
    (taken : bucket.entries (manifestKey domain epoch seq) = some existing)
    (payload : Bytes) :
    commitManifest bucket domain epoch seq payload = (.taken, bucket) :=
  Store.create_once payload taken

/-- Looks up a writer's compacted watermark inside a manifest (defaulting to
`Watermark.empty` when the writer has never been compacted). -/
def Manifest.watermarkOf (m : Manifest) (writer : Bytes) : Wal.Watermark :=
  match m.watermarks.find? fun p => p.1 == writer with
  | some (_, wm) => wm
  | none => Wal.Watermark.empty

/-- Zombie-compactor / chain-link / regression guard: a candidate successor
manifest `cand` is accepted over `prev` ONLY when:
1. `cand.wellFormed = true` (including `watermarksSorted` and `manifestPrevLinkValid`),
2. `cand.catalogId = prev.catalogId` and `cand.domain = prev.domain`,
3. `prev.seq < cand.seq`,
4. `cand.prevSeq = prev.seq` and `cand.prevManifestHash = manifestHash prev`
   (cryptographic chain linkage to the exact direct predecessor),
5. `prev.compactorEpoch ≤ cand.compactorEpoch`, and
6. every writer watermark in `prev` strictly advances in `cand` OR stays at the
   same `seq` with the EXACT same `walHash` (forbidding silent `walHash` flips!). -/
def acceptManifest (prev : Option Manifest) (cand : Manifest) : Bool :=
  cand.wellFormed &&
    match prev with
    | none => true
    | some p =>
      decide (cand.catalogId = p.catalogId) &&
        decide (cand.domain = p.domain) &&
        decide (p.seq < cand.seq) &&
        (cand.prevSeq == p.seq) &&
        (cand.prevManifestHash == manifestHash p) &&
        decide (p.compactorEpoch ≤ cand.compactorEpoch) &&
        (p.watermarks.all fun pair =>
          let cwm := cand.watermarkOf pair.1
          decide (pair.2.seq < cwm.seq) ||
            (decide (pair.2.seq = cwm.seq) && (pair.2.walHash == cwm.walHash)))

private def insertManifestBySeq (m : Manifest) : List Manifest → List Manifest
  | [] => [m]
  | hd :: tl =>
    if m.seq < hd.seq then m :: hd :: tl
    else if m.seq == hd.seq then hd :: tl
    else hd :: insertManifestBySeq m tl

private def sortManifestsBySeq : List Manifest → List Manifest
  | [] => []
  | hd :: tl => insertManifestBySeq hd (sortManifestsBySeq tl)

/-- Highest `compactorEpoch` observed across a list of trusted manifests (`0` if empty). -/
def maxCompactorEpoch (ms : List Manifest) : Nat :=
  ms.foldl (fun acc m => max acc m.compactorEpoch) 0

/-- Returns `true` iff `ms` contains two distinct manifests sharing the exact
same sequence number (`a.seq = b.seq ∧ a ≠ b`), indicating compactor
equivocation (even across different `compactorEpoch`s!). -/
def hasSeqEquivocation (ms : List Manifest) : Bool :=
  ms.any fun a => ms.any fun b => a.seq == b.seq && a != b

/-- Fail-closed fold of `acceptManifest` over a sequence-ordered list of
manifests: if ANY manifest violates `acceptManifest`, immediately returns `none`
rather than skipping a forked/regressed manifest and accepting a later one! -/
def foldAccept (prev : Option Manifest) : List Manifest → Option Manifest
  | [] => prev
  | m :: rest =>
    if acceptManifest prev m then foldAccept (some m) rest
    else none

private theorem mem_insertManifestBySeq {x m : Manifest} {xs : List Manifest}
    (h : x ∈ insertManifestBySeq m xs) : x = m ∨ x ∈ xs := by
  induction xs with
  | nil => simp [insertManifestBySeq] at h; exact .inl h
  | cons hd tl ih =>
    unfold insertManifestBySeq at h
    split at h
    · rcases List.mem_cons.mp h with rfl | h'
      · exact .inl rfl
      · exact .inr h'
    · split at h
      · exact .inr h
      · rcases List.mem_cons.mp h with rfl | h'
        · exact .inr List.mem_cons_self
        · rcases ih h' with rfl | h''
          · exact .inl rfl
          · exact .inr (List.mem_cons_of_mem _ h'')

private theorem mem_sortManifestsBySeq {x : Manifest} {xs : List Manifest}
    (h : x ∈ sortManifestsBySeq xs) : x ∈ xs := by
  induction xs with
  | nil => cases h
  | cons hd tl ih =>
    rcases mem_insertManifestBySeq h with rfl | h'
    · exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ (ih h')

private theorem filter_length_lt_of_mem_false {α : Type} {p : α → Bool} {xs : List α} {a : α}
    (hMem : a ∈ xs) (hFalse : p a = false) : (xs.filter p).length < xs.length := by
  induction xs with
  | nil => cases hMem
  | cons hd tl ih =>
    simp only [List.filter_cons, List.length_cons]
    rcases List.mem_cons.mp hMem with rfl | hTl
    · simp only [hFalse, Bool.false_eq_true, ↓reduceIte]
      have hLe := List.length_filter_le p tl
      omega
    · have hLt := ih hTl
      split
      · simp only [List.length_cons]; omega
      · omega

/-- Flat, non-recursive manifest resolution over `(compactorEpoch, seq)`-keyed
trusted manifests:
1. Finds the highest compactor epoch `maxEp := maxCompactorEpoch trusted` and
   filters `topRaw := trusted.filter (·.compactorEpoch == maxEp)`.
2. Fails closed (`none`) on ANY same-epoch equivocation (`hasSeqEquivocation topRaw`:
   two distinct trusted manifests at the same `(maxEp, seq)`). Lower-epoch
   manifests from superseded compactors NEVER trigger equivocation even if a
   delayed pre-handoff zombie lands on an active or GC-vacated `seq`!
3. Sorts `topRaw` ascending by `seq` (`firstTop :: restTop`).
4. Optionally looks up the exact hash-linked lower-epoch direct predecessor:
   `m.compactorEpoch < maxEp ∧ m.seq == firstTop.prevSeq ∧ manifestHash m == firstTop.prevManifestHash`.
   If present, `foldAccept (some pred) (firstTop :: restTop)` verifies full
   cross-epoch watermark and `walHash` monotonicity (`resolveLatestManifest_no_cross_epoch_rollback`).
   If absent (e.g., already GC'd), folds from `none` without letting delayed
   lower-epoch zombies at ANY `seq` brick resolution (`resolveLatest_ignores_lower_epoch_zombie_any_seq`).

**Authoritative cross-epoch rollback defense:** Bucket listing alone cannot
distinguish a delayed lower-epoch zombie from a rolled-back higher-epoch head
after GC trims older manifests. Cross-epoch `seq` rollback defense is enforced
authoritatively at the client/authority layer by `Provenance.checkFreshness` +
`localFloorSeq` (`Provenance.snapshot_floor_blocks_cross_epoch_seq_rollback`)
and Snapshot-authority monotonic `manifestSeq` signing. -/
def resolveFromTrusted (trusted : List Manifest) : Option Manifest :=
  if trusted.isEmpty then none
  else
    let maxEp := maxCompactorEpoch trusted
    let topRaw := trusted.filter fun m => m.compactorEpoch == maxEp
    if hasSeqEquivocation topRaw then none
    else
      match sortManifestsBySeq topRaw with
      | [] => none
      | firstTop :: restTop =>
        let linkedPred? := trusted.find? fun m =>
          decide (m.compactorEpoch < maxEp) &&
          (m.seq == firstTop.prevSeq) &&
          (manifestHash m == firstTop.prevManifestHash)
        foldAccept linkedPred? (firstTop :: restTop)

/-- Zombie-safe, catalog-bound, chain-linked, equivocation-failing-closed
manifest resolution:
1. Combines `_latest` hint with `LIST manifests/`, filtering strictly to
   `expectedCatalogId`, `domain`, `wellFormed`, and caller-supplied authentication
   `isTrusted`.
2. Delegates to `resolveFromTrusted`: selects the highest `compactorEpoch`,
   fails closed on any same-epoch `seq` equivocation or same-epoch fork,
   verifies exact hash-linked cross-epoch predecessors when present, and
   cleanly ignores delayed lower-epoch zombies at ANY `seq`. -/
def resolveLatestManifest (expectedCatalogId : Bytes) (domain : Domain) (isTrusted : Manifest → Bool)
    (latestHint : Option Manifest) (listed : List Manifest) : Option Manifest :=
  let all := match latestHint with | some h => h :: listed | none => listed
  let trusted := all.filter fun m =>
    decide (m.catalogId = expectedCatalogId) && decide (m.domain = domain) && m.wellFormed && isTrusted m
  resolveFromTrusted trusted

/-- **Same-Epoch Equivocation Fails Closed:**
If two distinct valid trusted manifests for `(expectedCatalogId, domain)` exist
at the same `(compactorEpoch, seq)`, `resolveLatestManifest` ALWAYS returns `none`! -/
theorem resolveLatest_rejects_same_epoch_equivocation {expectedCatalogId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {m₁ m₂ : Manifest}
    (h1Store : m₁.catalogId = expectedCatalogId) (h1Dom : m₁.domain = domain)
    (h1Wf : m₁.wellFormed = true) (h1Trust : isTrusted m₁ = true)
    (h2Store : m₂.catalogId = expectedCatalogId) (h2Dom : m₂.domain = domain)
    (h2Wf : m₂.wellFormed = true) (h2Trust : isTrusted m₂ = true)
    (hSameEp : m₁.compactorEpoch = m₂.compactorEpoch)
    (hSameSeq : m₁.seq = m₂.seq) (hDiff : m₁ ≠ m₂) :
    resolveLatestManifest expectedCatalogId domain isTrusted (some m₁) [m₂] = none := by
  have hNe : (m₁ != m₂) = true := bne_iff_ne.mpr hDiff
  have hMax : maxCompactorEpoch [m₁, m₂] = m₁.compactorEpoch := by
    simp [maxCompactorEpoch, ← hSameEp]
  simp [resolveLatestManifest, resolveFromTrusted, h1Store, h1Dom, h1Wf, h1Trust,
    h2Store, h2Dom, h2Wf, h2Trust, hMax, ← hSameEp, hasSeqEquivocation, hSameSeq, hNe]

/-- **Delayed Lower-Epoch Zombie Ignored at ANY `seq`:**
Once `handoff` and `live` establish `handoff.compactorEpoch = live.compactorEpoch`
with `handoff.seq < live.seq` and `acceptManifest (some handoff) live = true`, a
delayed stale-epoch zombie manifest `zombie` (`zombie.compactorEpoch < handoff.compactorEpoch`)
at **ANY** `zombie.seq` — GC-vacated (`< handoff.seq`), colliding (`= handoff.seq`
or `= live.seq`), sandwiched (`handoff.seq < zombie.seq < live.seq`), or ahead
(`> live.seq`) — NEVER bricks resolution as long as it is not `handoff`'s exact
hash-linked predecessor: `resolveLatestManifest` ALWAYS returns `some live`! -/
theorem resolveLatest_ignores_lower_epoch_zombie_any_seq {expectedCatalogId : Bytes}
    {domain : Domain} {isTrusted : Manifest → Bool} {handoff zombie live : Manifest}
    (hhStore : handoff.catalogId = expectedCatalogId) (hhDom : handoff.domain = domain)
    (hhWf : handoff.wellFormed = true) (hhTrust : isTrusted handoff = true)
    (hzStore : zombie.catalogId = expectedCatalogId) (hzDom : zombie.domain = domain)
    (hzWf : zombie.wellFormed = true) (hzTrust : isTrusted zombie = true)
    (hlStore : live.catalogId = expectedCatalogId) (hlDom : live.domain = domain)
    (hlWf : live.wellFormed = true) (hlTrust : isTrusted live = true)
    (hSameEp : handoff.compactorEpoch = live.compactorEpoch)
    (hZombieEpoch : zombie.compactorEpoch < handoff.compactorEpoch)
    (hSeqHL : handoff.seq < live.seq)
    (hNotLinkedPred : zombie.seq ≠ handoff.prevSeq ∨ manifestHash zombie ≠ handoff.prevManifestHash)
    (hAccept : acceptManifest (some handoff) live = true) :
    resolveLatestManifest expectedCatalogId domain isTrusted (some handoff) [zombie, live] =
      some live := by
  have hMax1 : max handoff.compactorEpoch zombie.compactorEpoch = handoff.compactorEpoch := by omega
  have hMax2 : max handoff.compactorEpoch live.compactorEpoch = handoff.compactorEpoch := by omega
  have hZNe : (zombie.compactorEpoch == handoff.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hS13 : (handoff.seq == live.seq) = false := beq_false_of_ne (by omega)
  have hS31 : (live.seq == handoff.seq) = false := beq_false_of_ne (by omega)
  have hInit : acceptManifest none handoff = true := by simp [acceptManifest, hhWf]
  have hTop : sortManifestsBySeq [handoff, live] = [handoff, live] := by
    simp [sortManifestsBySeq, insertManifestBySeq, hSeqHL]
  have hTrusted : ([handoff, zombie, live].filter fun m =>
      decide (m.catalogId = expectedCatalogId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [handoff, zombie, live] := by
    simp [hhStore, hhDom, hhWf, hhTrust, hzStore, hzDom, hzWf, hzTrust, hlStore, hlDom, hlWf, hlTrust]
  have hMaxEp : maxCompactorEpoch [handoff, zombie, live] = handoff.compactorEpoch := by
    simp [maxCompactorEpoch, hMax1, hMax2]
  have hZNotPred : (decide (zombie.compactorEpoch < handoff.compactorEpoch) &&
      (zombie.seq == handoff.prevSeq) &&
      (manifestHash zombie == handoff.prevManifestHash)) = false := by
    rcases hNotLinkedPred with hSeqNe | hHashNe
    · simp [beq_false_of_ne hSeqNe]
    · simp [beq_false_of_ne hHashNe]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted]
  unfold resolveFromTrusted
  simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, hMaxEp, List.filter_cons,
    List.filter_nil, beq_self_eq_true, bne_self_eq_false, Bool.and_false, hZNe, ← hSameEp,
    hasSeqEquivocation, hS13, hS31, List.any_cons, List.any_nil, Bool.false_and, Bool.or_false,
    hTop, List.find?_cons, List.find?_nil, Nat.lt_irrefl, decide_false, hZNotPred,
    foldAccept, hInit, hAccept]

/-- **Post-Handoff Sandwiched Zombie Ignored:** Corollary of
`resolveLatest_ignores_lower_epoch_zombie_any_seq` for `handoff.seq < zombie.seq < live.seq`. -/
theorem resolveLatest_ignores_lower_seq_zombie {expectedCatalogId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {handoff zombie live : Manifest}
    (hhStore : handoff.catalogId = expectedCatalogId) (hhDom : handoff.domain = domain)
    (hhWf : handoff.wellFormed = true) (hhTrust : isTrusted handoff = true)
    (hzStore : zombie.catalogId = expectedCatalogId) (hzDom : zombie.domain = domain)
    (hzWf : zombie.wellFormed = true) (hzTrust : isTrusted zombie = true)
    (hlStore : live.catalogId = expectedCatalogId) (hlDom : live.domain = domain)
    (hlWf : live.wellFormed = true) (hlTrust : isTrusted live = true)
    (hSameEp : handoff.compactorEpoch = live.compactorEpoch)
    (hZombieEpoch : zombie.compactorEpoch < handoff.compactorEpoch)
    (hSeq1 : handoff.seq < zombie.seq) (hSeq2 : zombie.seq < live.seq)
    (hAccept : acceptManifest (some handoff) live = true) :
    resolveLatestManifest expectedCatalogId domain isTrusted (some handoff) [zombie, live] =
      some live := by
  have hPrevLt := manifestWellFormed_prevSeq_lt hhWf
  exact resolveLatest_ignores_lower_epoch_zombie_any_seq hhStore hhDom hhWf hhTrust
    hzStore hzDom hzWf hzTrust hlStore hlDom hlWf hlTrust hSameEp hZombieEpoch (by omega)
    (.inl (by omega)) hAccept

/-- **Higher-`seq` Zombie Compactor Rejection:** If an authentic manifest `curr`
is followed by a zombie manifest `zombie` at higher `seq` whose
`compactorEpoch < curr.compactorEpoch`, `resolveLatestManifest` skips `zombie`
and returns `some curr`! -/
theorem resolveLatest_rejects_zombie {expectedCatalogId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {curr zombie : Manifest}
    (hcStore : curr.catalogId = expectedCatalogId) (hcDom : curr.domain = domain)
    (hcWf : curr.wellFormed = true) (hcTrust : isTrusted curr = true)
    (hzStore : zombie.catalogId = expectedCatalogId) (hzDom : zombie.domain = domain)
    (hzWf : zombie.wellFormed = true) (hzTrust : isTrusted zombie = true)
    (hSeqLt : curr.seq < zombie.seq)
    (hZombieEpoch : zombie.compactorEpoch < curr.compactorEpoch) :
    resolveLatestManifest expectedCatalogId domain isTrusted (some curr) [zombie] = some curr := by
  have hMax : max curr.compactorEpoch zombie.compactorEpoch = curr.compactorEpoch := by omega
  have hNe : (zombie.compactorEpoch == curr.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hPrevLt := manifestWellFormed_prevSeq_lt hcWf
  have hNotPrev : (zombie.seq == curr.prevSeq) = false := beq_false_of_ne (by omega)
  have hInit : acceptManifest none curr = true := by simp [acceptManifest, hcWf]
  have hTrusted : ([curr, zombie].filter fun m =>
      decide (m.catalogId = expectedCatalogId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [curr, zombie] := by
    simp [hcStore, hcDom, hcWf, hcTrust, hzStore, hzDom, hzWf, hzTrust]
  have hMaxEp : maxCompactorEpoch [curr, zombie] = curr.compactorEpoch := by
    simp [maxCompactorEpoch, hMax]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted]
  unfold resolveFromTrusted
  simp [hMaxEp, hNe, hasSeqEquivocation, sortManifestsBySeq, insertManifestBySeq, hNotPrev,
    foldAccept, hInit]

/-- **Cross-Epoch Watermark / `walHash` Rollback Rejected:**
If earlier-epoch manifest `prev` (`prev.compactorEpoch < next.compactorEpoch`,
`next.prevSeq = prev.seq`, `next.prevManifestHash = manifestHash prev`) is
followed by a new-epoch manifest `next` that violates `acceptManifest (some prev) next`
(e.g., regresses a writer's watermark `seq` or flips `walHash` at equal `seq`),
`resolveLatestManifest` fails closed (`none`)! -/
theorem resolveLatestManifest_no_cross_epoch_rollback {expectedCatalogId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {prev next : Manifest}
    (hpStore : prev.catalogId = expectedCatalogId) (hpDom : prev.domain = domain)
    (hpWf : prev.wellFormed = true) (hpTrust : isTrusted prev = true)
    (hnStore : next.catalogId = expectedCatalogId) (hnDom : next.domain = domain)
    (hnWf : next.wellFormed = true) (hnTrust : isTrusted next = true)
    (hEpLt : prev.compactorEpoch < next.compactorEpoch)
    (hPrevLink : next.prevSeq = prev.seq)
    (hPrevHash : next.prevManifestHash = manifestHash prev)
    (hReject : acceptManifest (some prev) next = false) :
    resolveLatestManifest expectedCatalogId domain isTrusted none [prev, next] = none := by
  have hMax : max prev.compactorEpoch next.compactorEpoch = next.compactorEpoch := by omega
  have hEpNe : (prev.compactorEpoch == next.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hTrusted : ([prev, next].filter fun m =>
      decide (m.catalogId = expectedCatalogId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [prev, next] := by
    simp [hpStore, hpDom, hpWf, hpTrust, hnStore, hnDom, hnWf, hnTrust]
  have hMaxEp : maxCompactorEpoch [prev, next] = next.compactorEpoch := by
    simp [maxCompactorEpoch, hMax]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted]
  unfold resolveFromTrusted
  simp [hMaxEp, hEpNe, hEpLt, hPrevLink, hPrevHash, hasSeqEquivocation, sortManifestsBySeq,
    insertManifestBySeq, foldAccept, hReject]

/-- **Same-Epoch Fork Fails Closed (No Skipping Forked Manifests):**
If `m₁`, `m₂`, `m₃` are trusted manifests in the SAME `compactorEpoch` with
`m₁.seq < m₂.seq < m₃.seq` and `m₂` violates `acceptManifest (some m₁) m₂`
(e.g., regresses a watermark, flips `walHash`, or breaks `prevSeq`/`prevManifestHash`),
`resolveLatestManifest` returns `none` — it NEVER skips `m₂` to accept `m₃`! -/
theorem resolveLatestManifest_fails_closed_on_same_epoch_fork {expectedCatalogId : Bytes}
    {domain : Domain} {isTrusted : Manifest → Bool} {m₁ m₂ m₃ : Manifest}
    (h1Store : m₁.catalogId = expectedCatalogId) (h1Dom : m₁.domain = domain)
    (h1Wf : m₁.wellFormed = true) (h1Trust : isTrusted m₁ = true)
    (h2Store : m₂.catalogId = expectedCatalogId) (h2Dom : m₂.domain = domain)
    (h2Wf : m₂.wellFormed = true) (h2Trust : isTrusted m₂ = true)
    (h3Store : m₃.catalogId = expectedCatalogId) (h3Dom : m₃.domain = domain)
    (h3Wf : m₃.wellFormed = true) (h3Trust : isTrusted m₃ = true)
    (hEp12 : m₁.compactorEpoch = m₂.compactorEpoch)
    (hEp23 : m₂.compactorEpoch = m₃.compactorEpoch)
    (hSeq12 : m₁.seq < m₂.seq) (hSeq23 : m₂.seq < m₃.seq)
    (hFork : acceptManifest (some m₁) m₂ = false) :
    resolveLatestManifest expectedCatalogId domain isTrusted none [m₁, m₂, m₃] = none := by
  have hS12 : (m₁.seq == m₂.seq) = false := beq_false_of_ne (by omega)
  have hS21 : (m₂.seq == m₁.seq) = false := beq_false_of_ne (by omega)
  have hS13 : (m₁.seq == m₃.seq) = false := beq_false_of_ne (by omega)
  have hS31 : (m₃.seq == m₁.seq) = false := beq_false_of_ne (by omega)
  have hS23 : (m₂.seq == m₃.seq) = false := beq_false_of_ne (by omega)
  have hS32 : (m₃.seq == m₂.seq) = false := beq_false_of_ne (by omega)
  have hInit1 : acceptManifest none m₁ = true := by simp [acceptManifest, h1Wf]
  have hSorted : sortManifestsBySeq [m₁, m₂, m₃] = [m₁, m₂, m₃] := by
    simp [sortManifestsBySeq, insertManifestBySeq, hSeq12, hSeq23]
  have hTrusted : ([m₁, m₂, m₃].filter fun m =>
      decide (m.catalogId = expectedCatalogId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [m₁, m₂, m₃] := by
    simp [h1Store, h1Dom, h1Wf, h1Trust, h2Store, h2Dom, h2Wf, h2Trust, h3Store, h3Dom, h3Wf, h3Trust]
  have hMaxEp : maxCompactorEpoch [m₁, m₂, m₃] = m₁.compactorEpoch := by
    simp [maxCompactorEpoch, ← hEp23, ← hEp12]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted]
  unfold resolveFromTrusted
  simp [hMaxEp, ← hEp23, ← hEp12, hasSeqEquivocation, hS12, hS21, hS13, hS31, hS23, hS32,
    hSorted, foldAccept, hInit1, hFork]

/-- A stale `_latest` hint is superseded by a valid, trusted, chain-linked
successor manifest discovered via `LIST manifests/`. -/
theorem resolveLatest_beats_stale_hint {expectedCatalogId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {hint newer : Manifest}
    (hhStore : hint.catalogId = expectedCatalogId) (hhDom : hint.domain = domain)
    (hhWf : hint.wellFormed = true) (hhTrust : isTrusted hint = true)
    (hnStore : newer.catalogId = expectedCatalogId) (hnDom : newer.domain = domain)
    (hnWf : newer.wellFormed = true) (hnTrust : isTrusted newer = true)
    (hAccept : acceptManifest (some hint) newer = true) :
    resolveLatestManifest expectedCatalogId domain isTrusted (some hint) [newer] = some newer := by
  have hParts : hint.seq < newer.seq ∧ newer.prevSeq = hint.seq ∧
      newer.prevManifestHash = manifestHash hint ∧
      hint.compactorEpoch ≤ newer.compactorEpoch := by
    simp only [acceptManifest, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hAccept
    exact ⟨hAccept.2.1.1.1.1.2, hAccept.2.1.1.1.2, hAccept.2.1.1.2, hAccept.2.1.2⟩
  have hMax : max hint.compactorEpoch newer.compactorEpoch = newer.compactorEpoch := by omega
  have hInitH : acceptManifest none hint = true := by simp [acceptManifest, hhWf]
  have hSeqNe1 : (hint.seq == newer.seq) = false := beq_false_of_ne (by omega)
  have hSeqNe2 : (newer.seq == hint.seq) = false := beq_false_of_ne (by omega)
  have hTrusted : ([hint, newer].filter fun m =>
      decide (m.catalogId = expectedCatalogId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [hint, newer] := by
    simp [hhStore, hhDom, hhWf, hhTrust, hnStore, hnDom, hnWf, hnTrust]
  have hMaxEp : maxCompactorEpoch [hint, newer] = newer.compactorEpoch := by
    simp [maxCompactorEpoch, hMax]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted]
  unfold resolveFromTrusted
  by_cases hSameEp : hint.compactorEpoch = newer.compactorEpoch
  · simp [hMaxEp, hSameEp, hasSeqEquivocation, hSeqNe1, hSeqNe2, sortManifestsBySeq,
      insertManifestBySeq, hParts.1, foldAccept, hInitH, hAccept]
  · have hEpLt : hint.compactorEpoch < newer.compactorEpoch := by omega
    have hNe : (hint.compactorEpoch == newer.compactorEpoch) = false := beq_false_of_ne hSameEp
    simp [hMaxEp, hNe, hEpLt, hParts.2.1, hParts.2.2.1, hasSeqEquivocation, sortManifestsBySeq,
      insertManifestBySeq, foldAccept, hAccept]

/-- Cross-store manifest replay is rejected: manifests carrying a foreign
`catalogId ≠ expectedCatalogId` are filtered out before resolution. -/
theorem resolveLatest_rejects_foreign_store {expectedCatalogId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {m : Manifest}
    (wrongStore : m.catalogId ≠ expectedCatalogId) :
    resolveLatestManifest expectedCatalogId domain isTrusted (some m) [] = none := by
  simp [resolveLatestManifest, resolveFromTrusted, wrongStore]

/-! ## Concrete Bitset Bloom Filter & External Content-Addressed Hotcache -/

/-- Concrete Bloom bit position for hash function index `k` over `(ns, key)`,
mapped into `[0, numBits)`. -/
def bloomIndex (numBits k : Nat) (ns key : Bytes) : Nat :=
  let digest := Blake3.hash256 (UInt8.ofNat k :: compositeKey ns key)
  Cbor.fromBigEndian (digest.take 8) % numBits

/-- Sets bit `idx` in a concrete Boolean bitset. -/
def setBit (bits : List Bool) (idx : Nat) : List Bool :=
  bits.set idx true

/-- Tests bit `idx` in a concrete Boolean bitset. -/
def getBit (bits : List Bool) (idx : Nat) : Bool :=
  bits[idx]?.getD false

/-- Number of independent Bloom hash probes (`k = 2`). -/
def bloomProbes : Nat := 2

/-- Inserts one `(ns, key)` pair into a concrete bitset Bloom filter. -/
def bloomInsert (numBits : Nat) (bits : List Bool) (ns key : Bytes) : List Bool :=
  let b1 := setBit bits (bloomIndex numBits 0 ns key)
  setBit b1 (bloomIndex numBits 1 ns key)

/-- Tests whether `(ns, key)` passes all Bloom probes in `bits`. -/
def bloomTest (numBits : Nat) (bits : List Bool) (ns key : Bytes) : Bool :=
  getBit bits (bloomIndex numBits 0 ns key) && getBit bits (bloomIndex numBits 1 ns key)

/-- Builds a concrete bitset Bloom filter over all records in `m`. -/
def buildBloom (numBits : Nat) (m : Multimap) : List Bool :=
  m.foldl (fun bits r => bloomInsert numBits bits r.rkey.ns r.rkey.key)
    (List.replicate numBits false)

private theorem setBit_length (bits : List Bool) (idx : Nat) :
    (setBit bits idx).length = bits.length :=
  List.length_set

private theorem getBit_setBit_self {bits : List Bool} {idx : Nat} (hLt : idx < bits.length) :
    getBit (setBit bits idx) idx = true := by
  simp [getBit, setBit, hLt]

private theorem getBit_setBit_mono {bits : List Bool} {i j : Nat}
    (hSet : getBit bits i = true) : getBit (setBit bits j) i = true := by
  unfold getBit at hSet
  unfold getBit setBit
  by_cases hij : j = i
  · subst hij
    cases hGet : bits[j]? with
    | none => rw [hGet] at hSet; cases hSet
    | some _ =>
      have hLt : j < bits.length := by
        by_cases h : j < bits.length
        · exact h
        · rw [List.getElem?_eq_none (Nat.le_of_not_lt h)] at hGet; cases hGet
      simp [hLt]
  · rw [List.getElem?_set_ne hij]
    exact hSet

private theorem bloomInsert_length (numBits : Nat) (bits : List Bool) (ns key : Bytes) :
    (bloomInsert numBits bits ns key).length = bits.length := by
  simp [bloomInsert, setBit_length]

/-- `buildBloom` always produces a bitset of exact length `numBits`. -/
theorem buildBloom_length (numBits : Nat) (m : Multimap) :
    (buildBloom numBits m).length = numBits := by
  have hFold : ∀ (rs : List Record) (bits : List Bool),
      (rs.foldl (fun b r => bloomInsert numBits b r.rkey.ns r.rkey.key) bits).length = bits.length := by
    intro rs
    induction rs with
    | nil => intro _; rfl
    | cons x xs ih => intro bits; simp [List.foldl_cons, ih, bloomInsert_length]
  rw [buildBloom, hFold, List.length_replicate]

private theorem bloomInsert_mono {numBits : Nat} {bits : List Bool} {ns key : Bytes} {i : Nat}
    (hSet : getBit bits i = true) :
    getBit (bloomInsert numBits bits ns key) i = true :=
  getBit_setBit_mono (getBit_setBit_mono hSet)

private theorem bloomInsert_self {numBits : Nat} (pos : 0 < numBits) {bits : List Bool}
    (hLen : bits.length = numBits) (ns key : Bytes) :
    bloomTest numBits (bloomInsert numBits bits ns key) ns key = true := by
  have h0 : bloomIndex numBits 0 ns key < bits.length := by
    rw [hLen]; exact Nat.mod_lt _ pos
  have h1 : bloomIndex numBits 1 ns key < (setBit bits (bloomIndex numBits 0 ns key)).length := by
    rw [setBit_length, hLen]; exact Nat.mod_lt _ pos
  simp only [bloomTest, bloomInsert, Bool.and_eq_true]
  exact ⟨getBit_setBit_mono (getBit_setBit_self h0), getBit_setBit_self h1⟩

/-- **Concrete Zero-False-Negatives Theorem:** Every `(ns, key)` present in `m`
is guaranteed to pass `bloomTest numBits (buildBloom numBits m) ns key = true`
whenever `0 < numBits`. -/
theorem buildBloom_no_false_negatives {numBits : Nat} (pos : 0 < numBits) (m : Multimap)
    {r : Record} (mem : r ∈ m) :
    bloomTest numBits (buildBloom numBits m) r.rkey.ns r.rkey.key = true := by
  have foldMono : ∀ (rs : List Record) (bits : List Bool) (i : Nat),
      getBit bits i = true →
      getBit (rs.foldl (fun b x => bloomInsert numBits b x.rkey.ns x.rkey.key) bits) i = true := by
    intro rs
    induction rs with
    | nil => intro bits i h; exact h
    | cons x xs ih =>
      intro bits i h
      exact ih _ i (bloomInsert_mono h)
  have foldMem : ∀ (rs : List Record) (bits : List Bool),
      bits.length = numBits → r ∈ rs →
      bloomTest numBits (rs.foldl (fun b x => bloomInsert numBits b x.rkey.ns x.rkey.key) bits)
        r.rkey.ns r.rkey.key = true := by
    intro rs
    induction rs with
    | nil => intro _ _ h; cases h
    | cons x xs ih =>
      intro bits hLen hMem
      rcases List.mem_cons.mp hMem with rfl | hTl
      · have hSelf := bloomInsert_self pos hLen r.rkey.ns r.rkey.key
        simp only [bloomTest, Bool.and_eq_true] at hSelf ⊢
        exact ⟨foldMono xs _ _ hSelf.1, foldMono xs _ _ hSelf.2⟩
      · exact ih _ (by rw [bloomInsert_length, hLen]) hTl
  exact foldMem m (List.replicate numBits false) (List.length_replicate) mem

/-- Compact bundled Hotcache attached to an L1 manifest: stores top-level
separator pointers, `ZoneShardMeta` bounds/digests, and concrete Bloom bitset,
while actual shard records live in external content-addressed storage! -/
structure Hotcache where
  /-- Root digest; MUST equal `manifest.treeRoot` on lookup. -/
  root : Digest
  /-- Cached top-level separator pointers `(separatorKey, childNodeId)`. -/
  topLevels : List (Bytes × Digest)
  /-- Compact zone-map shard metadata (no inline records!). -/
  shards : List ZoneShardMeta
  /-- Bloom filter bit-width (`> 0`). -/
  bloomBits : Nat
  /-- Concrete Bloom filter bitset (length MUST equal `bloomBits`). -/
  bloom : List Bool
  deriving DecidableEq, Repr

/-- Packs up to 8 booleans LSB-first into one byte (`bit i` = `1 <<< i`). -/
private def packByteGo (i acc : Nat) : List Bool → UInt8
  | [] => UInt8.ofNat acc
  | b :: rest => packByteGo (i + 1) (if b then acc + (1 <<< i) else acc) rest

/-- Packs up to 8 booleans LSB-first into one byte. -/
def packByte (bits : List Bool) : UInt8 :=
  packByteGo 0 0 bits

/-- Packs a Bloom bitset LSB-first into minimal bytes (`ceil(bits.length / 8)`),
zero-padding any trailing high bits of the last byte. -/
def packBits : List Bool → Bytes
  | [] => []
  | b :: rest =>
    let bs := b :: rest
    if _h : bs.length ≤ 8 then [packByte bs]
    else packByte (bs.take 8) :: packBits (bs.drop 8)
termination_by bs => bs.length
  decreasing_by
    simp only [List.length_drop, List.length_cons]
    omega

/-- Unpacks `count` (`1 ≤ count ≤ 8`) LSB-first bits from one byte, rejecting
any non-zero high padding bits (`(byte.toNat >>> count) != 0`). -/
def unpackByte (count : Nat) (byte : UInt8) : Option (List Bool) :=
  if (byte.toNat >>> count) != 0 then none
  else some ((List.range count).map fun i => ((byte.toNat >>> i) &&& 1) == 1)

/-- Unpacks `numBits` LSB-first bits from a byte string, rejecting wrong byte
length OR non-zero trailing padding bits. -/
def unpackBits : Nat → Bytes → Option (List Bool)
  | 0, [] => some []
  | 0, _ :: _ => none
  | _ + 1, [] => none
  | n + 1, b :: rest =>
    if n + 1 ≤ 8 then
      if rest.isEmpty then unpackByte (n + 1) b else none
    else
      match unpackByte 8 b, unpackBits (n + 1 - 8) rest with
      | some chunk, some more => some (chunk ++ more)
      | _, _ => none

private theorem packByteGo_range (b : Nat) : ∀ (c i acc : Nat),
    packByteGo i acc ((List.range c).map fun j => ((b >>> (i + j)) &&& 1) == 1) =
      UInt8.ofNat (acc + (b / 2 ^ i % 2 ^ c) * 2 ^ i)
  | 0, i, acc => by
    simp only [List.range_zero, List.map_nil, packByteGo, Nat.pow_zero, Nat.mod_one,
      Nat.zero_mul, Nat.add_zero]
  | c + 1, i, acc => by
    rw [List.range_succ_eq_map, List.map_cons, List.map_map]
    simp only [packByteGo, Nat.add_zero, Function.comp_def]
    have hFun : (fun x => (b >>> (i + (x + 1)) &&& 1) == 1) =
        (fun x => (b >>> ((i + 1) + x) &&& 1) == 1) := by
      funext x
      have hIdx : i + (x + 1) = (i + 1) + x := by omega
      rw [hIdx]
    rw [hFun, packByteGo_range b c (i + 1)]
    congr 1
    have hBit : ((b >>> i) &&& 1) = (b / 2 ^ i) % 2 := by
      rw [Nat.shiftRight_eq_div_pow, Nat.and_one_is_mod]
    have hOneShift : 1 <<< i = 2 ^ i := by
      rw [Nat.shiftLeft_eq, Nat.one_mul]
    have hDivMod : (b / 2 ^ i) % 2 + (b / 2 ^ (i + 1) % 2 ^ c) * 2 = b / 2 ^ i % 2 ^ (c + 1) := by
      have h1 : 2 ^ (c + 1) = 2 * 2 ^ c := by rw [Nat.pow_succ, Nat.mul_comm]
      have h2 : 2 ^ (i + 1) = 2 ^ i * 2 := Nat.pow_succ _ _
      rw [h1, h2, ← Nat.div_div_eq_div_mul, Nat.mod_mul, Nat.mul_comm (2 : Nat)]
    have hStep : (b / 2 ^ (i + 1) % 2 ^ c) * 2 ^ (i + 1) =
        (b / 2 ^ (i + 1) % 2 ^ c * 2) * 2 ^ i := by
      rw [Nat.pow_succ, Nat.mul_comm (2 ^ i) 2, Nat.mul_assoc]
    simp only [hBit, hOneShift]
    have hModLt : b / 2 ^ i % 2 < 2 := Nat.mod_lt _ (by decide)
    by_cases h1 : (b / 2 ^ i) % 2 = 1
    · simp only [h1, beq_self_eq_true, ite_true]
      rw [hStep, ← hDivMod, h1, Nat.add_mul, Nat.one_mul]
      omega
    · have h0 : (b / 2 ^ i) % 2 = 0 := by omega
      simp only [h0, show (0 == 1) = false by rfl, Bool.false_eq_true, ite_false]
      rw [hStep, ← hDivMod, h0, Nat.zero_add]

private theorem packByte_unpackByte_exact {count : Nat} {byte : UInt8}
    (hPad : (byte.toNat >>> count) = 0) :
    packByte ((List.range count).map fun i => ((byte.toNat >>> i) &&& 1) == 1) = byte := by
  have hGo := packByteGo_range byte.toNat count 0 0
  simp only [Nat.zero_add, Nat.pow_zero, Nat.div_one, Nat.mul_one] at hGo
  have hDivZero : byte.toNat / 2 ^ count = 0 := by
    rw [← Nat.shiftRight_eq_div_pow]; exact hPad
  have hLtPow : byte.toNat < 2 ^ count :=
    Classical.byContradiction fun hGe => by
      have hPos : 0 < 2 ^ count := Nat.pow_pos (by decide)
      have : 1 ≤ byte.toNat / 2 ^ count := (Nat.le_div_iff_mul_le hPos).mpr (by omega)
      omega
  rw [Nat.mod_eq_of_lt hLtPow, UInt8.ofNat_toNat] at hGo
  exact hGo

private theorem packBits_unpackBits_exact :
    ∀ (numBits : Nat) (bs : Bytes) (bits : List Bool),
      unpackBits numBits bs = some bits → packBits bits = bs ∧ bits.length = numBits
  | 0, [], bits, h => by
    cases h; exact ⟨by simp [packBits], rfl⟩
  | 0, _ :: _, _, h => by cases h
  | _ + 1, [], _, h => by cases h
  | n + 1, b :: rest, bits, h => by
    unfold unpackBits at h
    split at h
    · rename_i hLe8
      split at h
      · rename_i hEmpty
        have hRestNil : rest = [] := List.isEmpty_iff.mp hEmpty
        subst hRestNil
        unfold unpackByte at h
        split at h
        · cases h
        · rename_i hPadZero
          cases h
          have hPad : (b.toNat >>> (n + 1)) = 0 := by
            simpa [bne_iff_ne] using hPadZero
          have hLen : ((List.range (n + 1)).map fun i => ((b.toNat >>> i) &&& 1) == 1).length = n + 1 := by
            simp
          have hByte := packByte_unpackByte_exact hPad
          refine ⟨?_, hLen⟩
          cases hList : ((List.range (n + 1)).map fun i => ((b.toNat >>> i) &&& 1) == 1) with
          | nil => rw [hList] at hLen; simp at hLen
          | cons hd tl =>
            rw [hList] at hLen hByte
            unfold packBits
            dsimp only
            simp only [show (hd :: tl).length ≤ 8 by omega, dite_true, hByte]
      · cases h
    · rename_i hGt8
      cases hU8 : unpackByte 8 b with
      | none => simp [hU8] at h
      | some chunk =>
        cases hRest : unpackBits (n + 1 - 8) rest with
        | none =>
          rw [hU8, hRest] at h
          cases h
        | some more =>
          rw [hU8, hRest] at h
          cases h
          have ⟨hPackMore, hLenMore⟩ := packBits_unpackBits_exact (n + 1 - 8) rest more hRest
          unfold unpackByte at hU8
          split at hU8
          · cases hU8
          · rename_i hPad8
            cases hU8
            have hPad : (b.toNat >>> 8) = 0 := by simpa [bne_iff_ne] using hPad8
            have hByte := packByte_unpackByte_exact hPad
            have hChunkLen : ((List.range 8).map fun i => ((b.toNat >>> i) &&& 1) == 1).length = 8 := by
              simp
            have hTotLen : (((List.range 8).map fun i => ((b.toNat >>> i) &&& 1) == 1) ++ more).length = n + 1 := by
              rw [List.length_append, hChunkLen, hLenMore]; omega
            refine ⟨?_, hTotLen⟩
            cases hc : ((List.range 8).map fun i => ((b.toNat >>> i) &&& 1) == 1) with
            | nil => rw [hc] at hChunkLen; simp at hChunkLen
            | cons hd tl =>
              rw [hc] at hChunkLen hByte hTotLen
              have hNotLe8 : ¬ ((hd :: (tl ++ more)).length ≤ 8) := by
                rw [List.cons_append] at hTotLen; omega
              have hTake : (hd :: (tl ++ more)).take 8 = hd :: tl := by
                have h := List.take_left' (l₁ := hd :: tl) (l₂ := more) hChunkLen
                simpa [List.cons_append] using h
              have hDrop : (hd :: (tl ++ more)).drop 8 = more := by
                have h := List.drop_left' (l₁ := hd :: tl) (l₂ := more) hChunkLen
                simpa [List.cons_append] using h
              rw [List.cons_append]
              conv => lhs; unfold packBits
              dsimp only
              simp only [hNotLe8, dite_false, hTake, hDrop, hByte, hPackMore]

private def topLevelToValue (p : Bytes × Digest) : Cbor.Value :=
  .array [.bytes p.1, Format.digestValue p.2]

private def topLevelFromValue : Cbor.Value → Option (Bytes × Digest)
  | .array [.bytes k, nidV] =>
    (Format.readDigest nidV).map fun nid => (k, nid)
  | _ => none

private theorem topLevel_exact :
    ∀ v p, topLevelFromValue v = some p → topLevelToValue p = v := by
  intro v p h
  unfold topLevelFromValue at h
  split at h
  · obtain ⟨nid, hNid, rfl⟩ := Option.map_eq_some_iff.mp h
    simp only [topLevelToValue, Format.digestValue_of_readDigest hNid]
  · cases h

/-- Concrete canonical CBOR `Format.Layout` for `Hotcache`, storing the Bloom
filter as an explicit LSB-first byte-packed bitset with strict zero-padding
verification! -/
def hotcacheLayout : Format.Layout Hotcache where
  toValue hc := .array [
    Format.digestValue hc.root,
    .array (hc.topLevels.map topLevelToValue),
    .array (hc.shards.map zoneShardMetaToValue),
    .uint hc.bloomBits,
    .bytes (packBits hc.bloom)
  ]
  fromValue
    | .array [rootV, .array topVs, .array shardVs, .uint bloomBits, .bytes bloomBytes] =>
      if 0 < bloomBits then
        match Format.readDigest rootV, Format.traverse topLevelFromValue topVs,
            Format.traverse zoneShardMetaFromValue shardVs, unpackBits bloomBits bloomBytes with
        | some root, some tops, some shards, some bits =>
          some ⟨root, tops, shards, bloomBits, bits⟩
        | _, _, _, _ => none
      else none
    | _ => none

theorem hotcacheLayout_exact : hotcacheLayout.Exact := by
  intro v hc h
  simp only [hotcacheLayout] at h ⊢
  split at h
  · split at h
    · split at h
      · rename_i hRoot hTops hShards hBits
        cases h
        have hPack := (packBits_unpackBits_exact _ _ _ hBits).1
        simp only [Format.digestValue_of_readDigest hRoot,
          Format.traverse_inv topLevel_exact hTops,
          Format.traverse_inv zoneShardMeta_exact hShards, hPack]
      · cases h
    · cases h
  · cases h

def encodeHotcache (hc : Hotcache) : Bytes := hotcacheLayout.encode hc
def decodeHotcache (bs : Bytes) : Option Hotcache := hotcacheLayout.decode bs

theorem decodeHotcache_eq_some_iff (bs : Bytes) (hc : Hotcache) :
    decodeHotcache bs = some hc ↔ hotcacheLayout.Valid hc ∧ encodeHotcache hc = bs :=
  Format.Layout.decode_eq_some_iff hotcacheLayout_exact bs hc

/-- Domain separation tag for canonical `Hotcache` digests committed in `Manifest.hotcacheHash`. -/
def hotcacheDomain : Bytes := ascii "terrane-hotcache-v1"

theorem hotcacheDomain_no_zero : (0 : UInt8) ∉ hotcacheDomain := by decide

/-- Exact preimage bytes hashed for a canonical `Hotcache` digest. -/
def hotcachePreimage (hc : Hotcache) : Bytes :=
  hotcacheDomain ++ 0x00 :: encodeHotcache hc

/-- Canonical digest of a `Hotcache` under an arbitrary byte-string hash `h`. -/
def hotcacheDigestWith (h : Bytes → Bytes) (hc : Hotcache) : Digest :=
  ⟨h (hotcachePreimage hc)⟩

/-- Canonical BLAKE3 digest of a `Hotcache` (committed in `Manifest.hotcacheHash`
to prevent untrusted buckets/MitM from substituting a forged all-false Bloom
filter!). -/
def hotcacheDigest (hc : Hotcache) : Digest :=
  hotcacheDigestWith Blake3.hash256 hc

/-- **Non-Vacuous Injectivity for `hotcacheDigestWith`:**
Under any injective byte-string hash `h` (`Blake3.HashInjective h`), any two
wire-valid `Hotcache`s (`hotcacheLayout.Valid`) with equal `hotcacheDigestWith h`
are identical! -/
theorem hotcacheDigestWith_injective_of_valid {h : Bytes → Bytes} (hinj : Blake3.HashInjective h)
    {a b : Hotcache} (va : hotcacheLayout.Valid a) (vb : hotcacheLayout.Valid b)
    (same : hotcacheDigestWith h a = hotcacheDigestWith h b) : a = b := by
  have hPre : hotcachePreimage a = hotcachePreimage b := hinj (Digest.mk.inj same)
  obtain ⟨_, hEnc⟩ :=
    Ident.zero_terminated_injective hotcacheDomain_no_zero hotcacheDomain_no_zero hPre
  exact hotcacheLayout.encode_injective va vb hEnc

/-- Exact-preimage collision corollary for concrete BLAKE3 `hotcacheDigest`. -/
theorem hotcacheDigest_eq_or_collides {a b : Hotcache}
    (va : hotcacheLayout.Valid a) (vb : hotcacheLayout.Valid b)
    (same : hotcacheDigest a = hotcacheDigest b) :
    a = b ∨ Blake3.Collides Blake3.hash256 (hotcachePreimage a) (hotcachePreimage b) := by
  by_cases hPre : hotcachePreimage a = hotcachePreimage b
  · exact .inl (hotcacheDigestWith_injective_of_valid Blake3.hashInjective_id va vb
      (congrArg Digest.mk hPre))
  · exact .inr ⟨hPre, Digest.mk.inj same⟩

/-- Computable wire-validity + zone-interval check enforced by `hotcacheLookup`
before trusting a `Hotcache`'s Bloom filter or shard intervals:
equivalent to `hotcacheLayout.Valid hc ∧ shardsOrdered hc.shards = true`. -/
def hotcacheWellFormed (hc : Hotcache) : Bool :=
  (decodeHotcache (encodeHotcache hc) == some hc) && shardsOrdered hc.shards

theorem hotcacheWellFormed_iff (hc : Hotcache) :
    hotcacheWellFormed hc = true ↔ hotcacheLayout.Valid hc ∧ shardsOrdered hc.shards = true := by
  simp [hotcacheWellFormed, decodeHotcache_eq_some_iff]

/-- Every wire-valid `Hotcache` (`hotcacheLayout.Valid hc`) has CBOR-length-valid
shard metadata (`shardsValid hc.shards = true`). -/
theorem hotcacheLayout_valid_shardsValid {hc : Hotcache} (hVal : hotcacheLayout.Valid hc) :
    shardsValid hc.shards = true := by
  have hWf := hVal.1
  simp only [hotcacheLayout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
    decide_eq_true_eq, List.length_map] at hWf
  have hShardsWf := hWf.2.2.2.1
  have hAllZ : ∀ (zs : List ZoneShardMeta),
      Cbor.wellFormedItems (zs.map zoneShardMetaToValue) = true →
      ∀ z ∈ zs, z.minKey.length < Cbor.limit ∧ z.maxKey.length < Cbor.limit ∧
        z.nodeId.bytes.length < Cbor.limit := by
    intro zs
    induction zs with
    | nil => intro _ _ hz; cases hz
    | cons hd tl ih =>
      intro hItems z hz
      simp only [List.map_cons, Cbor.wellFormedItems, zoneShardMetaToValue, Format.digestValue,
        Cbor.Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at hItems
      rcases List.mem_cons.mp hz with rfl | hTl
      · exact ⟨hItems.1.2.1, hItems.1.2.2.1, hItems.1.2.2.2.1⟩
      · exact ih hItems.2 z hTl
  exact shardsValid_iff.mpr ⟨hShardsWf.1.1, hAllZ hc.shards hShardsWf.2⟩

/-- Builds BOTH the compact `Hotcache` metadata AND the external content-addressed
shard list `List (Digest × List Record)` from a `Multimap` `m` using canonical
content-defined Prolly sharding (`prollyLeafShards m`). `_shardSize` is retained
for source compatibility; sharding always follows `multimapProfile` so
`shardTreeRoot hc.shards = multimapRoot m` holds unconditionally! -/
def buildHotcacheWithShards (treeRoot : Digest) (m : Multimap) (bloomBits : Nat)
    (_shardSize : Nat := multimapProfile.limit) :
    Hotcache × List (Digest × List Record) :=
  let pairs := prollyLeafShards m
  let metas := pairs.map Prod.fst
  let tops := metas.map fun s => (s.maxKey, s.nodeId)
  let externalShards := pairs.map fun p => (p.1.nodeId, p.2)
  (⟨treeRoot, tops, metas, bloomBits, buildBloom bloomBits m⟩, externalShards)

/-- Convenience shard-store lookup over an external shard table. -/
def shardStoreOf (shards : List (Digest × List Record)) (id : Digest) : Option (List Record) :=
  (shards.find? fun p => p.1 == id).map Prod.snd

/-- Fetches each matching zone shard from external content-addressed storage
`fetchShard`, verifies BOTH `Multimap.isValid rs` (closing CBOR `2^64`
wrap-around collisions on `shardDigest`) AND `shardDigest rs == z.nodeId`
(failing closed `none` on missing, malformed, or tampered shards!), and collects
records matching `p`. -/
def fetchMatchingShards (fetchShard : Digest → Option (List Record)) (p : Record → Bool) :
    List ZoneShardMeta → Option (List Record)
  | [] => some []
  | z :: rest =>
    match fetchShard z.nodeId, fetchMatchingShards fetchShard p rest with
    | some rs, some more =>
      if isValid rs && (shardDigest rs == z.nodeId) then some (rs.filter p ++ more) else none
    | _, _ => none

/-- Full-tree lookup directly on the underlying canonical multimap. -/
def fullTreeLookup (m : Multimap) (ns key : Bytes) : List Record :=
  lookup m ns key

/-- Hotcache-accelerated lookup against external content-addressed shard storage:
1. guards `hc.root == manifest.treeRoot`, **`shardTreeRoot hc.shards == manifest.treeRoot`**
   (directly authenticating `hc.shards` against `manifest.treeRoot` with ZERO
   trust in the Hotcache's shard bounds or completeness!), `hotcacheDigest hc == manifest.hotcacheHash`
   (closing the forged all-false Bloom filter attack!), `hotcacheWellFormed hc`
   (enforcing `hotcacheLayout.Valid hc` AND ordered `ZoneShardMeta` intervals
   `shardsOrdered hc.shards`), `0 < hc.bloomBits`, and `hc.bloom.length == hc.bloomBits`;
2. checks concrete Bloom bitset `bloomTest hc.bloomBits hc.bloom ns key`; on
   `false`, returns `some []` immediately (0 extra RTTs);
3. fetches matching `ZoneShardMeta` shards from `fetchShard`, verifies
   `isValid rs` and `shardDigest rs == z.nodeId` on every fetched shard, and
   enforces `isCanonical recs` on the assembled key slice (failing closed `none`
   on unsorted or overlapping-shard records, matching full-L1 `authorizedSelect`!). -/
def hotcacheLookup (manifest : Manifest) (hc : Hotcache)
    (fetchShard : Digest → Option (List Record)) (ns key : Bytes) : Option (List Record) :=
  if hc.root != manifest.treeRoot ||
     shardTreeRoot hc.shards != manifest.treeRoot ||
     hotcacheDigest hc != manifest.hotcacheHash ||
     !hotcacheWellFormed hc ||
     hc.bloomBits == 0 ||
     hc.bloom.length != hc.bloomBits then
    none
  else if !bloomTest hc.bloomBits hc.bloom ns key then
    some []
  else
    let ck := compositeKey ns key
    let p : Record → Bool := fun r => r.rkey.ns == ns && r.rkey.key == key
    match fetchMatchingShards fetchShard p (hc.shards.filter fun z => z.contains ck) with
    | some recs => if isCanonical recs then some recs else none
    | none => none

/-- **Forged Hotcache Rejection (Bloom / Digest):** Any untrusted `Hotcache`
whose `hotcacheDigest` does not match `manifest.hotcacheHash` ALWAYS returns
`none` (NEVER `some []`)! -/
theorem hotcache_forged_bloom_rejected (manifest : Manifest) (hc : Hotcache)
    (fetchShard : Digest → Option (List Record)) (ns key : Bytes)
    (forged : hotcacheDigest hc ≠ manifest.hotcacheHash) :
    hotcacheLookup manifest hc fetchShard ns key = none := by
  have hBne : (hotcacheDigest hc != manifest.hotcacheHash) = true := bne_iff_ne.mpr forged
  simp [hotcacheLookup, hBne]

/-- **Forged Hotcache Shards Rejection:** Any untrusted `Hotcache` with omitted
shards or falsified `(minKey, maxKey)` bounds (`shardTreeRoot hc.shards ≠ manifest.treeRoot`)
is ALWAYS rejected fail-closed (`none`) by `hotcacheLookup`, even if its Bloom
filter matches! -/
theorem hotcache_forged_shards_rejected (manifest : Manifest) (hc : Hotcache)
    (fetchShard : Digest → Option (List Record)) (ns key : Bytes)
    (forged : shardTreeRoot hc.shards ≠ manifest.treeRoot) :
    hotcacheLookup manifest hc fetchShard ns key = none := by
  have hBne : (shardTreeRoot hc.shards != manifest.treeRoot) = true := bne_iff_ne.mpr forged
  simp [hotcacheLookup, hBne]

/-- Exact finite list of leaf shard preimages fetched and verified by
`fetchMatchingShards fetchShard _ matching`: `shardPreimage rs` for every
matching zone shard whose `fetchShard z.nodeId` returned `some rs`. -/
def fetchedShardPreimages (fetchShard : Digest → Option (List Record))
    (matching : List ZoneShardMeta) : List Bytes :=
  matching.filterMap fun z => (fetchShard z.nodeId).map shardPreimage

/-- Exact finite list of all BLAKE3 preimages hashed on the untrusted Hotcache
side during `hotcacheLookup manifest hc fetchShard ns key`: every inner/root
preimage of `shardTreeRoot hc.shards`, plus `shardPreimage` of every matching
shard fetched from `fetchShard`. -/
def hotcacheLookupPreimages (hc : Hotcache)
    (fetchShard : Digest → Option (List Record)) (ns key : Bytes) : List Bytes :=
  shardTreePreimages hc.shards ++
    fetchedShardPreimages fetchShard
      (hc.shards.filter fun z => z.contains (compositeKey ns key))

/-- **Direct Prolly `treeRoot` Authentication of `Hotcache.shards`:**
Under any injective hash `h` satisfying the local CBOR length bound on the
finite hashed preimages `shardTreePreimagesWith h hc.shards ++ multimapPreimagesWith h l1`,
whenever `hc.shards` is CBOR-valid and `shardTreeRootWith h hc.shards = multimapRootWith h l1`
for an `isValid` multimap `l1`, `hc.shards` is STRICTLY IDENTICAL to the
canonical Prolly leaf shard list `(prollyLeafShardsWith h l1).map Prod.fst` —
ZERO omitted shards and ZERO forged `(minKey, maxKey)` bounds! -/
theorem hotcache_shards_authenticated_by_treeRoot {h : Bytes → Bytes}
    (inj : Blake3.HashInjective h)
    {hc : Hotcache} {l1 : Multimap}
    (hBound : ∀ bs ∈ shardTreePreimagesWith h hc.shards ++ multimapPreimagesWith h l1,
      (h bs).length < Cbor.limit)
    (hHcValid : shardsValid hc.shards = true) (hL1Valid : isValid l1 = true)
    (hRoot : shardTreeRootWith h hc.shards = multimapRootWith h l1) :
    hc.shards = (prollyLeafShardsWith h l1).map Prod.fst := by
  have hBLeaf : ∀ bs ∈ leafShardPreimages l1, (h bs).length < Cbor.limit :=
    fun bs hbs => hBound bs (List.mem_append_right _ (List.mem_append_left _ hbs))
  have hBTree : ∀ bs ∈ shardTreePreimagesWith h hc.shards ++
      shardTreePreimagesWith h ((prollyLeafShardsWith h l1).map Prod.fst),
      (h bs).length < Cbor.limit := by
    intro bs hbs
    rcases List.mem_append.mp hbs with h1 | h2
    · exact hBound bs (List.mem_append_left _ h1)
    · exact hBound bs (List.mem_append_right _ (List.mem_append_right _ h2))
  exact shardTreeRootWith_injective inj hBTree hHcValid
    (prollyLeafShardsWith_shardsValid hBLeaf hL1Valid) hRoot

/-- Concrete BLAKE3 constructive collision dichotomy for `Hotcache.shards`
authentication against `multimapRoot l1` (`Blake3.CollidesIn` over the exact
finite shard-tree preimage lists). -/
theorem hotcache_shards_authenticated_by_treeRoot_or_collides
    {hc : Hotcache} {l1 : Multimap}
    (hHcValid : hotcacheLayout.Valid hc) (hL1Valid : isValid l1 = true)
    (hRoot : shardTreeRoot hc.shards = multimapRoot l1) :
    hc.shards = (prollyLeafShards l1).map Prod.fst ∨
      Blake3.CollidesIn Blake3.hash256
        (shardTreePreimages hc.shards)
        (shardTreePreimages ((prollyLeafShards l1).map Prod.fst)) :=
  shardTreeRoot_eq_or_collides (hotcacheLayout_valid_shardsValid hHcValid)
    (prollyLeafShardsWith_shardsValid (fun _ _ => by rw [Blake3.hash256_length]; decide) hL1Valid)
    hRoot

private theorem bytes_lt_append_of_lt_no_zero_tail {x y u v : Bytes}
    (hlt : x < y) (hNoZero : ∀ c (rest : Bytes), y = x ++ c :: rest → (0x00 : UInt8) < c) :
    x ++ 0x00 :: u < y ++ 0x00 :: v := by
  induction x generalizing y with
  | nil =>
    cases y with
    | nil => exact absurd hlt (List.lt_irrefl _)
    | cons c cs =>
      have hc : (0x00 : UInt8) < c := hNoZero c cs rfl
      exact List.cons_lt_cons_iff.mpr (.inl hc)
  | cons a xs ih =>
    cases y with
    | nil => cases hlt
    | cons b ys =>
      rcases List.cons_lt_cons_iff.mp hlt with hab | ⟨rfl, hxy⟩
      · exact List.cons_lt_cons_iff.mpr (.inl hab)
      · exact List.cons_lt_cons_iff.mpr (.inr ⟨rfl, ih hxy fun c rest hEq =>
          hNoZero c rest (by simp [hEq])⟩)

private theorem list_append_lt_left {p x y : Bytes} (h : x < y) : p ++ x < p ++ y := by
  induction p with
  | nil => exact h
  | cons d ds ih => exact List.cons_lt_cons_iff.mpr (.inr ⟨rfl, ih⟩)

private theorem not_mem_zero_of_contains_false {bs : Bytes} (h : bs.contains 0x00 = false) :
    (0x00 : UInt8) ∉ bs := by
  intro hm
  have : bs.contains 0x00 = true := List.contains_iff_mem.mpr hm
  rw [h] at this; cases this

private theorem compositeKey_le_of_recordKey_lt {a b : Record}
    (hbNs : (0x00 : UInt8) ∉ b.rkey.ns)
    (hlt : a.rkey.lt b.rkey = true) :
    ¬ (compositeKey b.rkey.ns b.rkey.key < compositeKey a.rkey.ns a.rkey.key) := by
  unfold RecordKey.lt at hlt
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hlt
  unfold compositeKey
  rcases hlt with hNsLt | ⟨hNsEq, hKeyLt | ⟨hKeyEq, _⟩⟩
  · have hCkLt : a.rkey.ns ++ 0x00 :: a.rkey.key < b.rkey.ns ++ 0x00 :: b.rkey.key := by
      refine bytes_lt_append_of_lt_no_zero_tail hNsLt fun c rest hEq => ?_
      have hcNe : c ≠ 0x00 := by
        intro hZ; subst hZ
        apply hbNs
        rw [hEq]
        exact List.mem_append_right _ List.mem_cons_self
      have hNat : c.toNat ≠ 0 := fun hz => hcNe (UInt8.toNat_inj.mp hz)
      exact UInt8.lt_iff_toNat_lt.mpr (Nat.pos_of_ne_zero hNat)
    exact List.lt_asymm hCkLt
  · rw [hNsEq]
    have hCkLt : b.rkey.ns ++ 0x00 :: a.rkey.key < b.rkey.ns ++ 0x00 :: b.rkey.key :=
      list_append_lt_left (List.cons_lt_cons_iff.mpr (.inr ⟨rfl, hKeyLt⟩))
    exact List.lt_asymm hCkLt
  · rw [hNsEq, hKeyEq]
    exact List.lt_irrefl _

private theorem pairwise_flatten_cross {α : Type} {R : α → α → Prop} {xs : List α}
    {xss : List (List α)} (h : (xs :: xss).flatten.Pairwise R) :
    (∀ x ∈ xs, ∀ ys ∈ xss, ∀ y ∈ ys, R x y) ∧ xss.flatten.Pairwise R := by
  induction xs with
  | nil =>
    exact ⟨fun _ hm => (by cases hm), by simpa using h⟩
  | cons a rest ih =>
    simp only [List.flatten_cons, List.cons_append, List.pairwise_cons] at h
    have ⟨hRest, hTl⟩ := ih h.2
    refine ⟨fun x hx ys hys y hy => ?_, hTl⟩
    rcases List.mem_cons.mp hx with rfl | hxTl
    · exact h.1 y (List.mem_append_right _ (List.mem_flatten.mpr ⟨ys, hys, hy⟩))
    · exact hRest x hxTl ys hys y hy

/-- `buildHotcacheWithShards` over any canonical, valid multimap always produces
well-formed, monotonically ordered `ZoneShardMeta` intervals (`shardsOrdered = true`). -/
theorem buildHotcacheWithShards_shardsOrdered (treeRoot : Digest) {m : Multimap}
    (hCan : isCanonical m = true) (hValid : isValid m = true) (bloomBits : Nat)
    (shardSize : Nat := multimapProfile.limit) :
    shardsOrdered (buildHotcacheWithShards treeRoot m bloomBits shardSize).1.shards = true := by
  have hPairCan : m.Pairwise (fun a b => a.rkey.lt b.rkey = true) :=
    (isCanonical_iff.mp hCan).1
  have hAllNoZero : ∀ r ∈ m, (0x00 : UInt8) ∉ r.rkey.ns := by
    intro r hr
    have hV := ((isValid_iff.mp hValid).2 r hr).1
    have hFrom := hV.2
    simp only [recordLayout] at hFrom
    split at hFrom
    · rename_i hCond
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at hCond
      exact not_mem_zero_of_contains_false (Wal.validCatalogNamespace_no_nul hCond.1)
    · cases hFrom
  have hPairCk : m.Pairwise (fun a b =>
      ¬ (compositeKey b.rkey.ns b.rkey.key < compositeKey a.rkey.ns a.rkey.key)) := by
    have aux : ∀ (xs : List Record),
        (∀ r ∈ xs, (0x00 : UInt8) ∉ r.rkey.ns) →
        xs.Pairwise (fun a b => a.rkey.lt b.rkey = true) →
        xs.Pairwise (fun a b => ¬ (compositeKey b.rkey.ns b.rkey.key < compositeKey a.rkey.ns a.rkey.key)) := by
      intro xs
      induction xs with
      | nil => intro _ _; exact .nil
      | cons hd tl ih =>
        intro hV hP
        obtain ⟨hHd, hTl⟩ := List.pairwise_cons.mp hP
        exact List.pairwise_cons.mpr ⟨fun y hy =>
          compositeKey_le_of_recordKey_lt (hV y (List.mem_cons_of_mem _ hy)) (hHd y hy),
          ih (fun r hr => hV r (List.mem_cons_of_mem _ hr)) hTl⟩
    exact aux m hAllNoZero hPairCan
  have hFlat : (prollyLeafChunks m).flatten.Pairwise
      (fun a b => ¬ (compositeKey b.rkey.ns b.rkey.key < compositeKey a.rkey.ns a.rkey.key)) := by
    rw [prollyLeafChunks_flatten]; exact hPairCk
  have hOrd : ∀ (chunks : List (List Record)),
      chunks.flatten.Pairwise
        (fun a b => ¬ (compositeKey b.rkey.ns b.rkey.key < compositeKey a.rkey.ns a.rkey.key)) →
      shardsOrdered ((chunks.filterMap (makeZoneShardPairWith Blake3.hash256)).map Prod.fst) = true := by
    intro chunks
    induction chunks with
    | nil => intro _; rfl
    | cons c rest ih =>
      intro hP
      have ⟨hCross, hRestP⟩ := pairwise_flatten_cross hP
      have hIh := ih hRestP
      cases c with
      | nil =>
        simp only [List.filterMap_cons, makeZoneShardPairWith]
        exact hIh
      | cons r rs =>
        let z : ZoneShardMeta :=
          ⟨rs.foldl (fun acc x => let ck := compositeKey x.rkey.ns x.rkey.key; if ck < acc then ck else acc)
              (compositeKey r.rkey.ns r.rkey.key),
           rs.foldl (fun acc x => let ck := compositeKey x.rkey.ns x.rkey.key; if acc < ck then ck else acc)
              (compositeKey r.rkey.ns r.rkey.key),
           shardDigestWith Blake3.hash256 (r :: rs)⟩
        have hBuilt : makeZoneShardPairWith Blake3.hash256 (r :: rs) = some (z, r :: rs) := rfl
        simp only [List.filterMap_cons, hBuilt, List.map_cons]
        obtain ⟨_, ⟨rMax, hrMax, hEqMax⟩, hMinLeMax, hNid, _⟩ := makeZoneShardPairWith_endpoints hBuilt
        have hZw : z.wellFormed = true := by
          simp only [ZoneShardMeta.wellFormed, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq,
            hNid, shardDigestWith, Blake3.hash256_length]
          exact ⟨hMinLeMax, trivial⟩
        cases hRestMap : (rest.filterMap (makeZoneShardPairWith Blake3.hash256)).map Prod.fst with
        | nil =>
          simp [shardsOrdered, hZw]
        | cons z₂ zs =>
          rw [hRestMap] at hIh
          have hZ2Mem : z₂ ∈ (rest.filterMap (makeZoneShardPairWith Blake3.hash256)).map Prod.fst := by
            rw [hRestMap]; exact List.mem_cons_self
          obtain ⟨⟨z₂', c₂⟩, hPairMem, hZ2Eq⟩ := List.mem_map.mp hZ2Mem
          dsimp only at hZ2Eq
          subst hZ2Eq
          obtain ⟨c₂Raw, hc₂In, hc₂Built⟩ := List.mem_filterMap.mp hPairMem
          obtain ⟨⟨rMin, hrMin, hEqMin⟩, _, _, _, _⟩ := makeZoneShardPairWith_endpoints hc₂Built
          have hLe := hCross rMax hrMax c₂Raw hc₂In rMin hrMin
          rw [hEqMax, hEqMin] at hLe
          simp [shardsOrdered, hZw, hLe, hIh]
  exact hOrd (prollyLeafChunks m) hFlat

/-- Snapshot-authority authenticity contract binding an L1 `Manifest` to its
canonical multimap `l1`, `Hotcache` `hc`, and external shards `externalShards`. -/
def ManifestHotcacheAuthentic (manifest : Manifest) (l1 : Multimap)
    (hc : Hotcache) (externalShards : List (Digest × List Record))
    (bloomBits : Nat) (shardSize : Nat := multimapProfile.limit) : Prop :=
  manifest.wellFormed = true ∧
    isCanonical l1 = true ∧
    isValid l1 = true ∧
    multimapRoot l1 = manifest.treeRoot ∧
    0 < bloomBits ∧
    buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize = (hc, externalShards) ∧
    hotcacheLayout.Valid hc ∧
    hotcacheDigest hc = manifest.hotcacheHash

/-- **No Forged Hotcache Under Snapshot Authenticity:**
Under `ManifestHotcacheAuthentic`, ANY `hc'` that passes
`hotcacheLookup manifest hc' fetchShard ns key = some res` is either identical
to the authentic `hc` or yields an explicit BLAKE3 collision between the exact
wire preimages `hotcachePreimage hc'` and `hotcachePreimage hc`! -/
theorem hotcacheLookup_no_forged_hotcache {manifest : Manifest} {l1 : Multimap} {hc hc' : Hotcache}
    {externalShards : List (Digest × List Record)} {bloomBits shardSize : Nat}
    (auth : ManifestHotcacheAuthentic manifest l1 hc externalShards bloomBits shardSize)
    {fetchShard : Digest → Option (List Record)} {ns key : Bytes} {res : List Record}
    (ok : hotcacheLookup manifest hc' fetchShard ns key = some res) :
    hc' = hc ∨ Blake3.Collides Blake3.hash256 (hotcachePreimage hc') (hotcachePreimage hc) := by
  unfold hotcacheLookup at ok
  split at ok
  · cases ok
  · rename_i hNotBad
    simp only [Bool.or_eq_true, bne_iff_ne, Bool.not_eq_true', not_or,
      Decidable.not_not, Bool.not_eq_false] at hNotBad
    have hDigEq : hotcacheDigest hc' = hotcacheDigest hc :=
      hNotBad.1.1.1.2.trans auth.2.2.2.2.2.2.2.symm
    have hWf' : hotcacheLayout.Valid hc' :=
      ((hotcacheWellFormed_iff hc').mp hNotBad.1.1.2).1
    exact hotcacheDigest_eq_or_collides hWf' auth.2.2.2.2.2.2.1 hDigEq

private theorem fetchMatchingShards_sound_untrusted
    (fetchShard : Digest → Option (List Record))
    (p : Record → Bool) (pred : ZoneShardMeta → Bool)
    (l1 : Multimap) (hVal : isValid l1 = true)
    (hSkip : ∀ (z : ZoneShardMeta) (r : Record),
      p r = true → z.contains (compositeKey r.rkey.ns r.rkey.key) = true → pred z = true)
    {out : List Record}
    (hFetch : fetchMatchingShards fetchShard p
      (((prollyLeafShards l1).map Prod.fst).filter pred) = some out) :
    out = l1.filter p ∨
      Blake3.CollidesIn Blake3.hash256
        (fetchedShardPreimages fetchShard (((prollyLeafShards l1).map Prod.fst).filter pred))
        (leafShardPreimages l1) := by
  have hWalk : ∀ (pairs : List (ZoneShardMeta × List Record)) (res : List Record),
      (∀ pair ∈ pairs,
        isValid pair.2 = true ∧
        shardDigest pair.2 = pair.1.nodeId ∧
        shardPreimage pair.2 ∈ leafShardPreimages l1 ∧
        ∀ r ∈ pair.2, pair.1.contains (compositeKey r.rkey.ns r.rkey.key) = true) →
      fetchMatchingShards fetchShard p ((pairs.map Prod.fst).filter pred) = some res →
      res = (pairs.map Prod.snd).flatten.filter p ∨
        Blake3.CollidesIn Blake3.hash256
          (fetchedShardPreimages fetchShard ((pairs.map Prod.fst).filter pred))
          (leafShardPreimages l1) := by
    intro pairs
    induction pairs with
    | nil =>
      intro res _ hF
      simp only [List.map_nil, List.filter_nil, fetchMatchingShards,
        Option.some.injEq] at hF
      exact .inl (by simp [← hF])
    | cons pair rest ih =>
      intro res hAll hF
      have ⟨hValP, hDigP, hMemP, hCovP⟩ := hAll pair List.mem_cons_self
      simp only [List.map_cons, List.filter_cons, List.flatten_cons, List.filter_append] at hF ⊢
      by_cases hC : pred pair.1 = true
      · simp only [hC, ite_true, fetchMatchingShards] at hF
        cases hF1 : fetchShard pair.1.nodeId with
        | none => rw [hF1] at hF; cases hF
        | some rs =>
          cases hF2 : fetchMatchingShards fetchShard p ((rest.map Prod.fst).filter pred) with
          | none => rw [hF1, hF2] at hF; cases hF
          | some more =>
            rw [hF1, hF2] at hF
            dsimp only at hF
            split at hF
            · rename_i hOkRs
              cases hF
              simp only [Bool.and_eq_true, beq_iff_eq] at hOkRs
              have hSameDig : shardDigest rs = shardDigest pair.2 :=
                hOkRs.2.trans hDigP.symm
              have hPreListEq :
                  fetchedShardPreimages fetchShard
                    (if pred pair.1 = true then pair.1 :: (rest.map Prod.fst).filter pred
                     else (rest.map Prod.fst).filter pred) =
                  shardPreimage rs ::
                    fetchedShardPreimages fetchShard ((rest.map Prod.fst).filter pred) := by
                simp [hC, fetchedShardPreimages, hF1]
              rcases shardDigest_eq_or_collides hOkRs.1 hValP hSameDig with hRsEq | hCol
              · rcases ih more (fun q hq => hAll q (List.mem_cons_of_mem _ hq)) hF2 with
                  hMoreEq | hCol2
                · exact .inl (by rw [hRsEq, hMoreEq])
                · exact .inr (hCol2.mono
                    (fun _ hx => hPreListEq ▸ List.mem_cons_of_mem _ hx)
                    (fun _ hy => hy))
              · exact .inr ⟨shardPreimage rs, hPreListEq ▸ List.mem_cons_self,
                  shardPreimage pair.2, hMemP, hCol⟩
            · cases hF
      · simp only [hC] at hF
        have hEmpty : pair.2.filter p = [] := by
          apply List.filter_eq_nil_iff.mpr
          intro r hr
          cases hp : p r with
          | false => exact Bool.false_ne_true
          | true => exact absurd (hSkip pair.1 r hp (hCovP r hr)) hC
        rcases ih res (fun q hq => hAll q (List.mem_cons_of_mem _ hq)) hF with
          hMoreEq | hCol2
        · exact .inl (by rw [hEmpty, List.nil_append, hMoreEq])
        · exact .inr (by simpa [hC] using hCol2)
  have hPairsOk : ∀ pair ∈ prollyLeafShards l1,
      isValid pair.2 = true ∧
      shardDigest pair.2 = pair.1.nodeId ∧
      shardPreimage pair.2 ∈ leafShardPreimages l1 ∧
      ∀ r ∈ pair.2, pair.1.contains (compositeKey r.rkey.ns r.rkey.key) = true := by
    intro pair hPair
    obtain ⟨chunk, _, hMake⟩ := List.mem_filterMap.mp hPair
    cases chunk with
    | nil => cases hMake
    | cons hd tl =>
      have hBase := makeZoneShardPairWith_covers hMake List.mem_cons_self
      refine ⟨prollyLeafShardsWith_chunk_isValid hVal hPair, ?_,
        prollyLeafShardsWith_shardPreimage_mem hPair, fun r hr => ?_⟩
      · rw [hBase.2.2]; exact hBase.2.1.symm
      · rw [hBase.2.2] at hr
        exact (makeZoneShardPairWith_covers hMake hr).1
  rcases hWalk (prollyLeafShards l1) out hPairsOk hFetch with hEq | hCol
  · rw [prollyLeafShards, prollyLeafShards_flatten] at hEq
    exact .inl hEq
  · exact .inr hCol

/-- **Zero-Trust Hotcache Lookup Soundness (`hotcacheLookup_sound_untrusted`):**
Even for a **COMPLETELY UNTRUSTED / ADVERSARIAL** `(hc, fetchShard)` — with ZERO
`buildHotcacheWithShards` assumption and ZERO trust in `hc`'s Bloom filter or
shard store! — whenever `hotcacheLookup manifest hc fetchShard ns key = some recs`
with `recs ≠ []` (a non-empty lookup hit) and the home L1 multimap satisfies
`multimapRoot l1 = manifest.treeRoot` and `isValid l1 = true`, `recs` MUST equal
`fullTreeLookup l1 ns key`, or two concrete preimages in
`hotcacheLookupPreimages hc fetchShard ns key` and `multimapPreimages l1`
collide under `Blake3.hash256` (`Blake3.CollidesIn`). -/
theorem hotcacheLookup_sound_untrusted {manifest : Manifest} {l1 : Multimap}
    (hRoot : multimapRoot l1 = manifest.treeRoot)
    (hVal : isValid l1 = true)
    {hc : Hotcache} {fetchShard : Digest → Option (List Record)}
    {ns key : Bytes} {recs : List Record}
    (hHit : hotcacheLookup manifest hc fetchShard ns key = some recs)
    (hNonEmpty : recs ≠ []) :
    recs = fullTreeLookup l1 ns key ∨
      Blake3.CollidesIn Blake3.hash256
        (hotcacheLookupPreimages hc fetchShard ns key)
        (multimapPreimages l1) := by
  unfold hotcacheLookup at hHit
  split at hHit
  · cases hHit
  · rename_i hGuardOk
    simp only [Bool.or_eq_true, bne_iff_ne, Bool.not_eq_true', not_or,
      Decidable.not_not, Bool.not_eq_false] at hGuardOk
    have hTreeEq : shardTreeRoot hc.shards = multimapRoot l1 :=
      hGuardOk.1.1.1.1.2.trans hRoot.symm
    have hHcLayoutVal : hotcacheLayout.Valid hc :=
      ((hotcacheWellFormed_iff hc).mp hGuardOk.1.1.2).1
    split at hHit
    · cases hHit
      exact absurd rfl hNonEmpty
    · rcases hotcache_shards_authenticated_by_treeRoot_or_collides hHcLayoutVal hVal hTreeEq with
        hShardsEq | hCol
      · dsimp only at hHit
        let ck := compositeKey ns key
        let p : Record → Bool := fun r => r.rkey.ns == ns && r.rkey.key == key
        cases hFetch : fetchMatchingShards fetchShard p (hc.shards.filter fun z => z.contains ck) with
        | none => rw [hFetch] at hHit; cases hHit
        | some fetched =>
          rw [hFetch] at hHit
          dsimp only at hHit
          split at hHit
          · cases hHit
            have hFetchAuth : fetchMatchingShards fetchShard p
                (((prollyLeafShards l1).map Prod.fst).filter fun z => z.contains ck) = some recs := by
              rw [← hShardsEq]; exact hFetch
            have hSkip : ∀ (z : ZoneShardMeta) (r : Record),
                p r = true → z.contains (compositeKey r.rkey.ns r.rkey.key) = true →
                z.contains ck = true := by
              intro z r hpr hCov
              simp only [p, Bool.and_eq_true, beq_iff_eq] at hpr
              simpa [ck, hpr.1, hpr.2] using hCov
            rcases fetchMatchingShards_sound_untrusted fetchShard p (fun z => z.contains ck)
                l1 hVal hSkip hFetchAuth with hEq | hCol2
            · exact .inl hEq
            · exact .inr (hCol2.mono
                (fun _ hx => List.mem_append_right _ (hShardsEq.symm ▸ hx))
                (fun _ hy => List.mem_append_left _ hy))
          · cases hHit
      · exact .inr (hCol.mono
          (fun _ hx => List.mem_append_left _ hx)
          (fun _ hy => List.mem_append_right _ hy))

/-- **Non-Tautological External Content-Addressed Hotcache Equivalence:**
For ANY canonical, valid multimap `m` with `multimapRoot m = manifest.treeRoot`,
ANY `bloomBits > 0`, ANY wire-valid built Hotcache committed in
`manifest.hotcacheHash`, ANY faithful external `fetchShard` serving every
`(nid, chunk)` produced by `buildHotcacheWithShards`, and ANY `(ns, key)`:
`hotcacheLookup manifest hc fetchShard ns key = some (fullTreeLookup m ns key)`! -/
theorem hotcache_lookup_equiv (manifest : Manifest) (m : Multimap)
    (hCan : isCanonical m = true)
    (hValid : isValid m = true)
    (hRoot : multimapRoot m = manifest.treeRoot)
    {bloomBits : Nat} (pos : 0 < bloomBits) (shardSize : Nat := multimapProfile.limit)
    (hHcValid : hotcacheLayout.Valid (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1)
    (hHcHash : hotcacheDigest (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1 =
      manifest.hotcacheHash)
    {fetchShard : Digest → Option (List Record)}
    (hStore : ∀ p ∈ (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).2,
      fetchShard p.1 = some p.2)
    (ns key : Bytes) :
    hotcacheLookup manifest (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1
        fetchShard ns key =
      some (fullTreeLookup m ns key) := by
  have hLenB : (buildBloom bloomBits m).length = bloomBits := buildBloom_length bloomBits m
  have hNe0 : (bloomBits == 0) = false := beq_false_of_ne (by omega)
  have hHcWf : hotcacheWellFormed (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1 = true :=
    (hotcacheWellFormed_iff _).mpr ⟨hHcValid,
      buildHotcacheWithShards_shardsOrdered manifest.treeRoot hCan hValid bloomBits shardSize⟩
  have hShardRoot : shardTreeRoot (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1.shards =
      manifest.treeRoot := hRoot
  unfold hotcacheLookup
  rw [hHcHash, hHcWf, hShardRoot]
  unfold buildHotcacheWithShards
  simp only [bne_self_eq_false, hNe0, hLenB, Bool.not_true, Bool.or_self,
    Bool.false_eq_true, ite_false]
  cases hBloom : bloomTest bloomBits (buildBloom bloomBits m) ns key with
  | false =>
    simp only [Bool.not_false, ite_true, Option.some.injEq]
    cases hFull : fullTreeLookup m ns key with
    | nil => rfl
    | cons r rs =>
      have hMem : r ∈ m := (List.mem_filter.mp (hFull ▸ List.mem_cons_self)).1
      have hEq : r.rkey.ns = ns ∧ r.rkey.key = key := by
        have hP := (List.mem_filter.mp (hFull ▸ List.mem_cons_self)).2
        simpa [Bool.and_eq_true, beq_iff_eq] using hP
      have hPass := buildBloom_no_false_negatives pos m hMem
      rw [hEq.1, hEq.2, hBloom] at hPass
      cases hPass
  | true =>
    simp only [Bool.not_true, Bool.false_eq_true, ite_false]
    let p : Record → Bool := fun r => r.rkey.ns == ns && r.rkey.key == key
    have aux : ∀ (pairs : List (ZoneShardMeta × List Record)),
        (∀ pair ∈ pairs,
          fetchShard pair.1.nodeId = some pair.2 ∧
          isValid pair.2 = true ∧
          shardDigest pair.2 = pair.1.nodeId ∧
          ∀ r ∈ pair.2, pair.1.contains (compositeKey r.rkey.ns r.rkey.key) = true) →
        fetchMatchingShards fetchShard p
          ((pairs.map Prod.fst).filter fun z => z.contains (compositeKey ns key)) =
        some ((pairs.map Prod.snd).flatten.filter p) := by
      intro pairs
      induction pairs with
      | nil => intro _; simp [fetchMatchingShards]
      | cons pair rest ih =>
        intro hAll
        have ⟨hFetch, hValP, hDig, hCov⟩ := hAll pair List.mem_cons_self
        have hRest := ih fun q hq => hAll q (List.mem_cons_of_mem _ hq)
        simp only [List.map_cons, List.filter_cons, List.flatten_cons, List.filter_append]
        by_cases hC : pair.1.contains (compositeKey ns key) = true
        · simp only [hC, ite_true, fetchMatchingShards, hFetch, hRest, hValP, hDig,
            beq_self_eq_true, Bool.and_self]
        · have hEmpty : pair.2.filter p = [] := by
            apply List.filter_eq_nil_iff.mpr
            intro r hr
            cases hp : p r with
            | false => exact Bool.false_ne_true
            | true =>
              simp only [p, Bool.and_eq_true, beq_iff_eq] at hp
              have hCovR := hCov r hr
              rw [hp.1, hp.2] at hCovR
              exact absurd hCovR hC
          simp only [hC, hEmpty, List.nil_append]
          exact hRest
    have hPairsOk : ∀ pair ∈ prollyLeafShards m,
        fetchShard pair.1.nodeId = some pair.2 ∧
        isValid pair.2 = true ∧
        shardDigest pair.2 = pair.1.nodeId ∧
        ∀ r ∈ pair.2, pair.1.contains (compositeKey r.rkey.ns r.rkey.key) = true := by
      intro pair hPair
      obtain ⟨chunk, _, hMake⟩ := List.mem_filterMap.mp hPair
      have hF : fetchShard pair.1.nodeId = some pair.2 :=
        hStore (pair.1.nodeId, pair.2) (List.mem_map.mpr ⟨pair, hPair, rfl⟩)
      cases chunk with
      | nil => cases hMake
      | cons hd tl =>
        have hBase := makeZoneShardPairWith_covers hMake List.mem_cons_self
        refine ⟨hF, prollyLeafShardsWith_chunk_isValid hValid hPair, ?_, fun r hr => ?_⟩
        · rw [hBase.2.2]; exact hBase.2.1.symm
        · rw [hBase.2.2] at hr
          exact (makeZoneShardPairWith_covers hMake hr).1
    rw [aux _ hPairsOk, prollyLeafShards, prollyLeafShards_flatten]
    have hCanLookup : isCanonical (m.filter p) = true :=
      isCanonical_iff.mpr (lookup_canonical (isCanonical_iff.mp hCan) ns key)
    simp [hCanLookup, fullTreeLookup, lookup, p]

/-- Whether a zone shard `[z.minKey, z.maxKey]` overlaps the `(ns, keyPrefix)`
composite-key prefix range: `z.maxKey ≥ compositeKey ns keyPrefix` AND
(`z.minKey < compositeKey ns keyPrefix` OR `compositeKey ns keyPrefix` is a
prefix of `z.minKey`). Shards completely before or completely after the prefix
range are skipped without fetching! -/
def ZoneShardMeta.overlapsPrefix (z : ZoneShardMeta) (ns keyPrefix : Bytes) : Bool :=
  let pref := compositeKey ns keyPrefix
  !decide (z.maxKey < pref) && (decide (z.minKey < pref) || Store.bytesPrefix pref z.minKey)

/-- External content-addressed Hotcache prefix scan: verifies
`hc.root == manifest.treeRoot`, `shardTreeRoot hc.shards == manifest.treeRoot`,
`hotcacheDigest hc == manifest.hotcacheHash`, and `hotcacheWellFormed hc`,
fetches ONLY zone shards satisfying `ZoneShardMeta.overlapsPrefix ns keyPrefix`
(verifying `isValid` and `shardDigest` on each fetched shard), and filters to
matching `(ns, keyPrefix)` records in canonical order! -/
def hotcachePrefixScan (manifest : Manifest) (hc : Hotcache)
    (fetchShard : Digest → Option (List Record)) (ns keyPrefix : Bytes) :
    Option (List Record) :=
  if hc.root != manifest.treeRoot ||
     shardTreeRoot hc.shards != manifest.treeRoot ||
     hotcacheDigest hc != manifest.hotcacheHash ||
     !hotcacheWellFormed hc ||
     hc.bloomBits == 0 ||
     hc.bloom.length != hc.bloomBits then none
  else
    let matching := hc.shards.filter fun z => z.overlapsPrefix ns keyPrefix
    match fetchMatchingShards fetchShard
        (fun r => r.rkey.ns == ns && Store.bytesPrefix keyPrefix r.rkey.key) matching with
    | none => none
    | some recs => if isCanonical recs then some recs else none

/-- **Forged Hotcache Shards Rejection on Prefix Scan:** Any `Hotcache` whose
`shardTreeRoot hc.shards ≠ manifest.treeRoot` is rejected fail-closed (`none`)
by `hotcachePrefixScan`. -/
theorem hotcachePrefixScan_forged_shards_rejected (manifest : Manifest) (hc : Hotcache)
    (fetchShard : Digest → Option (List Record)) (ns keyPrefix : Bytes)
    (forged : shardTreeRoot hc.shards ≠ manifest.treeRoot) :
    hotcachePrefixScan manifest hc fetchShard ns keyPrefix = none := by
  have hBne : (shardTreeRoot hc.shards != manifest.treeRoot) = true := bne_iff_ne.mpr forged
  simp [hotcachePrefixScan, hBne]

private theorem zoneShardMeta_overlapsPrefix_of_contains (ns keyPrefix : Bytes)
    (z : ZoneShardMeta) (r : Record)
    (hpr : (r.rkey.ns == ns && Store.bytesPrefix keyPrefix r.rkey.key) = true)
    (hCov : z.contains (compositeKey r.rkey.ns r.rkey.key) = true) :
    z.overlapsPrefix ns keyPrefix = true := by
  simp only [Bool.and_eq_true, beq_iff_eq] at hpr
  obtain ⟨hNsEq, hPre⟩ := hpr
  obtain ⟨tail, hKeyEq⟩ := (Store.bytesPrefix_iff _ _).mp hPre
  have hCkEq : compositeKey r.rkey.ns r.rkey.key = compositeKey ns keyPrefix ++ tail := by
    simp [compositeKey, hNsEq, hKeyEq, List.append_assoc]
  simp only [ZoneShardMeta.contains, Bool.and_eq_true, decide_eq_true_eq] at hCov
  obtain ⟨hMinLe, hMaxGe⟩ := hCov
  have hMaxNotLt : ¬ (z.maxKey < compositeKey ns keyPrefix) := by
    intro hLt
    by_cases hEq : compositeKey r.rkey.ns r.rkey.key = compositeKey ns keyPrefix
    · rw [hEq] at hMaxGe; exact hMaxGe hLt
    · have hPrefLtCk : compositeKey ns keyPrefix < compositeKey r.rkey.ns r.rkey.key := by
        rw [hCkEq] at hEq ⊢
        cases tail with
        | nil => simp at hEq
        | cons b bs =>
          have auxLt : ∀ (u : Bytes), u < u ++ (b :: bs) := by
            intro u
            induction u with
            | nil => simp
            | cons x xs ih => exact List.cons_lt_cons_iff.mpr (.inr ⟨rfl, ih⟩)
          exact auxLt (compositeKey ns keyPrefix)
      exact hMaxGe (List.lt_trans hLt hPrefLtCk)
  have hMinCase : z.minKey < compositeKey ns keyPrefix ∨
      Store.bytesPrefix (compositeKey ns keyPrefix) z.minKey = true := by
    by_cases hLt : z.minKey < compositeKey ns keyPrefix
    · exact .inl hLt
    · refine .inr (bytesPrefix_of_between (a := compositeKey ns keyPrefix)
        (c := compositeKey r.rkey.ns r.rkey.key) ?_ ?_ hLt hMinLe)
      · exact (Store.bytesPrefix_iff _ _).mpr ⟨[], by simp⟩
      · exact (Store.bytesPrefix_iff _ _).mpr ⟨tail, hCkEq⟩
  simp only [ZoneShardMeta.overlapsPrefix, Bool.and_eq_true, Bool.not_eq_true',
    Bool.or_eq_true, decide_eq_false_iff_not, decide_eq_true_eq]
  exact ⟨hMaxNotLt, hMinCase⟩

/-- Exact finite list of all BLAKE3 preimages hashed on the untrusted Hotcache
side during `hotcachePrefixScan manifest hc fetchShard ns keyPrefix`: every
inner/root preimage of `shardTreeRoot hc.shards`, plus `shardPreimage` of every
prefix-overlapping shard fetched from `fetchShard`. -/
def hotcachePrefixScanPreimages (hc : Hotcache)
    (fetchShard : Digest → Option (List Record)) (ns keyPrefix : Bytes) : List Bytes :=
  shardTreePreimages hc.shards ++
    fetchedShardPreimages fetchShard
      (hc.shards.filter fun z => z.overlapsPrefix ns keyPrefix)

/-- **Zero-Trust Hotcache Prefix-Scan Soundness (`hotcachePrefixScan_sound_untrusted`):**
Even for a **COMPLETELY UNTRUSTED / ADVERSARIAL** `(hc, fetchShard)` — and
even when `recs = []` (because `hotcachePrefixScan` never short-circuits on the
Bloom filter!) — whenever `hotcachePrefixScan manifest hc fetchShard ns keyPrefix = some recs`
and the home L1 multimap satisfies `multimapRoot l1 = manifest.treeRoot` and
`isValid l1 = true`, `recs` MUST equal `prefixScan l1 ns keyPrefix`, or two
concrete preimages in `hotcachePrefixScanPreimages hc fetchShard ns keyPrefix`
and `multimapPreimages l1` collide under `Blake3.hash256` (`Blake3.CollidesIn`). -/
theorem hotcachePrefixScan_sound_untrusted {manifest : Manifest} {l1 : Multimap}
    (hRoot : multimapRoot l1 = manifest.treeRoot)
    (hVal : isValid l1 = true)
    {hc : Hotcache} {fetchShard : Digest → Option (List Record)}
    {ns keyPrefix : Bytes} {recs : List Record}
    (hHit : hotcachePrefixScan manifest hc fetchShard ns keyPrefix = some recs) :
    recs = prefixScan l1 ns keyPrefix ∨
      Blake3.CollidesIn Blake3.hash256
        (hotcachePrefixScanPreimages hc fetchShard ns keyPrefix)
        (multimapPreimages l1) := by
  unfold hotcachePrefixScan at hHit
  split at hHit
  · cases hHit
  · rename_i hGuardOk
    simp only [Bool.or_eq_true, bne_iff_ne, Bool.not_eq_true', not_or,
      Decidable.not_not, Bool.not_eq_false] at hGuardOk
    have hTreeEq : shardTreeRoot hc.shards = multimapRoot l1 :=
      hGuardOk.1.1.1.1.2.trans hRoot.symm
    have hHcLayoutVal : hotcacheLayout.Valid hc :=
      ((hotcacheWellFormed_iff hc).mp hGuardOk.1.1.2).1
    rcases hotcache_shards_authenticated_by_treeRoot_or_collides hHcLayoutVal hVal hTreeEq with
      hShardsEq | hCol
    · dsimp only at hHit
      let p : Record → Bool := fun r => r.rkey.ns == ns && Store.bytesPrefix keyPrefix r.rkey.key
      cases hFetch : fetchMatchingShards fetchShard p
          (hc.shards.filter fun z => z.overlapsPrefix ns keyPrefix) with
      | none => rw [hFetch] at hHit; cases hHit
      | some fetched =>
        rw [hFetch] at hHit
        dsimp only at hHit
        split at hHit
        · cases hHit
          have hFetchAuth : fetchMatchingShards fetchShard p
              (((prollyLeafShards l1).map Prod.fst).filter fun z => z.overlapsPrefix ns keyPrefix) =
              some recs := by
            rw [← hShardsEq]; exact hFetch
          rcases fetchMatchingShards_sound_untrusted fetchShard p
              (fun z => z.overlapsPrefix ns keyPrefix) l1 hVal
              (zoneShardMeta_overlapsPrefix_of_contains ns keyPrefix) hFetchAuth with hEq | hCol2
          · exact .inl hEq
          · exact .inr (hCol2.mono
              (fun _ hx => List.mem_append_right _ (hShardsEq.symm ▸ hx))
              (fun _ hy => List.mem_append_left _ hy))
        · cases hHit
    · exact .inr (hCol.mono
        (fun _ hx => List.mem_append_left _ hx)
        (fun _ hy => List.mem_append_right _ hy))

/-- **External Hotcache Prefix-Scan Equivalence (`hotcachePrefixScan_exact`):**
For ANY canonical, valid multimap `m` with `multimapRoot m = manifest.treeRoot`,
ANY `bloomBits > 0`, ANY wire-valid built Hotcache committed in
`manifest.hotcacheHash`, ANY faithful external `fetchShard` serving every
`(nid, chunk)` produced by `buildHotcacheWithShards`, and ANY `(ns, keyPrefix)`:
`hotcachePrefixScan manifest hc fetchShard ns keyPrefix = some (prefixScan m ns keyPrefix)`! -/
theorem hotcachePrefixScan_exact (manifest : Manifest) (m : Multimap)
    (hCan : isCanonical m = true)
    (hValid : isValid m = true)
    (hRoot : multimapRoot m = manifest.treeRoot)
    {bloomBits : Nat} (pos : 0 < bloomBits) (shardSize : Nat := multimapProfile.limit)
    (hHcValid : hotcacheLayout.Valid (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1)
    (hHcHash : hotcacheDigest (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1 =
      manifest.hotcacheHash)
    {fetchShard : Digest → Option (List Record)}
    (hStore : ∀ p ∈ (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).2,
      fetchShard p.1 = some p.2)
    (ns keyPrefix : Bytes) :
    hotcachePrefixScan manifest (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1
        fetchShard ns keyPrefix =
      some (prefixScan m ns keyPrefix) := by
  have hLenB : (buildBloom bloomBits m).length = bloomBits := buildBloom_length bloomBits m
  have hNe0 : (bloomBits == 0) = false := beq_false_of_ne (by omega)
  have hHcWf : hotcacheWellFormed (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1 = true :=
    (hotcacheWellFormed_iff _).mpr ⟨hHcValid,
      buildHotcacheWithShards_shardsOrdered manifest.treeRoot hCan hValid bloomBits shardSize⟩
  have hShardRoot : shardTreeRoot (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1.shards =
      manifest.treeRoot := hRoot
  unfold hotcachePrefixScan
  rw [hHcHash, hHcWf, hShardRoot]
  unfold buildHotcacheWithShards
  simp only [bne_self_eq_false, hNe0, hLenB, Bool.not_true, Bool.or_self,
    Bool.false_eq_true, ite_false]
  let p : Record → Bool := fun r => r.rkey.ns == ns && Store.bytesPrefix keyPrefix r.rkey.key
  have hCoversOverlaps := zoneShardMeta_overlapsPrefix_of_contains ns keyPrefix
  have aux : ∀ (pairs : List (ZoneShardMeta × List Record)),
      (∀ pair ∈ pairs,
        fetchShard pair.1.nodeId = some pair.2 ∧
        isValid pair.2 = true ∧
        shardDigest pair.2 = pair.1.nodeId ∧
        ∀ r ∈ pair.2, pair.1.contains (compositeKey r.rkey.ns r.rkey.key) = true) →
      fetchMatchingShards fetchShard p
        ((pairs.map Prod.fst).filter fun z => z.overlapsPrefix ns keyPrefix) =
      some ((pairs.map Prod.snd).flatten.filter p) := by
    intro pairs
    induction pairs with
    | nil => intro _; simp [fetchMatchingShards]
    | cons pair rest ih =>
      intro hAll
      have ⟨hFetch, hValP, hDig, hCov⟩ := hAll pair List.mem_cons_self
      have hRest := ih fun q hq => hAll q (List.mem_cons_of_mem _ hq)
      simp only [List.map_cons, List.filter_cons, List.flatten_cons, List.filter_append]
      by_cases hC : pair.1.overlapsPrefix ns keyPrefix = true
      · simp only [hC, ite_true, fetchMatchingShards, hFetch, hRest, hValP, hDig,
          beq_self_eq_true, Bool.and_self]
      · have hEmpty : pair.2.filter p = [] := by
          apply List.filter_eq_nil_iff.mpr
          intro r hr
          cases hp : p r with
          | false => exact Bool.false_ne_true
          | true => exact absurd (hCoversOverlaps pair.1 r hp (hCov r hr)) hC
        simp only [hC, hEmpty, List.nil_append]
        exact hRest
  have hPairsOk : ∀ pair ∈ prollyLeafShards m,
      fetchShard pair.1.nodeId = some pair.2 ∧
      isValid pair.2 = true ∧
      shardDigest pair.2 = pair.1.nodeId ∧
      ∀ r ∈ pair.2, pair.1.contains (compositeKey r.rkey.ns r.rkey.key) = true := by
    intro pair hPair
    obtain ⟨chunk, _, hMake⟩ := List.mem_filterMap.mp hPair
    have hF : fetchShard pair.1.nodeId = some pair.2 :=
      hStore (pair.1.nodeId, pair.2) (List.mem_map.mpr ⟨pair, hPair, rfl⟩)
    cases chunk with
    | nil => cases hMake
    | cons hd tl =>
      have hBase := makeZoneShardPairWith_covers hMake List.mem_cons_self
      refine ⟨hF, prollyLeafShardsWith_chunk_isValid hValid hPair, ?_, fun r hr => ?_⟩
      · rw [hBase.2.2]; exact hBase.2.1.symm
      · rw [hBase.2.2] at hr
        exact (makeZoneShardPairWith_covers hMake hr).1
  rw [aux _ hPairsOk, prollyLeafShards, prollyLeafShards_flatten]
  have hCanScan : isCanonical (m.filter p) = true :=
    isCanonical_iff.mpr (prefixScan_canonical (isCanonical_iff.mp hCan) ns keyPrefix)
  simp [hCanScan, prefixScan, p]

/-! ## Server-Time Compaction Lease (`leases/compact`) & Bootstrappable Non-Deleting Ops -/

/-- Compaction daemon lease stored at `leases/compact`, aligned with
`Format.Records.Lease` (16-byte `store` UUID, `holder`, monotonic `epoch`,
`expiresAt`, safety `margin`) and anchored strictly to object-store server time
`storeNow`. -/
structure CompactLease where
  /-- 16-byte UUID of the Terrane store (`STORE` record). -/
  store : Bytes
  /-- Current lease holder identifier. -/
  holder : Bytes
  /-- Strictly monotonic compactor epoch (`compactor_epoch`). -/
  epoch : Nat
  /-- Expiry timestamp in object-store server time (`store_now`). -/
  expiresAt : Nat
  /-- Safety renewal margin (seconds) before expiry when holder must stop acting. -/
  margin : Nat
  deriving DecidableEq, Repr

/-- Well-formedness of a compaction lease: 16B store UUID, valid UTF-8 holder
with `< Cbor.limit` length, strictly positive `margin`, and CBOR `< Cbor.limit`
bounds on all numeric fields. -/
def CompactLease.wellFormed (lease : CompactLease) : Bool :=
  (lease.store.length == 16) && validUtf8 lease.holder &&
    decide (lease.holder.length < Cbor.limit) &&
    decide (0 < lease.margin) &&
    decide (lease.epoch < Cbor.limit) &&
    decide (lease.expiresAt < Cbor.limit) &&
    decide (lease.margin < Cbor.limit)

/-- Whether `lease` is expired according to the object store's server clock
`storeNow`. -/
def CompactLease.expired (lease : CompactLease) (storeNow : Nat) : Bool :=
  decide (lease.expiresAt ≤ storeNow)

/-- Whether `leases/compact` is vacant for `store` at `storeNow`, mirroring
`Format.Records.vacant`: absent, naming a **foreign** store UUID (bucket copy +
`restore`!), OR expired under `storeNow`. -/
def CompactLease.vacant (store : Bytes) (storeNow : Nat) : Option CompactLease → Bool
  | none => true
  | some old => (old.store != store) || old.expired storeNow

/-- Whether `holder` at `epoch` for `store` currently holds a live lease with
safety margin remaining at server time `storeNow`. -/
def CompactLease.permits (lease : CompactLease) (store holder : Bytes)
    (epoch storeNow : Nat) : Bool :=
  lease.store == store && lease.holder == holder && lease.epoch == epoch &&
    decide (storeNow + lease.margin < lease.expiresAt)

/-- Lease takeover on `leases/compact`: requires 16B `store`, `validUtf8 newHolder`
with `< Cbor.limit` length, `0 < margin < term`, and `< Cbor.limit` bounds.
Accepts `observedMaxEpoch` (highest `compactorEpoch` listed in `manifests/`):
- When `current = none` (fresh store or post-`restoreCatalogLease`), initializes
  `epoch := observedMaxEpoch + 1` (preventing a restored store with
  `compactorEpoch > 1` from resetting to `epoch = 1` and bricking compaction!).
- When `current = some old`, mirrors `Format.Records.vacant` (allowing immediate
  takeover when `old.store != store`) and advances
  `epoch := max old.epoch observedMaxEpoch + 1` (checked `< Cbor.limit`). -/
def takeoverLease (store : Bytes) (current : Option CompactLease) (newHolder : Bytes)
    (storeNow term margin observedMaxEpoch : Nat) : Option CompactLease :=
  if store.length != 16 || !validUtf8 newHolder || Cbor.limit ≤ newHolder.length ||
     margin == 0 || term ≤ margin || Cbor.limit ≤ storeNow + term then none
  else
    match current with
    | none =>
      if observedMaxEpoch + 1 < Cbor.limit then
        some ⟨store, newHolder, observedMaxEpoch + 1, storeNow + term, margin⟩
      else none
    | some old =>
      let nextEp := max old.epoch observedMaxEpoch + 1
      if CompactLease.vacant store storeNow (some old) && decide (nextEp < Cbor.limit) then
        some ⟨store, newHolder, nextEp, storeNow + term, margin⟩
      else
        none

/-- Lease renewal by the active holder preserves `epoch` and extends `expiresAt`
monotonically (`current.expiresAt ≤ storeNow + term`) using `storeNow`. -/
def renewLease (current : CompactLease) (store holder : Bytes) (epoch storeNow term : Nat) :
    Option CompactLease :=
  if current.margin == 0 || term ≤ current.margin ||
     storeNow + term < current.expiresAt || Cbor.limit ≤ storeNow + term then none
  else if current.permits store holder epoch storeNow then
    some { current with expiresAt := storeNow + term }
  else
    none

/-- Renewal never shortens `expiresAt` and preserves `epoch`. -/
theorem renewLease_monotone {current next : CompactLease} {store holder : Bytes}
    {epoch storeNow term : Nat}
    (renewed : renewLease current store holder epoch storeNow term = some next) :
    next.epoch = current.epoch ∧ current.expiresAt ≤ next.expiresAt := by
  unfold renewLease at renewed
  split at renewed
  · cases renewed
  · rename_i hOk
    split at renewed
    · cases renewed
      simp only [Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq, not_or] at hOk
      have hGe : ¬ (storeNow + term < current.expiresAt) := hOk.1.2
      exact ⟨rfl, Nat.le_of_not_lt hGe⟩
    · cases renewed

/-- Takeover strictly increases `compactor_epoch` above BOTH `old.epoch` AND
`observedMaxEpoch`, enforces `0 < margin < term`, validates `newHolder`, and
produces a `wellFormed` lease. -/
theorem lease_epoch_monotone {store newHolder : Bytes} {old next : CompactLease}
    {storeNow term margin observedMaxEpoch : Nat}
    (taken : takeoverLease store (some old) newHolder storeNow term margin observedMaxEpoch = some next) :
    (old.store ≠ store ∨ old.expiresAt ≤ storeNow) ∧ old.epoch < next.epoch ∧
      observedMaxEpoch < next.epoch ∧ 0 < margin ∧ margin < term ∧ next.wellFormed = true := by
  simp only [takeoverLease] at taken
  split at taken
  · cases taken
  · rename_i hParams
    split at taken
    · rename_i hCond
      cases taken
      simp only [CompactLease.vacant, Bool.and_eq_true, Bool.or_eq_true, bne_iff_ne,
        CompactLease.expired, decide_eq_true_eq] at hCond
      simp only [Bool.or_eq_true, bne_iff_ne, beq_iff_eq, Bool.not_eq_true',
        decide_eq_true_eq, not_or] at hParams
      have hStoreLen : store.length = 16 := Decidable.of_not_not hParams.1.1.1.1.1
      have hValidH : validUtf8 newHolder = true := by
        cases hv : validUtf8 newHolder <;> simp_all
      have hHolderLt : newHolder.length < Cbor.limit := by omega
      have hMarPos : 0 < margin := by omega
      have hTermGt : margin < term := by omega
      have hExpLt : storeNow + term < Cbor.limit := by omega
      have hGtOld : old.epoch < max old.epoch observedMaxEpoch + 1 := by omega
      have hGtObs : observedMaxEpoch < max old.epoch observedMaxEpoch + 1 := by omega
      refine ⟨hCond.1, hGtOld, hGtObs, hMarPos, hTermGt, ?_⟩
      simp [CompactLease.wellFormed, hStoreLen, hValidH, hHolderLt, hMarPos, hCond.2, hExpLt,
        show margin < Cbor.limit by omega]
    · cases taken

/-- **Restored Store Never Resets `compactorEpoch`:** After `restoreCatalogLease`
clears `leases/compact` (`current = none`), `takeoverLease` initializes
`epoch = observedMaxEpoch + 1 > observedMaxEpoch` rather than resetting to `1`. -/
theorem restored_store_takeover_exceeds_observed_epoch {store newHolder : Bytes}
    {storeNow term margin observedMaxEpoch : Nat} {next : CompactLease}
    (taken : takeoverLease store none newHolder storeNow term margin observedMaxEpoch = some next) :
    next.epoch = observedMaxEpoch + 1 ∧ observedMaxEpoch < next.epoch ∧ next.wellFormed = true := by
  simp only [takeoverLease] at taken
  split at taken
  · cases taken
  · rename_i hParams
    split at taken
    · rename_i hEpLt
      cases taken
      simp only [Bool.or_eq_true, bne_iff_ne, beq_iff_eq, Bool.not_eq_true',
        decide_eq_true_eq, not_or] at hParams
      have hStoreLen : store.length = 16 := Decidable.of_not_not hParams.1.1.1.1.1
      have hValidH : validUtf8 newHolder = true := by
        cases hv : validUtf8 newHolder <;> simp_all
      have hHolderLt : newHolder.length < Cbor.limit := by omega
      have hMarPos : 0 < margin := by omega
      have hTermGt : margin < term := by omega
      have hExpLt : storeNow + term < Cbor.limit := by omega
      refine ⟨rfl, Nat.lt_succ_self _, ?_⟩
      simp [CompactLease.wellFormed, hStoreLen, hValidH, hHolderLt, hMarPos, hEpLt, hExpLt,
        show margin < Cbor.limit by omega]
    · cases taken

/-- **Foreign Compaction Lease Is Immediately Vacant (Bucket Copy + `restore`):**
If `old.store ≠ store`, `takeoverLease` succeeds immediately without waiting for
`old.expiresAt`, advancing past `max old.epoch observedMaxEpoch`! -/
theorem foreign_compact_lease_vacant {store newHolder : Bytes} {old : CompactLease}
    {storeNow term margin observedMaxEpoch : Nat}
    (foreign : old.store ≠ store)
    (hStore : store.length = 16) (hHolder : validUtf8 newHolder = true)
    (hHolderLt : newHolder.length < Cbor.limit)
    (hMarPos : 0 < margin) (hTermGt : margin < term)
    (hExpLt : storeNow + term < Cbor.limit)
    (hEpLt : max old.epoch observedMaxEpoch + 1 < Cbor.limit) :
    takeoverLease store (some old) newHolder storeNow term margin observedMaxEpoch =
      some ⟨store, newHolder, max old.epoch observedMaxEpoch + 1, storeNow + term, margin⟩ := by
  have hMarNe0 : (margin == 0) = false := beq_false_of_ne (by omega)
  have hNotLeM : ¬ (term ≤ margin) := by omega
  have hNotLeH : ¬ (Cbor.limit ≤ newHolder.length) := by omega
  have hNotLeE : ¬ (Cbor.limit ≤ storeNow + term) := by omega
  have hBne : (old.store != store) = true := bne_iff_ne.mpr foreign
  simp [takeoverLease, CompactLease.vacant, hStore, hHolder, hMarNe0, hNotLeM, hNotLeH,
    hNotLeE, hBne, hEpLt]

/-- A live lease belonging to the SAME store under `storeNow` cannot be taken
over by another compactor. -/
theorem live_lease_blocks_takeover {store newHolder : Bytes} {old : CompactLease}
    {storeNow term margin observedMaxEpoch : Nat}
    (sameStore : old.store = store) (live : storeNow < old.expiresAt) :
    takeoverLease store (some old) newHolder storeNow term margin observedMaxEpoch = none := by
  have hNotExp : old.expired storeNow = false := by
    simp [CompactLease.expired, Nat.not_le_of_gt live]
  unfold takeoverLease
  split
  · rfl
  · simp [CompactLease.vacant, sameStore, hNotExp]

/-- Catalog restore step complementing `Format.Records.restore` (leaving
`Format.Records.restore` untouched): clears the copied per-domain
`<domain>/leases/compact` key in raw byte-keyed buckets so the restored store
starts with no stale compaction lease for `domain`. -/
def restoreCatalogLease (bucket : Store.Bucket Bytes Bytes) (domain : Domain) :
    Store.Bucket Bytes Bytes :=
  (bucket.apply (.delete (compactLeaseKey domain))).2

theorem restoreCatalogLease_clears (bucket : Store.Bucket Bytes Bytes) (domain : Domain) :
    (restoreCatalogLease bucket domain).entries (compactLeaseKey domain) = none := by
  simp [restoreCatalogLease, Store.Bucket.apply]

/-- Recognizes any valid per-domain compaction lease key `<domain>/leases/compact`. -/
def isCompactLeaseKey (k : Bytes) : Bool :=
  match CatalogKey.parse k with
  | some (.compactLease _) => true
  | _ => false

/-- Complete catalog restore cleanup helper complementing `Format.Records.restore`
(which remains untouched): clears EVERY per-domain `<domain>/leases/compact`,
all copied `gc/trash-wal/` WAL delta-pack tombstones, all copied `gc/trash-meta/`
catalog metadata tombstones, and all copied `gc/quarantine-wal/` WAL quarantine
markers from a restored raw byte-keyed bucket so stale compaction leases,
tombstones, and quarantine markers from the source store cannot persist into the
restored store. -/
def restoreCatalog (bucket : Store.Bucket Bytes Bytes) : Store.Bucket Bytes Bytes :=
  { bucket with
    entries := fun k =>
      if isCompactLeaseKey k || Store.bytesPrefix walTrashPrefix k ||
         Store.bytesPrefix metaTrashPrefix k || Store.bytesPrefix walQuarantinePrefix k then none
      else bucket.entries k }

theorem restoreCatalog_clears_lease (bucket : Store.Bucket Bytes Bytes) {domain : Domain}
    (vd : Format.Keys.domainValid domain = true) :
    (restoreCatalog bucket).entries (compactLeaseKey domain) = none := by
  have hRender : (CatalogKey.compactLease domain).render = compactLeaseKey domain := rfl
  have hParse : CatalogKey.parse (compactLeaseKey domain) = some (.compactLease domain) := by
    rw [← hRender]
    exact CatalogKey.parse_render vd
  simp [restoreCatalog, isCompactLeaseKey, hParse]

private theorem bytesPrefix_append (p q : Bytes) : Store.bytesPrefix p (p ++ q) = true := by
  induction p with
  | nil => simp [Store.bytesPrefix]
  | cons x xs ih => simp [Store.bytesPrefix, ih]

theorem restoreCatalog_clears_wal_tombstones (bucket : Store.Bucket Bytes Bytes)
    (domain : Domain) (writer : Bytes) (packId : Digest) (nonce : Bytes) :
    (restoreCatalog bucket).entries
      (Format.Keys.render (.walTombstone domain writer packId nonce)) = none := by
  have hEq : Format.Keys.render (.walTombstone domain writer packId nonce) =
      walTrashPrefix ++ SlashPath.join (domainParts domain ++ [writer, packStem packId nonce]) := by
    unfold Format.Keys.render Format.Keys.Key.parts walTrashPrefix listPrefix
    cases domain <;> simp [domainParts, SlashPath.join, List.append_assoc]
  have hPre : Store.bytesPrefix walTrashPrefix
      (Format.Keys.render (.walTombstone domain writer packId nonce)) = true := by
    rw [hEq]; exact bytesPrefix_append walTrashPrefix _
  simp [restoreCatalog, hPre]

theorem restoreCatalog_clears_meta_tombstones (bucket : Store.Bucket Bytes Bytes)
    (domain : Domain) (id : Digest) :
    (restoreCatalog bucket).entries
      (Format.Keys.render (.metaTombstone domain id)) = none := by
  have hEq : Format.Keys.render (.metaTombstone domain id) =
      metaTrashPrefix ++ SlashPath.join (domainParts domain ++ [hexId id]) := by
    unfold Format.Keys.render Format.Keys.Key.parts metaTrashPrefix listPrefix
    cases domain <;> simp [domainParts, SlashPath.join, List.append_assoc]
  have hPre : Store.bytesPrefix metaTrashPrefix
      (Format.Keys.render (.metaTombstone domain id)) = true := by
    rw [hEq]; exact bytesPrefix_append metaTrashPrefix _
  simp [restoreCatalog, hPre]

theorem restoreCatalog_clears_wal_quarantines (bucket : Store.Bucket Bytes Bytes)
    (domain : Domain) (writer : Bytes) (seq : Nat) :
    (restoreCatalog bucket).entries
      (Format.Keys.render (.walQuarantine domain writer seq)) = none := by
  have hEq : Format.Keys.render (.walQuarantine domain writer seq) =
      walQuarantinePrefix ++ SlashPath.join (domainParts domain ++ [writer, seqText seq]) := by
    unfold Format.Keys.render Format.Keys.Key.parts walQuarantinePrefix listPrefix
    cases domain <;> simp [domainParts, SlashPath.join, List.append_assoc]
  have hPre : Store.bytesPrefix walQuarantinePrefix
      (Format.Keys.render (.walQuarantine domain writer seq)) = true := by
    rw [hEq]; exact bytesPrefix_append walQuarantinePrefix _
  simp [restoreCatalog, hPre]

theorem restoreCatalog_preserves_other (bucket : Store.Bucket Bytes Bytes) {k : Bytes}
    (hNotLease : isCompactLeaseKey k = false)
    (hNotWalTrash : Store.bytesPrefix walTrashPrefix k = false)
    (hNotMetaTrash : Store.bytesPrefix metaTrashPrefix k = false)
    (hNotWalQuar : Store.bytesPrefix walQuarantinePrefix k = false) :
    (restoreCatalog bucket).entries k = bucket.entries k := by
  simp [restoreCatalog, hNotLease, hNotWalTrash, hNotMetaTrash, hNotWalQuar]

/-- Storage operations the optional maintenance/compaction daemon may emit.
Every write operation carries an explicit `domain : Domain` and renders a
canonical key strictly under `<domain>/` (enabling prefix-scoped `ScopedStore`
compactors without raw string keys), includes bootstrap creates for fresh
stores, and intentionally has NO `delete` constructor (strict decoupling from
GC). -/
inductive CompactorOp where
  | read (key : Bytes)
  | writeImmutablePack (domain : Domain) (packId : Digest) (nonce payload : Bytes)
  | writeImmutablePackIndex (domain : Domain) (packId : Digest) (nonce payload : Bytes)
  | writeHotcache (domain : Domain) (digest : Digest) (payload : Bytes)
  | writeShard (domain : Domain) (nodeId : Digest) (payload : Bytes)
  | writePackDir (domain : Domain) (nodeId : Digest) (payload : Bytes)
  | writeSnapshot (domain : Domain) (epoch seq : Nat) (payload : Bytes)
  | createTimestamp (domain : Domain) (payload : Bytes)
  | refreshTimestamp (domain : Domain) (tag : Nat) (payload : Bytes)
  | commitManifest (domain : Domain) (epoch seq : Nat) (payload : Bytes)
  | createLatestHint (domain : Domain) (payload : Bytes)
  | updateLatestHint (domain : Domain) (tag : Nat) (payload : Bytes)
  | createLease (domain : Domain) (payload : Bytes)
  | swapLease (domain : Domain) (tag : Nat) (payload : Bytes)
  deriving DecidableEq, Repr

/-- Translates one `CompactorOp` into its underlying object-store `Request`. -/
def CompactorOp.toRequest : CompactorOp → Store.Request Bytes Bytes
  | .read k => .get k
  | .writeImmutablePack d pid nonce p => .create (Format.Keys.render (.pack d pid nonce)) p
  | .writeImmutablePackIndex d pid nonce p => .create (Format.Keys.render (.index d pid nonce)) p
  | .writeHotcache d dig p => .create (CatalogKey.hotcache d dig).render p
  | .writeShard d nid p => .create (CatalogKey.hotcacheShard d nid).render p
  | .writePackDir d nid p => .create (CatalogKey.packDir d nid).render p
  | .writeSnapshot d epoch seq p => .create (CatalogKey.snapshot d epoch seq).render p
  | .createTimestamp d p => .create (CatalogKey.timestamp d).render p
  | .refreshTimestamp d tag p => .swap (CatalogKey.timestamp d).render tag p
  | .commitManifest d epoch seq p => .create (manifestKey d epoch seq) p
  | .createLatestHint d p => .create (latestHintKey d) p
  | .updateLatestHint d tag p => .swap (latestHintKey d) tag p
  | .createLease d p => .create (compactLeaseKey d) p
  | .swapLease d tag p => .swap (compactLeaseKey d) tag p

/-- Target key touched by a `Store.Request`. -/
def requestKey {κ ν : Type} : Store.Request κ ν → κ
  | .get k | .create k _ | .swap k _ _ | .delete k => k

/-- Domain written by a `CompactorOp` (`none` only for read-only `.read`). -/
def CompactorOp.writeDomain? : CompactorOp → Option Domain
  | .read _ => none
  | .writeImmutablePack d _ _ _ | .writeImmutablePackIndex d _ _ _
  | .writeHotcache d _ _ | .writeShard d _ _ | .writePackDir d _ _
  | .writeSnapshot d _ _ _ | .createTimestamp d _ | .refreshTimestamp d _ _
  | .commitManifest d _ _ _ | .createLatestHint d _ | .updateLatestHint d _ _
  | .createLease d _ | .swapLease d _ _ => some d

private theorem join_domain_prefix (d : Domain) (rest : List Bytes) (hNe : rest ≠ []) :
    Store.bytesPrefix (SlashPath.join (domainParts d) ++ [0x2F]) (SlashPath.join (domainParts d ++ rest)) = true := by
  have hJoin : SlashPath.join (domainParts d ++ rest) =
      (SlashPath.join (domainParts d) ++ [0x2F]) ++ SlashPath.join rest := by
    cases rest with
    | nil => exact absurd rfl hNe
    | cons r rs =>
      cases d <;> simp [domainParts, SlashPath.join, List.append_assoc]
  rw [hJoin]
  exact Store.bytesPrefix_append _ _

/-- **Type-Enforced Domain Confinement of Compactor Writes:** Every write
`CompactorOp` targeting domain `d` writes exclusively to a key starting with
`<d>/` (`SlashPath.join (domainParts d) ++ [0x2F]`), so a prefix-scoped `ScopedStore`
compactor for domain `d` never touches global keys or another domain's prefix. -/
theorem compactor_op_domain_confined {op : CompactorOp} {d : Domain}
    (hDom : op.writeDomain? = some d) :
    Store.bytesPrefix (SlashPath.join (domainParts d) ++ [0x2F]) (requestKey op.toRequest) = true := by
  cases op with
  | read _ => cases hDom
  | writeImmutablePack d' _ _ _ | writeImmutablePackIndex d' _ _ _
  | writeHotcache d' _ _ | writeShard d' _ _ | writePackDir d' _ _
  | writeSnapshot d' _ _ _ | createTimestamp d' _ | refreshTimestamp d' _ _
  | createLease d' _ | swapLease d' _ _ =>
    cases hDom
    exact join_domain_prefix d _ (by simp [CatalogKey.relParts])
  | commitManifest d' epoch seq _ =>
    cases hDom
    dsimp only [CompactorOp.toRequest, requestKey, manifestKey, manifestsPrefix]
    have hEq : (SlashPath.join (domainParts d ++ [manifestsPart]) ++ [0x2F]) ++ seqText epoch ++
        [0x2D] ++ seqText seq ++ manifestSuffix =
        (SlashPath.join (domainParts d) ++ [0x2F]) ++
          (manifestsPart ++ [0x2F] ++ seqText epoch ++ [0x2D] ++ seqText seq ++ manifestSuffix) := by
      cases d <;> simp [domainParts, SlashPath.join, List.append_assoc]
    rw [hEq]
    exact Store.bytesPrefix_append _ _
  | createLatestHint d' _ | updateLatestHint d' _ _ =>
    cases hDom
    dsimp only [CompactorOp.toRequest, requestKey, latestHintKey, manifestsPrefix]
    have hEq : (SlashPath.join (domainParts d ++ [manifestsPart]) ++ [0x2F]) ++ latestPart =
        (SlashPath.join (domainParts d) ++ [0x2F]) ++ (manifestsPart ++ [0x2F] ++ latestPart) := by
      cases d <;> simp [domainParts, SlashPath.join, List.append_assoc]
    rw [hEq]
    exact Store.bytesPrefix_append _ _

/-- Whether a `Store.Request` is a `delete`. -/
def isDelete {κ ν : Type} : Store.Request κ ν → Bool
  | .delete _ => true
  | _ => false

/-- **Strict Decoupling of Compaction from Deletion:** No operation emitted by
the compaction daemon (including pack, index, Hotcache, shard, Snapshot,
Timestamp, and bootstrap lease creates) is ever `Request.delete`. -/
theorem compactor_never_deletes (op : CompactorOp) : isDelete op.toRequest = false := by
  cases op <;> rfl

/-- Applying any compaction operation preserves the existence of every
previously existing object-store key. -/
theorem compactor_preserves_existing (bucket : Store.Bucket Bytes Bytes) (op : CompactorOp)
    {k : Bytes} (present : (bucket.entries k).isSome = true) :
    ((bucket.apply op.toRequest).2.entries k).isSome = true := by
  cases op with
  | read _ =>
    simp only [CompactorOp.toRequest, Store.Bucket.apply]; split <;> exact present
  | writeImmutablePack _ _ _ _ | writeImmutablePackIndex _ _ _ _ | writeHotcache _ _ _
  | writeShard _ _ _ | writePackDir _ _ _ | writeSnapshot _ _ _ _ | createTimestamp _ _
  | commitManifest _ _ _ _ | createLatestHint _ _ | createLease _ _ =>
    simp only [CompactorOp.toRequest, Store.Bucket.apply]
    split
    · exact present
    · simp only [Store.Bucket.write]; split <;> first | rfl | exact present
  | refreshTimestamp _ _ _ | updateLatestHint _ _ _ | swapLease _ _ _ =>
    simp only [CompactorOp.toRequest, Store.Bucket.apply]
    split
    · split
      · simp only [Store.Bucket.write]; split <;> first | rfl | exact present
      · exact present
    · exact present

/-! ## Bridging `Wal.AttributedEntry` to `Multimap` & `KeyCompatible` Proof -/

/-- Converts a provenance-attributed WAL entry into a canonical `Multimap.Record`,
parameterized over the byte-string hash `h` used for `variantId`. -/
def recordOfAttributedWith (h : Bytes → Bytes) (hash : Hash) (authScheme : Authz.Scheme)
    (ae : Wal.AttributedEntry) : Record :=
  let tokId := ae.token.id hash authScheme
  let vid := Wal.computeVariantIdWith h ae.domain tokId ae.entry
  let uph := Wal.computeUnsignedPayloadHash ae.domain ae.entry
  ⟨⟨ae.entry.ns, ae.entry.key, vid⟩,
    ⟨ae.entry.contentId, uph, tokId, ae.entry.metadata,
      sortLabels ae.token.root.claims, ae.effectiveAttestedAt, ae.entry.kind⟩⟩

/-- Converts a provenance-attributed WAL entry (from `Wal.scanWriterChain`)
into a canonical `Multimap.Record`, deriving `variantId` and
`unsignedPayloadHash` deterministically and preserving issuer-signed root
`originClaims` + bounded `effectiveAttestedAt`. -/
def recordOfAttributed (hash : Hash) (authScheme : Authz.Scheme) (ae : Wal.AttributedEntry) :
    Record :=
  recordOfAttributedWith Blake3.hash256 hash authScheme ae

/-- Exact `variantId` hash preimage for a provenance-attributed WAL entry. -/
def variantIdPreimageOf (hash : Hash) (authScheme : Authz.Scheme) (ae : Wal.AttributedEntry) :
    Bytes :=
  Wal.variantIdDomain ++ 0x00 :: Cbor.encode (.array [Format.Token.domainValue ae.domain,
    .bytes (ae.token.id hash authScheme).bytes, Wal.entryValue ae.entry])

private theorem domainValue_wellFormed : {d : Domain} → Format.Token.domainValid d = true →
    (Format.Token.domainValue d).wellFormed = true
  | .public, _ => by simp [Format.Token.domainValue, Cbor.Value.wellFormed, Cbor.limit]
  | .private name, hd => by
    have hUtf8 := Domains.Domain.valid_utf8Name hd
    simp only [validUtf8Name, validName, Bool.and_eq_true, decide_eq_true_eq] at hUtf8
    simp only [Format.Token.domainValue, Cbor.Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨by unfold Cbor.limit; omega, hUtf8.1.2⟩

/-- **Non-Vacuous `KeyCompatible` Under `Blake3.HashInjective h`:**
Under any injective byte-string hash `h`, if two attributed WAL entries with
valid domains, representable token IDs, and well-formed CBOR entry values
produce records with the same `RecordKey`, their immutable `EntryValue` fields
`(contentId, unsignedPayloadHash, writerTokenId, metadata)` are identical! -/
theorem recordOfAttributedWith_compatible {h : Bytes → Bytes} (hinj : Blake3.HashInjective h)
    {hash : Hash} {authScheme : Authz.Scheme} {a b : Wal.AttributedEntry}
    (da : Format.Token.domainValid a.domain = true) (db : Format.Token.domainValid b.domain = true)
    (ta : (a.token.id hash authScheme).bytes.length < Cbor.limit)
    (tb : (b.token.id hash authScheme).bytes.length < Cbor.limit)
    (ea : (Wal.entryValue a.entry).wellFormed = true) (eb : (Wal.entryValue b.entry).wellFormed = true)
    (sameKey : (recordOfAttributedWith h hash authScheme a).rkey =
      (recordOfAttributedWith h hash authScheme b).rkey) :
    (recordOfAttributedWith h hash authScheme a).val.Compatible
      (recordOfAttributedWith h hash authScheme b).val := by
  have hVid : Wal.computeVariantIdWith h a.domain (a.token.id hash authScheme) a.entry =
      Wal.computeVariantIdWith h b.domain (b.token.id hash authScheme) b.entry :=
    congrArg RecordKey.variantId sameKey
  unfold Wal.computeVariantIdWith Wal.domainHashWith at hVid
  have hPre := hinj (Digest.mk.inj hVid)
  have hTagNoZero : (0 : UInt8) ∉ Wal.variantIdDomain := by decide
  obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective hTagNoZero hTagNoZero hPre
  have hDomDepth : ∀ d : Domains.Domain, (Format.Token.domainValue d).depth = 1 := fun d => by
    cases d <;> rfl
  have hEntryDepth : ∀ e : Wal.WalEntry, (Wal.entryValue e).depth = 2 := fun e => by
    simp [Wal.entryValue, Cbor.Value.depth, Cbor.depthItems]
  have hWfA : (Cbor.Value.array [Format.Token.domainValue a.domain,
      .bytes (a.token.id hash authScheme).bytes, Wal.entryValue a.entry]).wellFormed = true := by
    simp only [Cbor.Value.wellFormed, Cbor.wellFormedItems, domainValue_wellFormed da, ea,
      Bool.and_eq_true, decide_eq_true_eq, List.length_cons, List.length_nil]
    refine ⟨⟨by unfold Cbor.limit; omega, ?_⟩, trivial, ta, trivial, trivial⟩
    simp only [Cbor.depthItems, Cbor.Value.depth, hDomDepth, hEntryDepth, Cbor.maxCborDepth]
    omega
  have hWfB : (Cbor.Value.array [Format.Token.domainValue b.domain,
      .bytes (b.token.id hash authScheme).bytes, Wal.entryValue b.entry]).wellFormed = true := by
    simp only [Cbor.Value.wellFormed, Cbor.wellFormedItems, domainValue_wellFormed db, eb,
      Bool.and_eq_true, decide_eq_true_eq, List.length_cons, List.length_nil]
    refine ⟨⟨by unfold Cbor.limit; omega, ?_⟩, trivial, tb, trivial, trivial⟩
    simp only [Cbor.depthItems, Cbor.Value.depth, hDomDepth, hEntryDepth, Cbor.maxCborDepth]
    omega
  have hVal := Cbor.encode_injective hWfA hWfB hEnc
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.bytes.injEq] at hVal
  obtain ⟨hDomVal, hTokBytes, hEntVal, _⟩ := hVal
  have hDomEq : a.domain = b.domain := by
    have hEq := congrArg Format.Token.domainOf hDomVal
    rw [Format.Token.domain_roundtrip da, Format.Token.domain_roundtrip db] at hEq
    exact Option.some.inj hEq
  have hTokEq : a.token.id hash authScheme = b.token.id hash authScheme := by
    cases ha : a.token.id hash authScheme; cases hb : b.token.id hash authScheme
    rw [ha, hb] at hTokBytes; exact congrArg Digest.mk hTokBytes
  unfold Wal.entryValue at hEntVal
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.bytes.injEq,
    Cbor.Value.uint.injEq] at hEntVal
  obtain ⟨hNs, hK, hCidBytes, hMeta, hAtt, hKindNat, _⟩ := hEntVal
  have hKindEq : a.entry.kind = b.entry.kind := EntryKind.toNat_injective hKindNat
  have hCidEq : a.entry.contentId = b.entry.contentId := by
    cases ha : a.entry.contentId; cases hb : b.entry.contentId
    rw [ha, hb] at hCidBytes; exact congrArg Digest.mk hCidBytes
  have hEntEq : a.entry = b.entry := by
    cases ha : a.entry; cases hb : b.entry
    rw [ha, hb] at hNs hK hCidEq hMeta hAtt hKindEq
    simp only at hNs hK hCidEq hMeta hAtt hKindEq
    subst hNs; subst hK; subst hCidEq; subst hMeta; subst hAtt; subst hKindEq; rfl
  refine ⟨hCidEq, ?_, hTokEq, hMeta, hKindEq⟩
  simp [recordOfAttributedWith, hDomEq, hEntEq]

/-- Exact-preimage collision corollary for concrete BLAKE3 `recordOfAttributed`:
equal `RecordKey`s either imply `Compatible` values or yield an explicit BLAKE3
collision between the two exact `variantId` preimages. -/
theorem recordOfAttributed_compatible {hash : Hash} {authScheme : Authz.Scheme}
    {a b : Wal.AttributedEntry}
    (da : Format.Token.domainValid a.domain = true) (db : Format.Token.domainValid b.domain = true)
    (ta : (a.token.id hash authScheme).bytes.length < Cbor.limit)
    (tb : (b.token.id hash authScheme).bytes.length < Cbor.limit)
    (ea : (Wal.entryValue a.entry).wellFormed = true) (eb : (Wal.entryValue b.entry).wellFormed = true)
    (sameKey : (recordOfAttributed hash authScheme a).rkey = (recordOfAttributed hash authScheme b).rkey) :
    (recordOfAttributed hash authScheme a).val.Compatible (recordOfAttributed hash authScheme b).val ∨
      Blake3.Collides Blake3.hash256
        (variantIdPreimageOf hash authScheme a) (variantIdPreimageOf hash authScheme b) := by
  have hVid : Wal.computeVariantId a.domain (a.token.id hash authScheme) a.entry =
      Wal.computeVariantId b.domain (b.token.id hash authScheme) b.entry :=
    congrArg RecordKey.variantId sameKey
  by_cases hPre : variantIdPreimageOf hash authScheme a = variantIdPreimageOf hash authScheme b
  · have hKeyId : (recordOfAttributedWith id hash authScheme a).rkey =
        (recordOfAttributedWith id hash authScheme b).rkey := by
      have hNs := congrArg RecordKey.ns sameKey
      have hK := congrArg RecordKey.key sameKey
      simp only [recordOfAttributed, recordOfAttributedWith] at hNs hK ⊢
      have hVidId : Wal.computeVariantIdWith id a.domain (a.token.id hash authScheme) a.entry =
          Wal.computeVariantIdWith id b.domain (b.token.id hash authScheme) b.entry :=
        congrArg Digest.mk hPre
      rw [hNs, hK, hVidId]
    exact .inl (recordOfAttributedWith_compatible Blake3.hashInjective_id da db ta tb ea eb hKeyId)
  · exact .inr ⟨hPre, Digest.mk.inj hVid⟩

/-- Logical catalog view computed by overlaying provenance-attributed L0 WAL
entries (from `Wal.scanWriterChain`) onto the compacted L1 multimap `l1`. -/
def overlayAttributed (hash : Hash) (authScheme : Authz.Scheme) (l1 : Multimap)
    (l0Entries : List Wal.AttributedEntry) : Multimap :=
  merge l1 (normalize (l0Entries.map (recordOfAttributed hash authScheme)))

/-- **Lazy Per-Key `overlayAttributed` Equivalence:** Looking up `(ns, key)` in
`overlayAttributed hash authScheme l1 l0Entries` equals merging ONLY `lookup l1
ns key` with the normalized L0 WAL entries matching `(ns, key)`! -/
theorem lookup_overlayAttributed_eq (hash : Hash) (authScheme : Authz.Scheme)
    {l1 : Multimap} (cl1 : Canonical l1) (l0Entries : List Wal.AttributedEntry) (ns key : Bytes) :
    lookup (overlayAttributed hash authScheme l1 l0Entries) ns key =
      merge (lookup l1 ns key)
        (normalize ((l0Entries.filter fun ae => ae.entry.ns == ns && ae.entry.key == key).map
          (recordOfAttributed hash authScheme))) := by
  unfold overlayAttributed
  rw [lookup_merge_eq cl1 (normalize_canonical _) ns key, lookup_normalize_eq]
  congr 2
  induction l0Entries with
  | nil => rfl
  | cons ae rest ih =>
    simp only [List.map_cons, List.filter_cons]
    have hPred : ((recordOfAttributed hash authScheme ae).rkey.ns == ns &&
        (recordOfAttributed hash authScheme ae).rkey.key == key) =
        (ae.entry.ns == ns && ae.entry.key == key) := rfl
    rw [hPred]
    split <;> simp [ih]

/-- **Lazy Prefix-Scan `overlayAttributed` Equivalence:** Scanning `(ns, keyPrefix)`
in `overlayAttributed hash authScheme l1 l0Entries` equals merging ONLY
`prefixScan l1 ns keyPrefix` with the normalized L0 WAL entries matching
`(ns, keyPrefix)`! -/
theorem prefixScan_overlayAttributed_eq (hash : Hash) (authScheme : Authz.Scheme)
    {l1 : Multimap} (cl1 : Canonical l1) (l0Entries : List Wal.AttributedEntry) (ns keyPrefix : Bytes) :
    prefixScan (overlayAttributed hash authScheme l1 l0Entries) ns keyPrefix =
      merge (prefixScan l1 ns keyPrefix)
        (normalize ((l0Entries.filter fun ae =>
          ae.entry.ns == ns && Store.bytesPrefix keyPrefix ae.entry.key).map
            (recordOfAttributed hash authScheme))) := by
  unfold overlayAttributed
  rw [prefixScan_merge_eq cl1 (normalize_canonical _) ns keyPrefix, prefixScan_normalize_eq]
  congr 2
  induction l0Entries with
  | nil => rfl
  | cons ae rest ih =>
    simp only [List.map_cons, List.filter_cons]
    have hPred : ((recordOfAttributed hash authScheme ae).rkey.ns == ns &&
        Store.bytesPrefix keyPrefix (recordOfAttributed hash authScheme ae).rkey.key) =
        (ae.entry.ns == ns && Store.bytesPrefix keyPrefix ae.entry.key) := rfl
    rw [hPred]
    split <;> simp [ih]

/-- Builds a sequential chain of single-entry `PulledSegment`s (one per entry in
`entries`), starting at `(startSeq, prevHash)` at server time `serverCreatedAt`. -/
def singleEntrySegments (sigScheme : Format.Commit.Scheme)
    (catalogId : Bytes) (domain : Domain) (writerId : Bytes)
    (startSeq : Nat) (prevHash : Digest) (baseL1Epoch : Nat)
    (token : Authz.Token) (secret : Bytes) (serverCreatedAt : Nat) :
    List Wal.WalEntry → List Wal.PulledSegment
  | [] => []
  | e :: rest =>
    let mb : Wal.MicroBatch := { entries := [e], deltaPacks := [], maxEntries := 1, maxBytes := 1 }
    let seg := mb.flushSegment sigScheme catalogId domain writerId
      startSeq prevHash baseL1Epoch token secret []
    let ps : Wal.PulledSegment := ⟨seg, startSeq, serverCreatedAt⟩
    ps :: singleEntrySegments sigScheme catalogId domain writerId
      (startSeq + 1) (Wal.segmentHash seg) baseL1Epoch token secret serverCreatedAt rest

/-- **Micro-Batch Overlay Equivalence (`microBatch_overlay_equiv`):**
Flushing `mb.entries` as ONE micro-batched `Wal.Segment` (1 S3 PUT, 1 Ed25519
signature) produces the EXACT same `overlayAttributed` multimap as flushing
`mb.entries` as `N` separate single-entry chained WAL segments at the same
`serverCreatedAt`! -/
theorem microBatch_overlay_equiv (hash : Hash) (authScheme : Authz.Scheme)
    (sigScheme : Format.Commit.Scheme) (l1 : Multimap)
    (mb : Wal.MicroBatch) (catalogId : Bytes) (domain : Domain) (writerId : Bytes)
    (startSeq : Nat) (prevHash : Digest) (baseL1Epoch : Nat)
    (token : Authz.Token) (secret : Bytes) (serverCreatedAt : Nat) :
    let batchedSeg := mb.flushSegment sigScheme catalogId domain writerId
      startSeq prevHash baseL1Epoch token secret []
    let batchedEntries := Wal.attributeSegment ⟨batchedSeg, startSeq, serverCreatedAt⟩
    let singleEntries := (singleEntrySegments sigScheme catalogId domain writerId
      startSeq prevHash baseL1Epoch token secret serverCreatedAt mb.entries).flatMap
        Wal.attributeSegment
    overlayAttributed hash authScheme l1 batchedEntries =
      overlayAttributed hash authScheme l1 singleEntries := by
  have hMapEq : ∀ (es : List Wal.WalEntry) (seq0 : Nat) (h0 : Digest),
      (es.map fun e =>
        recordOfAttributed hash authScheme
          ⟨domain, writerId, startSeq, Wal.segmentHash (mb.flushSegment sigScheme catalogId domain
              writerId startSeq prevHash baseL1Epoch token secret []),
            serverCreatedAt, token, sigScheme.publicKey secret, e,
            Wal.effectiveAttestedAt e serverCreatedAt⟩) =
      ((singleEntrySegments sigScheme catalogId domain writerId
          seq0 h0 baseL1Epoch token secret serverCreatedAt es).flatMap
          Wal.attributeSegment).map (recordOfAttributed hash authScheme) := by
    intro es
    induction es with
    | nil => intro _ _; rfl
    | cons e rest ih =>
      intro seq0 h0
      simp only [List.map_cons, singleEntrySegments, List.flatMap_cons,
        Wal.attributeSegment, Wal.MicroBatch.flushSegment, List.map_nil, List.singleton_append]
      congr 1
      exact ih (seq0 + 1) _
  dsimp only [overlayAttributed]
  congr 2
  rw [Wal.attributeSegment, List.map_map]
  exact hMapEq mb.entries startSeq prevHash

/-- **Compaction Is Not a Liveness Dependency (Connected to `Wal.scanWriterChain`):**
1. When the maintenance/compaction daemon is completely down, a writer
   appending a new WAL segment via `Wal.appendSegment` still succeeds whenever
   `(domain, writer, seq)` is vacant.
2. Overlaying two uncompacted WAL batches `l0a` and `l0b` onto `l1` yields the
   EXACT same logical multimap as compacting `l0a` into `l1' := merge l1 l0a`
   first and then overlaying `l0b`! -/
theorem liveness_without_compactor
    {bucket : Store.Bucket Bytes Bytes} {domain : Domain} {writer : Bytes}
    {seq : Nat} {payload : Bytes}
    (vacant : bucket.entries (Wal.WalKey.segment domain writer seq).render = none)
    {l1 l0a l0b : Multimap}
    (cl1 : Canonical l1) (cl0a : Canonical l0a) (cl0b : Canonical l0b) :
    (Wal.appendSegment bucket domain writer seq payload).1 = .created bucket.nextTag ∧
      merge l1 (merge l0a l0b) = merge (merge l1 l0a) l0b := by
  exact ⟨by simp [Wal.appendSegment, Store.Bucket.apply, vacant],
    (merge_assoc cl1 cl0a cl0b).symm⟩

/-! ## Concrete `Format.Layout` Wire Codecs for `Manifest` & `CompactLease` -/

private def watermarkToValue (p : Bytes × Wal.Watermark) : Cbor.Value :=
  .array [.bytes p.1, .uint p.2.seq, Format.digestValue p.2.walHash]

private def watermarkFromValue : Cbor.Value → Option (Bytes × Wal.Watermark)
  | .array [.bytes w, .uint seq, hashV] =>
    if Wal.validWriterName w && decide (seq < seqLimit) then
      match Format.readDigest hashV with
      | some h =>
        if !(seq == 0) || (h == Wal.genesisHash) then some (w, ⟨seq, h⟩) else none
      | none => none
    else none
  | _ => none

private theorem watermark_exact :
    ∀ v p, watermarkFromValue v = some p → watermarkToValue p = v := by
  intro v p h
  unfold watermarkFromValue at h
  split at h
  · split at h
    · split at h
      · rename_i hDig
        split at h
        · cases h
          simp only [watermarkToValue, Format.digestValue_of_readDigest hDig]
        · cases h
      · cases h
    · cases h
  · cases h

private theorem domainValue_of_domainOf {v : Cbor.Value} {d : Domain}
    (h : Format.Token.domainOf v = some d) : Format.Token.domainValue d = v := by
  unfold Format.Token.domainOf at h
  split at h
  · cases h; rfl
  · split at h
    · cases h; rfl
    · cases h
  · cases h

/-- Concrete canonical CBOR `Format.Layout` for `Manifest` matching
`manifestValue` byte-for-byte. -/
def manifestLayout : Format.Layout Manifest where
  toValue := manifestValue
  fromValue
    | .array [.bytes sid, domV, .uint seq, .uint prevSeq, prevHashV, treeV, packV, .array wmVs,
        recV, hcV, .uint ep, .uint cr] =>
      if sid.length == Wal.catalogIdBytes && decide (0 < seq) && decide (seq < seqLimit) then
        match Format.Token.domainOf domV, Format.readDigest prevHashV, Format.readDigest treeV,
            Format.readDigest packV, Format.traverse watermarkFromValue wmVs,
            Format.readDigest recV, Format.readDigest hcV with
        | some dom, some prevHash, some tree, some pack, some wms, some rec, some hc =>
          if manifestPrevLinkValid seq prevSeq prevHash && watermarksSorted wms then
            some ⟨sid, dom, seq, prevSeq, prevHash, tree, pack, wms, rec, hc, ep, cr⟩
          else none
        | _, _, _, _, _, _, _ => none
      else none
    | _ => none

theorem manifestLayout_exact : manifestLayout.Exact := by
  intro v m h
  simp only [manifestLayout] at h ⊢
  split at h
  · split at h
    · split at h
      · rename_i hDom hPrev hTree hPack hWms hRec hHc
        split at h
        · cases h
          have hPrevEq : Cbor.Value.bytes _ = _ := Format.digestValue_of_readDigest hPrev
          have hTreeEq : Cbor.Value.bytes _ = _ := Format.digestValue_of_readDigest hTree
          have hPackEq : Cbor.Value.bytes _ = _ := Format.digestValue_of_readDigest hPack
          have hRecEq : Cbor.Value.bytes _ = _ := Format.digestValue_of_readDigest hRec
          have hHcEq : Cbor.Value.bytes _ = _ := Format.digestValue_of_readDigest hHc
          have hWmsEq : List.map (fun p : Bytes × Wal.Watermark =>
              Cbor.Value.array [.bytes p.1, .uint p.2.seq, .bytes p.2.walHash.bytes]) _ = _ :=
            Format.traverse_inv watermark_exact hWms
          simp only [manifestValue, domainValue_of_domainOf hDom, hPrevEq, hTreeEq, hPackEq,
            hWmsEq, hRecEq, hHcEq]
        · cases h
      · cases h
    · cases h
  · cases h

def encodeManifest (m : Manifest) : Bytes := manifestLayout.encode m
def decodeManifest (bs : Bytes) : Option Manifest := manifestLayout.decode bs

theorem decodeManifest_eq_some_iff (bs : Bytes) (m : Manifest) :
    decodeManifest bs = some m ↔ manifestLayout.Valid m ∧ encodeManifest m = bs :=
  Format.Layout.decode_eq_some_iff manifestLayout_exact bs m

/-- Concrete canonical CBOR `Format.Layout` for `CompactLease`:
`[store(16B), holder(utf8), epoch, expiresAt, margin(>0)]`. -/
def compactLeaseLayout : Format.Layout CompactLease where
  toValue l := .array [.bytes l.store, .text l.holder, .uint l.epoch, .uint l.expiresAt, .uint l.margin]
  fromValue
    | .array [.bytes store, .text holder, .uint ep, .uint exp, .uint margin] =>
      if store.length == 16 && validUtf8 holder && decide (0 < margin) then
        some ⟨store, holder, ep, exp, margin⟩
      else none
    | _ => none

theorem compactLeaseLayout_exact : compactLeaseLayout.Exact := by
  intro v l h
  simp only [compactLeaseLayout] at h ⊢
  split at h
  · split at h
    · cases h; rfl
    · cases h
  · cases h

def encodeCompactLease (l : CompactLease) : Bytes := compactLeaseLayout.encode l
def decodeCompactLease (bs : Bytes) : Option CompactLease := compactLeaseLayout.decode bs

theorem decodeCompactLease_eq_some_iff (bs : Bytes) (l : CompactLease) :
    decodeCompactLease bs = some l ↔ compactLeaseLayout.Valid l ∧ encodeCompactLease l = bs :=
  Format.Layout.decode_eq_some_iff compactLeaseLayout_exact bs l

/-! ## Manifest & Compaction-Lease Key Parsing and Disjointness -/

/-- Parses `<domain>/manifests/<20-digit-epoch>-<20-digit-seq>.manifest` into
`(domain, compactorEpoch, seq)` via the unified `CatalogKey.parse` grammar. -/
def parseManifestKey (bs : Bytes) : Option (Domain × Nat × Nat) :=
  match CatalogKey.parse bs with
  | some (.manifest d epoch seq) => some (d, epoch, seq)
  | _ => none

/-- Parses `<domain>/manifests/_latest` into `domain` via the unified
`CatalogKey.parse` grammar. -/
def parseLatestHintKey (bs : Bytes) : Option Domain :=
  match CatalogKey.parse bs with
  | some (.manifestLatest d) => some d
  | _ => none

/-- Parses `<domain>/leases/compact` into `domain`. -/
def parseCompactLeaseKey (bs : Bytes) : Option Domain :=
  match CatalogKey.parse bs with
  | some (.compactLease d) => some d
  | _ => none

/-- `parseManifestKey` accepts EXACTLY valid rendered manifest keys
`manifestKey d epoch seq` with `domainValid d`, `0 < epoch < seqLimit`, and
`0 < seq < seqLimit`. -/
theorem parseManifestKey_eq_some_iff (bs : Bytes) (d : Domain) (epoch seq : Nat) :
    parseManifestKey bs = some (d, epoch, seq) ↔
      (Format.Keys.domainValid d = true ∧ 0 < epoch ∧ epoch < seqLimit ∧ 0 < seq ∧ seq < seqLimit) ∧
        manifestKey d epoch seq = bs := by
  have hRender : (CatalogKey.manifest d epoch seq).render = manifestKey d epoch seq :=
    (manifestKey_eq_render d epoch seq).symm
  unfold parseManifestKey
  constructor
  · intro h
    cases hP : CatalogKey.parse bs with
    | none => rw [hP] at h; cases h
    | some ck =>
      rw [hP] at h
      cases ck with
      | manifest d' ep' seq' =>
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl, rfl⟩ := h
        obtain ⟨hVal, hEq⟩ := (CatalogKey.parse_eq_some_iff bs (.manifest d' ep' seq')).mp hP
        simp only [CatalogKey.valid, Bool.and_eq_true, decide_eq_true_eq] at hVal
        exact ⟨⟨hVal.1.1.1.1, hVal.1.1.1.2, hVal.1.1.2, hVal.1.2, hVal.2⟩, hRender.symm.trans hEq⟩
      | _ => cases h
  · rintro ⟨⟨hd, hEpPos, hEpLt, hPos, hLt⟩, rfl⟩
    have hVal : (CatalogKey.manifest d epoch seq).valid = true := by
      simp [CatalogKey.valid, hd, hEpPos, hEpLt, hPos, hLt]
    rw [← hRender, CatalogKey.parse_render hVal]

/-- `parseLatestHintKey` accepts EXACTLY valid rendered `_latest` hint keys
`latestHintKey d` with `domainValid d`. -/
theorem parseLatestHintKey_eq_some_iff (bs : Bytes) (d : Domain) :
    parseLatestHintKey bs = some d ↔
      Format.Keys.domainValid d = true ∧ latestHintKey d = bs := by
  have hRender : (CatalogKey.manifestLatest d).render = latestHintKey d := by
    unfold CatalogKey.render CatalogKey.parts CatalogKey.domain? CatalogKey.relParts
      latestHintKey manifestsPrefix
    cases d <;> simp [domainParts, SlashPath.join, List.append_assoc]
  unfold parseLatestHintKey
  constructor
  · intro h
    cases hP : CatalogKey.parse bs with
    | none => rw [hP] at h; cases h
    | some ck =>
      rw [hP] at h
      cases ck with
      | manifestLatest d' =>
        simp only [Option.some.injEq] at h
        subst h
        obtain ⟨hVal, hEq⟩ := (CatalogKey.parse_eq_some_iff bs (.manifestLatest d')).mp hP
        exact ⟨hVal, hRender.symm.trans hEq⟩
      | _ => cases h
  · rintro ⟨hd, rfl⟩
    have hVal : (CatalogKey.manifestLatest d).valid = true := hd
    rw [← hRender, CatalogKey.parse_render hVal]

/-- No valid `latestHintKey` ever collides with any valid `manifestKey`. -/
theorem latestHintKey_disjoint_manifestKey {d₁ d₂ : Domain} {epoch seq : Nat}
    (vd₁ : Format.Keys.domainValid d₁ = true) (vd₂ : Format.Keys.domainValid d₂ = true)
    (hEpPos : 0 < epoch) (hEpLt : epoch < seqLimit)
    (hPos : 0 < seq) (hLt : seq < seqLimit) :
    latestHintKey d₁ ≠ manifestKey d₂ epoch seq := by
  intro hEq
  have h1 := (parseLatestHintKey_eq_some_iff (latestHintKey d₁) d₁).mpr ⟨vd₁, rfl⟩
  have h2 := (parseManifestKey_eq_some_iff (manifestKey d₂ epoch seq) d₂ epoch seq).mpr
    ⟨⟨vd₂, hEpPos, hEpLt, hPos, hLt⟩, rfl⟩
  rw [← hEq] at h2
  unfold parseLatestHintKey at h1
  unfold parseManifestKey at h2
  cases hP : CatalogKey.parse (latestHintKey d₁) with
  | none => rw [hP] at h1; cases h1
  | some ck =>
    rw [hP] at h1 h2
    cases ck <;> simp at h1 h2

/-- Key-bound manifest resolution: verifies every listed `(keyBytes, manifest)`
entry parses via `parseManifestKey` with matching `(domain, keyEpoch == m.compactorEpoch,
keySeq == m.seq)`. Fails closed (`none`) if any listed key for `domain` has
EITHER `keyEpoch ≠ m.compactorEpoch` OR `keySeq ≠ m.seq` on a valid trusted
manifest (blocking bucket key-renaming attacks!). -/
def resolveLatestManifestKeyed (expectedCatalogId : Bytes) (domain : Domain)
    (isTrusted : Manifest → Bool)
    (latestHint : Option Manifest) (listed : List (Bytes × Manifest)) : Option Manifest :=
  let hasKeyMismatch := listed.any fun p =>
    match parseManifestKey p.1 with
    | some (keyDom, keyEpoch, keySeq) =>
      keyDom == domain && ((keyEpoch != p.2.compactorEpoch) || (keySeq != p.2.seq)) &&
        decide (p.2.catalogId = expectedCatalogId) && decide (p.2.domain = domain) &&
        p.2.wellFormed && isTrusted p.2
    | none => false
  if hasKeyMismatch then none
  else
    let matched := listed.filterMap fun p =>
      match parseManifestKey p.1 with
      | some (keyDom, keyEpoch, keySeq) =>
        if keyDom == domain && keyEpoch == p.2.compactorEpoch && keySeq == p.2.seq then
          some p.2
        else none
      | none => none
    resolveLatestManifest expectedCatalogId domain isTrusted latestHint matched

/-- **Key-`(epoch, seq)` Mismatch Fails Closed:** If ANY listed `(keyBytes, m)`
pair for `domain` parses with `keyEpoch ≠ m.compactorEpoch` OR `keySeq ≠ m.seq`
on a valid, trusted manifest for `(expectedCatalogId, domain)`,
`resolveLatestManifestKeyed` returns `none` (blocking bucket key-renaming attacks!). -/
theorem resolveLatestManifestKeyed_rejects_mismatch {expectedCatalogId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {latestHint : Option Manifest}
    {listed : List (Bytes × Manifest)} {keyBytes : Bytes} {m : Manifest} {keyEpoch keySeq : Nat}
    (hMem : (keyBytes, m) ∈ listed)
    (hParse : parseManifestKey keyBytes = some (domain, keyEpoch, keySeq))
    (hNe : keyEpoch ≠ m.compactorEpoch ∨ keySeq ≠ m.seq)
    (hStore : m.catalogId = expectedCatalogId) (hDom : m.domain = domain)
    (hWf : m.wellFormed = true) (hTrust : isTrusted m = true) :
    resolveLatestManifestKeyed expectedCatalogId domain isTrusted latestHint listed = none := by
  have hBad : ((keyEpoch != m.compactorEpoch) || (keySeq != m.seq)) = true := by
    rcases hNe with hEpNe | hSeqNe
    · simp [bne_iff_ne.mpr hEpNe]
    · simp [bne_iff_ne.mpr hSeqNe]
  have hMismatch : (listed.any fun p =>
      match parseManifestKey p.1 with
      | some (keyDom, ke, ks) =>
        keyDom == domain && ((ke != p.2.compactorEpoch) || (ks != p.2.seq)) &&
          decide (p.2.catalogId = expectedCatalogId) && decide (p.2.domain = domain) &&
          p.2.wellFormed && isTrusted p.2
      | none => false) = true := by
    refine List.any_eq_true.mpr ⟨(keyBytes, m), hMem, ?_⟩
    simp [hParse, hBad, hStore, hDom, hWf, hTrust]
  simp [resolveLatestManifestKeyed, hMismatch]

/-- **Keyed Resolution Agrees With `resolveLatestManifest` on Properly Keyed Listings:**
When every manifest `m ∈ ms` is stored under its own canonical
`manifestKey domain m.compactorEpoch m.seq` (with `domainValid domain`,
`0 < m.compactorEpoch < seqLimit`, and `0 < m.seq < seqLimit`),
`resolveLatestManifestKeyed` produces the EXACT same result as
`resolveLatestManifest`! -/
theorem resolveLatestManifestKeyed_eq {expectedCatalogId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {latestHint : Option Manifest} {ms : List Manifest}
    (hDomValid : Format.Keys.domainValid domain = true)
    (hKeyOk : ∀ m ∈ ms, 0 < m.compactorEpoch ∧ m.compactorEpoch < seqLimit ∧
      0 < m.seq ∧ m.seq < seqLimit) :
    resolveLatestManifestKeyed expectedCatalogId domain isTrusted latestHint
      (ms.map fun m => (manifestKey domain m.compactorEpoch m.seq, m)) =
    resolveLatestManifest expectedCatalogId domain isTrusted latestHint ms := by
  have hNoMismatch : ((ms.map fun m => (manifestKey domain m.compactorEpoch m.seq, m)).any fun p =>
      match parseManifestKey p.1 with
      | some (keyDom, ke, ks) =>
        keyDom == domain && ((ke != p.2.compactorEpoch) || (ks != p.2.seq)) &&
          decide (p.2.catalogId = expectedCatalogId) && decide (p.2.domain = domain) &&
          p.2.wellFormed && isTrusted p.2
      | none => false) = false := by
    apply List.any_eq_false.mpr
    intro p hp
    obtain ⟨m, hm, rfl⟩ := List.mem_map.mp hp
    have ⟨hEpPos, hEpLt, hPos, hLt⟩ := hKeyOk m hm
    have hParse := (parseManifestKey_eq_some_iff
      (manifestKey domain m.compactorEpoch m.seq) domain m.compactorEpoch m.seq).mpr
      ⟨⟨hDomValid, hEpPos, hEpLt, hPos, hLt⟩, rfl⟩
    rw [hParse]
    simp
  have hMatched : ((ms.map fun m => (manifestKey domain m.compactorEpoch m.seq, m)).filterMap fun p =>
      match parseManifestKey p.1 with
      | some (keyDom, ke, ks) =>
        if keyDom == domain && ke == p.2.compactorEpoch && ks == p.2.seq then some p.2 else none
      | none => none) = ms := by
    clear hNoMismatch
    induction ms with
    | nil => rfl
    | cons m rest ih =>
      have ⟨hEpPos, hEpLt, hPos, hLt⟩ := hKeyOk m List.mem_cons_self
      have hParse := (parseManifestKey_eq_some_iff
        (manifestKey domain m.compactorEpoch m.seq) domain m.compactorEpoch m.seq).mpr
        ⟨⟨hDomValid, hEpPos, hEpLt, hPos, hLt⟩, rfl⟩
      simp only [List.map_cons, List.filterMap_cons, hParse, beq_self_eq_true, Bool.and_self,
        ↓reduceIte]
      exact congrArg (m :: ·) (ih fun x hx => hKeyOk x (List.mem_cons_of_mem _ hx))
  unfold resolveLatestManifestKeyed
  rw [hNoMismatch, hMatched]
  rfl

private theorem slash_delim_injective : ∀ {a b s t : Bytes},
    (0x2F : UInt8) ∉ a → (0x2F : UInt8) ∉ b →
    a ++ 0x2F :: s = b ++ 0x2F :: t → a = b ∧ s = t
  | [], [], _, _, _, _, h => by cases h; exact ⟨rfl, rfl⟩
  | [], _ :: _, _, _, _, hb, h => by cases h; exact absurd List.mem_cons_self hb
  | _ :: _, [], _, _, ha, _, h => by cases h; exact absurd List.mem_cons_self ha
  | x :: xs, y :: ys, s, t, ha, hb, h => by
    simp only [List.cons_append, List.cons.injEq] at h
    obtain ⟨rfl, hRest⟩ := h
    have ⟨hTail, hSt⟩ := slash_delim_injective
      (fun m => ha (List.mem_cons_of_mem _ m))
      (fun m => hb (List.mem_cons_of_mem _ m))
      hRest
    exact ⟨congrArg (x :: ·) hTail, hSt⟩

private theorem domain_no_slash {name : Bytes}
    (vd : Format.Keys.domainValid (.«private» name) = true) : (0x2F : UInt8) ∉ name :=
  validUtf8Name_no_slash (Domains.Domain.valid_utf8Name vd)

/-- General domain-prefix disjointness lemma: for valid domains `d₁, d₂`, if two
keys render as `domainPath d₁ ++ 0x2F :: b₁ :: r₁` and `domainPath d₂ ++ 0x2F :: b₂ :: r₂`
with `b₁ ≠ b₂`, the keys can NEVER be equal! -/
private theorem domain_tag_disjoint {d₁ d₂ : Domain}
    (vd₁ : Format.Keys.domainValid d₁ = true) (vd₂ : Format.Keys.domainValid d₂ = true)
    {b₁ b₂ : UInt8} (hNe : b₁ ≠ b₂) (r₁ r₂ : Bytes) :
    SlashPath.join (domainParts d₁ ++ [b₁ :: r₁]) ≠ SlashPath.join (domainParts d₂ ++ [b₂ :: r₂]) := by
  intro hEq
  cases d₁ with
  | «public» =>
    cases d₂ with
    | «public» =>
      simp only [domainParts, List.cons_append, List.nil_append, SlashPath.join] at hEq
      have hTail := (List.cons.inj (List.append_cancel_left hEq)).2
      exact hNe (List.cons.inj hTail).1
    | «private» n₂ =>
      simp [domainParts, SlashPath.join, publicPart, privatePart, ascii] at hEq
  | «private» n₁ =>
    cases d₂ with
    | «public» =>
      simp [domainParts, SlashPath.join, publicPart, privatePart, ascii] at hEq
    | «private» n₂ =>
      simp only [domainParts, List.cons_append, List.nil_append, SlashPath.join] at hEq
      have hAfterPriv := (List.cons.inj (List.append_cancel_left hEq)).2
      have ⟨_, hAfterName⟩ := slash_delim_injective (domain_no_slash vd₁) (domain_no_slash vd₂) hAfterPriv
      exact hNe (List.cons.inj hAfterName).1

private theorem join_cons_tail (d : Domain) (b : UInt8) (hd : Bytes) (rest : List Bytes) :
    ∃ r, SlashPath.join (domainParts d ++ (b :: hd) :: rest) = SlashPath.join (domainParts d ++ [b :: r]) := by
  cases rest with
  | nil => exact ⟨hd, rfl⟩
  | cons p ps =>
    refine ⟨hd ++ 0x2F :: SlashPath.join (p :: ps), ?_⟩
    cases d <;> simp [domainParts, SlashPath.join]

private theorem walPart_eq : walPart = 0x77 :: [0x61, 0x6C] := rfl
private theorem packsPart_eq : packsPart = 0x70 :: [0x61, 0x63, 0x6B, 0x73] := rfl

private theorem manifestKey_tag_form (d : Domain) (epoch seq : Nat) :
    manifestKey d epoch seq =
      SlashPath.join (domainParts d ++
        [0x6D :: (ascii "anifests/" ++ seqText epoch ++ [0x2D] ++ seqText seq ++ manifestSuffix)]) := by
  unfold manifestKey manifestsPrefix
  cases d <;> simp [domainParts, SlashPath.join, manifestsPart, ascii, List.append_assoc]

/-- Per-domain `compactLeaseKey d` (`<d>/leases/compact`) is disjoint from every
valid `Format.Keys.Key`. -/
theorem compactLeaseKey_disjoint_format_keys {d : Domain} {k : Format.Keys.Key}
    (vd : Format.Keys.domainValid d = true) (vk : k.valid = true) :
    compactLeaseKey d ≠ Format.Keys.render k :=
  CatalogKey.disjoint_format_key (ck := .compactLease d) vd vk

/-- Per-domain `compactLeaseKey d` (`<d>/leases/compact`) is disjoint from every
valid `Wal.WalKey`. -/
theorem compactLeaseKey_disjoint_wal_keys {d : Domain} {k : Wal.WalKey}
    (vd : Format.Keys.domainValid d = true) (vk : k.valid = true) :
    compactLeaseKey d ≠ k.render :=
  (Wal.disjoint_from_catalog_key (wk := k) (ck := .compactLease d) vk vd).symm

/-- Every `manifestKey` is disjoint from every `Wal.WalKey` (`manifests` ≠ `wal`). -/
theorem manifestKey_disjoint_wal_keys {d₁ : Domain} {epoch seq : Nat} {wk : Wal.WalKey}
    (vd₁ : Format.Keys.domainValid d₁ = true) (vd₂ : Format.Keys.domainValid wk.domain = true) :
    manifestKey d₁ epoch seq ≠ wk.render := by
  rw [manifestKey_tag_form]
  cases wk with
  | segment d₂ w s | deltaPack d₂ w p n | deltaIndex d₂ w p n | probe d₂ w n =>
    simp only [Wal.WalKey.domain] at vd₂
    unfold Wal.WalKey.render Wal.WalKey.parts
    simp only [Wal.WalKey.domain, List.append_assoc, List.cons_append, List.nil_append, walPart_eq]
    obtain ⟨r, hr⟩ := join_cons_tail d₂ 0x77 [0x61, 0x6C] _
    rw [hr]
    exact domain_tag_disjoint vd₁ vd₂ (by decide) _ r

/-- Every `manifestKey` is disjoint from every `Format.Keys.Key` (`manifests`
never equals `packs`, `STORE`, `gc`, or `PROBE`). -/
theorem manifestKey_disjoint_format_keys {d₁ : Domain} {epoch seq : Nat} {k : Format.Keys.Key}
    (vd₁ : Format.Keys.domainValid d₁ = true)
    (vd₂ : ∀ d, k.domain? = some d → Format.Keys.domainValid d = true) :
    manifestKey d₁ epoch seq ≠ Format.Keys.render k := by
  cases k with
  | store | lease | probe _ =>
    cases d₁ <;> intro hEq <;> simp [manifestKey_tag_form, Format.Keys.render, Format.Keys.Key.parts,
      domainParts, SlashPath.join, storePart, gcPart, leasePart, probePart, publicPart, privatePart, ascii] at hEq
  | tombstone d₂ _ _ | walTombstone d₂ _ _ _ | metaTombstone d₂ _ | walQuarantine d₂ _ _ =>
    cases d₁ <;> cases d₂ <;> intro hEq <;> simp [manifestKey_tag_form, Format.Keys.render, Format.Keys.Key.parts,
      domainParts, SlashPath.join, gcPart, trashPart, trashWalPart, trashMetaPart, quarantineWalPart,
      publicPart, privatePart, ascii] at hEq
  | pack d₂ id nonce | index d₂ id nonce =>
    have hvd₂ := vd₂ d₂ rfl
    rw [manifestKey_tag_form]
    unfold Format.Keys.render Format.Keys.Key.parts
    simp only [packsPart_eq]
    obtain ⟨r, hr⟩ := join_cons_tail d₂ 0x70 [0x61, 0x63, 0x6B, 0x73] _
    rw [hr]
    exact domain_tag_disjoint vd₁ hvd₂ (by decide) _ r

end Terrane.Multimap
