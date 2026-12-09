import Terrane.Multimap.Core
import Terrane.Wal.Overlay
import Terrane.Format.Keys

/-!
# Immutable L1 Manifests, External Content-Addressed Hotcache, and Optional Compaction

Compacted L1 state is published as immutable, sequentially numbered manifests:

```text
<domain>/manifests/<20-digit-seq>.manifest            immutable L1 manifest (create-if-absent)
<domain>/manifests/_latest                            best-effort hint pointer (never required)
<domain>/catalog/hotcache/<digest64>.cbor             bundled Hotcache metadata + Bloom
<domain>/catalog/shards/<nodeId64>.cbor               external multimap shard
<domain>/catalog/pack-dir/<nodeId64>.cbor             consolidated pack-directory node
<domain>/provenance/snapshots/<seq20>.cbor            signed Snapshot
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

/-- One immutable numbered L1 manifest (`manifests/<zero-padded-seq>.manifest`). -/
structure Manifest where
  /-- 16-byte store identity from `STORE`, preventing cross-store manifest
  replay after bucket copy + `restore`. -/
  storeId : Bytes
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
`storeId`, `prevSeq`, `prevManifestHash`, `watermarks`, `packDirRoot`,
`hotcacheHash`, `compactorEpoch`, and `createdAt`. -/
def manifestValue (m : Manifest) : Cbor.Value :=
  .array [
    .bytes m.storeId,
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
empty-store sentinel), valid `(prevSeq, prevManifestHash)` chain link, 16-byte
`storeId`, valid domain, sorted unique watermarks (each passing
`watermarkWellFormed`), and 32-byte digests. -/
def Manifest.wellFormed (m : Manifest) : Bool :=
  (manifestValue m).wellFormed &&
    (m.storeId.length == Wal.storeIdBytes) &&
    Format.Token.domainValid m.domain &&
    decide (0 < m.seq) &&
    decide (m.seq < seqLimit) &&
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

private theorem manifestWellFormed_prevSeq_lt {m : Manifest} (hWf : m.wellFormed = true) :
    m.prevSeq < m.seq := by
  simp only [Manifest.wellFormed, manifestPrevLinkValid, Bool.and_eq_true, decide_eq_true_eq,
    beq_iff_eq] at hWf
  have hPos : 0 < m.seq := hWf.1.1.1.1.1.1.1.1.2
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
  have hVal := Cbor.encode_injective wa.1.1.1.1.1.1.1.1.1.1.1 wb.1.1.1.1.1.1.1.1.1.1.1 same
  unfold manifestValue at hVal
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.uint.injEq,
    Cbor.Value.bytes.injEq] at hVal
  obtain ⟨hStore, hDom, hSeq, hPrevSeq, hPrevHash, hTree, hPack, hWm, hRec, hHc, hEp, hCr, _⟩ := hVal
  have hDomEq : a.domain = b.domain := by
    have h := congrArg Format.Token.domainOf hDom
    rw [Format.Token.domain_roundtrip wa.1.1.1.1.1.1.1.1.1.2,
      Format.Token.domain_roundtrip wb.1.1.1.1.1.1.1.1.1.2] at h
    exact Option.some.inj h
  have hWmEq : a.watermarks = b.watermarks := watermarks_map_inj hWm
  cases a with | mk sid₁ d₁ s₁ ps₁ ph₁ t₁ p₁ w₁ r₁ hc₁ e₁ c₁ =>
  cases b with | mk sid₂ d₂ s₂ ps₂ ph₂ t₂ p₂ w₂ r₂ hc₂ e₂ c₂ =>
  cases ph₁; cases ph₂; cases t₁; cases t₂; cases p₁; cases p₂; cases r₁; cases r₂; cases hc₁; cases hc₂
  simp only at hStore hDomEq hSeq hPrevSeq hPrevHash hTree hPack hWmEq hRec hHc hEp hCr
  subst hStore; subst hDomEq; subst hSeq; subst hPrevSeq; subst hPrevHash
  subst hTree; subst hPack; subst hWmEq; subst hRec; subst hHc; subst hEp; subst hCr
  rfl

/-- Renders `<domain>/manifests/<20-digit-seq>.manifest`. -/
def manifestKey (domain : Domain) (seq : Nat) : Bytes :=
  manifestsPrefix domain ++ seqText seq ++ manifestSuffix

/-- Renders best-effort hint `<domain>/manifests/_latest`. -/
def latestHintKey (domain : Domain) : Bytes :=
  manifestsPrefix domain ++ latestPart

/-- Numbered manifest keys sort lexicographically in numeric `seq` order. -/
theorem manifestKey_seq_order {domain : Domain} {a b : Nat}
    (ha : a < seqLimit) (hb : b < seqLimit) (lt : a < b) :
    manifestKey domain a < manifestKey domain b := by
  unfold manifestKey
  rw [List.append_assoc, List.append_assoc]
  refine append_lt_append _ ?_
  refine append_lt_of_lt _ _ ((digits_length _ _).trans (digits_length _ _).symm) ?_
  exact (seq_order ha hb).mpr lt

/-- Create-if-absent commit of `manifests/<seq>.manifest`. -/
def commitManifest (bucket : Store.Bucket Bytes Bytes) (domain : Domain) (seq : Nat)
    (payload : Bytes) : Store.Answer Bytes × Store.Bucket Bytes Bytes :=
  bucket.apply (.create (manifestKey domain seq) payload)

/-- Once `manifests/<seq>.manifest` is created, no concurrent compactor can
overwrite it. -/
theorem manifest_create_once {bucket : Store.Bucket Bytes Bytes} {domain : Domain} {seq : Nat}
    {existing : Store.Entry Bytes} (taken : bucket.entries (manifestKey domain seq) = some existing)
    (payload : Bytes) :
    commitManifest bucket domain seq payload = (.taken, bucket) :=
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
2. `cand.storeId = prev.storeId` and `cand.domain = prev.domain`,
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
      decide (cand.storeId = p.storeId) &&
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

/-- Recursively resolves a non-equivocating list of trusted manifests using
explicit `(prevSeq, prevManifestHash)` chain linkage:
1. Finds `maxEp := maxCompactorEpoch trusted` and sorts the `maxEp` manifests
   ascending by `seq` (`firstTop :: restTop`).
2. Looks for a cross-epoch direct predecessor `pred ∈ trusted` with
   `pred.compactorEpoch < maxEp && pred.seq == firstTop.prevSeq`:
   - If NO such `pred` exists in `trusted`:
     - Fails closed (`none`) if EITHER:
       - `firstTop.seq == 1` while ANY lower-epoch manifest (`m.compactorEpoch < maxEp`)
         exists in `trusted` (rejecting forged genesis after GC), OR
       - ANY lower-epoch manifest exists strictly below `firstTop.seq`
         (`m.compactorEpoch < maxEp && m.seq < firstTop.seq`), blocking phantom-`prevSeq`
         skips and post-GC stale-`prevSeq` rollbacks (`[mLower(ep=1, seq=2), evil(ep=2,
         seq=101, prevSeq=1)]`). Combined with
         `Collect.Catalog.deleteManifest_oldest_seq_first` and
         `Collect.Catalog.deleteManifest_lower_epoch_lex_first` (which delete
         lower-epoch manifests in lexicographic `(compactorEpoch, seq)` order
         before trimming accepted manifests above them), clean post-GC states
         remain live.
     - Otherwise, folds `firstTop :: restTop` with fail-closed `foldAccept none` —
       higher-`seq` post-handoff zombies (`zombie.seq > firstTop.seq`) are skipped cleanly.
   - If such a `pred` DOES exist in `trusted`, recursively validates the full
     earlier-epoch prefix strictly below `firstTop.seq`
     (`trusted.filter (fun m => m.compactorEpoch < maxEp && m.seq < firstTop.seq)`),
     verifies that chain resolves to `some pred` (rejecting both cross-epoch
     rollbacks to a stale ancestor and hidden lower-epoch forks in
     `(pred.seq, firstTop.seq)`!), and folds `firstTop :: restTop` starting from
     `some pred` (enforcing `firstTop.prevManifestHash == manifestHash pred` and
     watermark monotonicity!).

**Information-theoretic trust boundary (bucket listing alone):**
Note that a rogue `seq = 1` genesis alongside any lower-epoch manifest
(`{ evil=(ep=2, seq=1), mLower=(ep=1, seq=2) }`) IS rejected by
`resolveFromTrusted` (`firstTop.seq == 1 && trusted.any (m.compactorEpoch < maxEp)`).
From bucket listing alone without client state, however, a rogue higher-epoch
manifest placed at a GC-vacated sequence `2 ≤ evil.seq < mLower.seq` (e.g.,
`{ evil=(ep=2, seq=2, prevSeq=1), mLower=(ep=1, seq=3) }`) is observationally
indistinguishable from a legitimate handoff followed by a post-handoff zombie
(`{ curr=(ep=2, seq=2, prevSeq=1), postHandoffZombie=(ep=1, seq=3) }`).
Cross-epoch `seq` rollback to ANY `evil.seq < localFloorSeq` (including any
GC-vacated `2 ≤ evil.seq < mLower.seq`) is closed at the client/authority layer
by `Provenance.checkFreshness` + `localFloorSeq`
(`snapshot_floor_blocks_cross_epoch_seq_rollback`) and Snapshot-authority
monotonic `manifestSeq` signing. -/
def resolveFromTrusted (trusted : List Manifest) : Option Manifest :=
  if trusted.isEmpty then none
  else
    let maxEp := maxCompactorEpoch trusted
    let topRaw := trusted.filter fun m => m.compactorEpoch == maxEp
    match hTop : sortManifestsBySeq topRaw with
    | [] => none
    | firstTop :: restTop =>
      let preds := trusted.filter fun m =>
        decide (m.compactorEpoch < maxEp) && (m.seq == firstTop.prevSeq)
      match preds with
      | [] =>
        if (firstTop.seq == 1 && trusted.any fun m => decide (m.compactorEpoch < maxEp)) ||
            trusted.any fun m =>
              decide (m.compactorEpoch < maxEp) && decide (m.seq < firstTop.seq) then
          none
        else
          foldAccept none (firstTop :: restTop)
      | pred :: _ =>
        let earlierP : Manifest → Bool := fun m =>
          decide (m.compactorEpoch < maxEp) && decide (m.seq < firstTop.seq)
        let earlier := trusted.filter earlierP
        have hLt : earlier.length < trusted.length := by
          have hInTop : firstTop ∈ topRaw :=
            mem_sortManifestsBySeq (by rw [hTop]; exact List.mem_cons_self)
          have ⟨hInTrusted, hEpEq⟩ := List.mem_filter.mp hInTop
          simp only [beq_iff_eq] at hEpEq
          have hPFalse : earlierP firstTop = false := by
            simp [earlierP, hEpEq]
          exact filter_length_lt_of_mem_false hInTrusted hPFalse
        match resolveFromTrusted earlier with
        | some p =>
          if p == pred then foldAccept (some pred) (firstTop :: restTop)
          else none
        | none => none
termination_by trusted.length
decreasing_by exact hLt

private theorem resolveFromTrusted_step {trusted : List Manifest} {firstTop : Manifest}
    {restTop : List Manifest}
    (hNonEmpty : trusted.isEmpty = false)
    (hTop : sortManifestsBySeq (trusted.filter fun m => m.compactorEpoch == maxCompactorEpoch trusted) =
      firstTop :: restTop) :
    resolveFromTrusted trusted =
      let maxEp := maxCompactorEpoch trusted
      let preds := trusted.filter fun m =>
        decide (m.compactorEpoch < maxEp) && (m.seq == firstTop.prevSeq)
      match preds with
      | [] =>
        if (firstTop.seq == 1 && trusted.any fun m => decide (m.compactorEpoch < maxEp)) ||
            trusted.any fun m =>
              decide (m.compactorEpoch < maxEp) && decide (m.seq < firstTop.seq) then
          none
        else
          foldAccept none (firstTop :: restTop)
      | pred :: _ =>
        let earlier := trusted.filter fun m =>
          decide (m.compactorEpoch < maxEp) && decide (m.seq < firstTop.seq)
        match resolveFromTrusted earlier with
        | some p =>
          if p == pred then foldAccept (some pred) (firstTop :: restTop)
          else none
        | none => none := by
  conv => lhs; rw [resolveFromTrusted]
  simp only [hNonEmpty, Bool.false_eq_true, ↓reduceIte]
  split
  · rename_i hEq; rw [hTop] at hEq; cases hEq
  · rename_i f r hEq; rw [hTop] at hEq; cases hEq; rfl

/-- Zombie-safe, store-bound, chain-linked, equivocation-failing-closed
manifest resolution:
1. Combines `_latest` hint with `LIST manifests/`, filtering strictly to
   `expectedStoreId`, `domain`, `wellFormed`, and caller-supplied authentication
   `isTrusted`.
2. Fails closed (`none`) if ANY two distinct trusted manifests exist at the same
   `seq` — checked across ALL epochs (`hasSeqEquivocation trusted`)!
3. Runs `resolveFromTrusted`: follows explicit `(prevSeq, prevManifestHash)`
   chain links across compactor epochs, ignores post-handoff stale-epoch zombies
   (even after GC trims earlier `maxEp` manifests!), and fails closed (`none`)
   on ANY same-epoch fork, cross-epoch chain/hash/watermark rollback, or
   equivocation! -/
def resolveLatestManifest (expectedStoreId : Bytes) (domain : Domain) (isTrusted : Manifest → Bool)
    (latestHint : Option Manifest) (listed : List Manifest) : Option Manifest :=
  let all := match latestHint with | some h => h :: listed | none => listed
  let trusted := all.filter fun m =>
    decide (m.storeId = expectedStoreId) && decide (m.domain = domain) && m.wellFormed && isTrusted m
  if hasSeqEquivocation trusted then none
  else resolveFromTrusted trusted

/-- **Same-`seq` Equivocation Fails Closed (Same-Epoch AND Cross-Epoch):**
If two distinct valid trusted manifests for `(expectedStoreId, domain)` exist
at the same `seq` — even across DIFFERENT `compactorEpoch`s! —
`resolveLatestManifest` ALWAYS returns `none`! -/
theorem resolveLatest_rejects_same_seq_equivocation {expectedStoreId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {m₁ m₂ : Manifest}
    (h1Store : m₁.storeId = expectedStoreId) (h1Dom : m₁.domain = domain)
    (h1Wf : m₁.wellFormed = true) (h1Trust : isTrusted m₁ = true)
    (h2Store : m₂.storeId = expectedStoreId) (h2Dom : m₂.domain = domain)
    (h2Wf : m₂.wellFormed = true) (h2Trust : isTrusted m₂ = true)
    (hSameSeq : m₁.seq = m₂.seq) (hDiff : m₁ ≠ m₂) :
    resolveLatestManifest expectedStoreId domain isTrusted (some m₁) [m₂] = none := by
  have hNe : (m₁ != m₂) = true := bne_iff_ne.mpr hDiff
  simp [resolveLatestManifest, hasSeqEquivocation,
    h1Store, h1Dom, h1Wf, h1Trust, h2Store, h2Dom, h2Wf, h2Trust, hSameSeq, hNe]

/-- **Post-Handoff Stale-Epoch Zombie Ignored:** Once `handoff` (`2 ≤ handoff.seq`)
establishes `live.compactorEpoch` at `handoff.seq < zombie.seq < live.seq`, a
stale-epoch zombie manifest `zombie` (`zombie.compactorEpoch < handoff.compactorEpoch`)
with arbitrary watermarks is safely ignored and `resolveLatestManifest` returns
`some live`! -/
theorem resolveLatest_ignores_lower_seq_zombie {expectedStoreId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {handoff zombie live : Manifest}
    (hhStore : handoff.storeId = expectedStoreId) (hhDom : handoff.domain = domain)
    (hhWf : handoff.wellFormed = true) (hhTrust : isTrusted handoff = true)
    (hzStore : zombie.storeId = expectedStoreId) (hzDom : zombie.domain = domain)
    (hzWf : zombie.wellFormed = true) (hzTrust : isTrusted zombie = true)
    (hlStore : live.storeId = expectedStoreId) (hlDom : live.domain = domain)
    (hlWf : live.wellFormed = true) (hlTrust : isTrusted live = true)
    (hSameEp : handoff.compactorEpoch = live.compactorEpoch)
    (hZombieEpoch : zombie.compactorEpoch < handoff.compactorEpoch)
    (hHandoffNotGenesis : 2 ≤ handoff.seq)
    (hSeq1 : handoff.seq < zombie.seq) (hSeq2 : zombie.seq < live.seq)
    (hAccept : acceptManifest (some handoff) live = true) :
    resolveLatestManifest expectedStoreId domain isTrusted (some handoff) [zombie, live] = some live := by
  have hMax1 : max handoff.compactorEpoch zombie.compactorEpoch = handoff.compactorEpoch := by omega
  have hMax2 : max handoff.compactorEpoch live.compactorEpoch = handoff.compactorEpoch := by omega
  have hZNe : (zombie.compactorEpoch == handoff.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hS12 : (handoff.seq == zombie.seq) = false := beq_false_of_ne (by omega)
  have hS21 : (zombie.seq == handoff.seq) = false := beq_false_of_ne (by omega)
  have hS13 : (handoff.seq == live.seq) = false := beq_false_of_ne (by omega)
  have hS31 : (live.seq == handoff.seq) = false := beq_false_of_ne (by omega)
  have hS23 : (zombie.seq == live.seq) = false := beq_false_of_ne (by omega)
  have hS32 : (live.seq == zombie.seq) = false := beq_false_of_ne (by omega)
  have hHNe1 : (handoff.seq == 1) = false := beq_false_of_ne (by omega)
  have hSeq13 : handoff.seq < live.seq := by omega
  have hPrevLt := manifestWellFormed_prevSeq_lt hhWf
  have hZNotPrev : (zombie.seq == handoff.prevSeq) = false := beq_false_of_ne (by omega)
  have hZNotBelowH : ¬ (zombie.seq < handoff.seq) := by omega
  have hInit : acceptManifest none handoff = true := by simp [acceptManifest, hhWf]
  have hTop : sortManifestsBySeq [handoff, live] = [handoff, live] := by
    simp [sortManifestsBySeq, insertManifestBySeq, hSeq13]
  have hTrusted : ([handoff, zombie, live].filter fun m =>
      decide (m.storeId = expectedStoreId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [handoff, zombie, live] := by
    simp [hhStore, hhDom, hhWf, hhTrust, hzStore, hzDom, hzWf, hzTrust, hlStore, hlDom, hlWf, hlTrust]
  have hNoEq : hasSeqEquivocation [handoff, zombie, live] = false := by
    simp [hasSeqEquivocation, hS12, hS21, hS13, hS31, hS23, hS32]
  have hMaxEp : maxCompactorEpoch [handoff, zombie, live] = handoff.compactorEpoch := by
    simp [maxCompactorEpoch, hMax1, hMax2]
  have hStep : resolveFromTrusted [handoff, zombie, live] = some live := by
    rw [resolveFromTrusted_step (firstTop := handoff) (restTop := [live]) rfl
      (by simp [hMaxEp, hZNe, ← hSameEp, hTop])]
    simp [hMaxEp, ← hSameEp, hHNe1, hZNotPrev, hZNotBelowH, foldAccept, hInit, hAccept]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted, hNoEq]
  exact hStep

/-- **Post-GC Stale `prevSeq` Rollback Rejected (P0-1):**
After `m₁ (seq = 1)` is GC'd leaving a lower-epoch manifest `mLower` (`mLower.seq < evil.seq`,
`mLower.compactorEpoch < evil.compactorEpoch`), a rogue higher-epoch manifest `evil`
pointing its `prevSeq` to a GC'd sequence (`evil.prevSeq ≠ mLower.seq`, e.g.,
`mLower (ep=1, seq=2)` + `evil (ep=2, seq=101, prevSeq=1)`) cannot skip past `mLower`
and wipe out the domain: `resolveLatestManifest` fails closed (`none`)!
Combined with `Collect.Catalog.deleteManifest_oldest_seq_first` and
`Collect.Catalog.deleteManifest_lower_epoch_lex_first` (which delete
lower-epoch manifests in lexicographic `(compactorEpoch, seq)` order before
trimming accepted manifests above them), clean post-GC states remain live while
stale-`prevSeq` attacks always fail closed. -/
theorem resolveLatestManifest_rejects_post_gc_stale_prevSeq {expectedStoreId : Bytes}
    {domain : Domain} {isTrusted : Manifest → Bool} {mLower evil : Manifest}
    (hlStore : mLower.storeId = expectedStoreId) (hlDom : mLower.domain = domain)
    (hlWf : mLower.wellFormed = true) (hlTrust : isTrusted mLower = true)
    (heStore : evil.storeId = expectedStoreId) (heDom : evil.domain = domain)
    (heWf : evil.wellFormed = true) (heTrust : isTrusted evil = true)
    (hEpLt : mLower.compactorEpoch < evil.compactorEpoch)
    (hSeqLt : mLower.seq < evil.seq)
    (hNotPred : mLower.seq ≠ evil.prevSeq) :
    resolveLatestManifest expectedStoreId domain isTrusted none [mLower, evil] = none := by
  have hMax : max mLower.compactorEpoch evil.compactorEpoch = evil.compactorEpoch := by omega
  have hEpNe : (mLower.compactorEpoch == evil.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hS12 : (mLower.seq == evil.seq) = false := beq_false_of_ne (by omega)
  have hS21 : (evil.seq == mLower.seq) = false := beq_false_of_ne (by omega)
  have hNotPrev : (mLower.seq == evil.prevSeq) = false := beq_false_of_ne hNotPred
  have hTrusted : ([mLower, evil].filter fun m =>
      decide (m.storeId = expectedStoreId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [mLower, evil] := by
    simp [hlStore, hlDom, hlWf, hlTrust, heStore, heDom, heWf, heTrust]
  have hNoEq : hasSeqEquivocation [mLower, evil] = false := by
    simp [hasSeqEquivocation, hS12, hS21]
  have hMaxEp : maxCompactorEpoch [mLower, evil] = evil.compactorEpoch := by
    simp [maxCompactorEpoch, hMax]
  have hStep : resolveFromTrusted [mLower, evil] = none := by
    rw [resolveFromTrusted_step (firstTop := evil) (restTop := []) rfl
      (by simp [hMaxEp, hEpNe, sortManifestsBySeq, insertManifestBySeq])]
    simp [hMaxEp, hEpLt, hNotPrev, hSeqLt]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted, hNoEq]
  exact hStep

/-- **Forged Genesis After GC Rejected (P0-1):**
After `m₁ (seq = 1)` is GC'd leaving a lower-epoch manifest `mLower` (`mLower.seq ≥ 2`,
`mLower.compactorEpoch < evil.compactorEpoch`), a rogue higher-epoch manifest `evil`
forging a fresh genesis (`evil.seq = 1`, `evil.prevSeq = 0`) cannot hijack the domain
and wipe out `mLower`: `resolveLatestManifest` fails closed (`none`)! -/
theorem resolveLatestManifest_rejects_forged_genesis_after_gc {expectedStoreId : Bytes}
    {domain : Domain} {isTrusted : Manifest → Bool} {mLower evil : Manifest}
    (hlStore : mLower.storeId = expectedStoreId) (hlDom : mLower.domain = domain)
    (hlWf : mLower.wellFormed = true) (hlTrust : isTrusted mLower = true)
    (heStore : evil.storeId = expectedStoreId) (heDom : evil.domain = domain)
    (heWf : evil.wellFormed = true) (heTrust : isTrusted evil = true)
    (hEpLt : mLower.compactorEpoch < evil.compactorEpoch)
    (hGenesis : evil.seq = 1)
    (hLowerAbove : 2 ≤ mLower.seq) :
    resolveLatestManifest expectedStoreId domain isTrusted none [mLower, evil] = none := by
  have hPrevLt := manifestWellFormed_prevSeq_lt heWf
  have hMax : max mLower.compactorEpoch evil.compactorEpoch = evil.compactorEpoch := by omega
  have hEpNe : (mLower.compactorEpoch == evil.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hS12 : (mLower.seq == evil.seq) = false := beq_false_of_ne (by omega)
  have hS21 : (evil.seq == mLower.seq) = false := beq_false_of_ne (by omega)
  have hNotPrev : (mLower.seq == evil.prevSeq) = false := beq_false_of_ne (by omega)
  have hTrusted : ([mLower, evil].filter fun m =>
      decide (m.storeId = expectedStoreId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [mLower, evil] := by
    simp [hlStore, hlDom, hlWf, hlTrust, heStore, heDom, heWf, heTrust]
  have hNoEq : hasSeqEquivocation [mLower, evil] = false := by
    simp [hasSeqEquivocation, hS12, hS21]
  have hMaxEp : maxCompactorEpoch [mLower, evil] = evil.compactorEpoch := by
    simp [maxCompactorEpoch, hMax]
  have hStep : resolveFromTrusted [mLower, evil] = none := by
    rw [resolveFromTrusted_step (firstTop := evil) (restTop := []) rfl
      (by simp [hMaxEp, hEpNe, sortManifestsBySeq, insertManifestBySeq])]
    simp [hMaxEp, hEpLt, hGenesis, hNotPrev]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted, hNoEq]
  exact hStep

/-- **Higher-`seq` Zombie Compactor Rejection:** If an authentic manifest `curr`
(`2 ≤ curr.seq`) is followed by a zombie manifest `zombie` at higher `seq` whose
`compactorEpoch < curr.compactorEpoch`, `resolveLatestManifest` skips `zombie`
and returns `some curr`! -/
theorem resolveLatest_rejects_zombie {expectedStoreId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {curr zombie : Manifest}
    (hcStore : curr.storeId = expectedStoreId) (hcDom : curr.domain = domain)
    (hcWf : curr.wellFormed = true) (hcTrust : isTrusted curr = true)
    (hzStore : zombie.storeId = expectedStoreId) (hzDom : zombie.domain = domain)
    (hzWf : zombie.wellFormed = true) (hzTrust : isTrusted zombie = true)
    (hCurrNotGenesis : 2 ≤ curr.seq)
    (hSeqLt : curr.seq < zombie.seq)
    (hZombieEpoch : zombie.compactorEpoch < curr.compactorEpoch) :
    resolveLatestManifest expectedStoreId domain isTrusted (some curr) [zombie] = some curr := by
  have hMax : max curr.compactorEpoch zombie.compactorEpoch = curr.compactorEpoch := by omega
  have hNe : (zombie.compactorEpoch == curr.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hSeqNe1 : (curr.seq == zombie.seq) = false := beq_false_of_ne (by omega)
  have hSeqNe2 : (zombie.seq == curr.seq) = false := beq_false_of_ne (by omega)
  have hCNe1 : (curr.seq == 1) = false := beq_false_of_ne (by omega)
  have hPrevLt := manifestWellFormed_prevSeq_lt hcWf
  have hNotPrev : (zombie.seq == curr.prevSeq) = false := beq_false_of_ne (by omega)
  have hNotBelowCurr : ¬ (zombie.seq < curr.seq) := by omega
  have hInit : acceptManifest none curr = true := by simp [acceptManifest, hcWf]
  have hTrusted : ([curr, zombie].filter fun m =>
      decide (m.storeId = expectedStoreId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [curr, zombie] := by
    simp [hcStore, hcDom, hcWf, hcTrust, hzStore, hzDom, hzWf, hzTrust]
  have hNoEq : hasSeqEquivocation [curr, zombie] = false := by
    simp [hasSeqEquivocation, hSeqNe1, hSeqNe2]
  have hMaxEp : maxCompactorEpoch [curr, zombie] = curr.compactorEpoch := by
    simp [maxCompactorEpoch, hMax]
  have hStep : resolveFromTrusted [curr, zombie] = some curr := by
    rw [resolveFromTrusted_step (firstTop := curr) (restTop := []) rfl
      (by simp [hMaxEp, hNe, sortManifestsBySeq, insertManifestBySeq])]
    simp [hMaxEp, hCNe1, hNotPrev, hNotBelowCurr, foldAccept, hInit]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted, hNoEq]
  exact hStep

/-- **Phantom `prevSeq` Unlinked Cross-Epoch Skip Rejected (P0-1):**
A rogue higher-epoch manifest `next` pointing its `prevSeq` at a non-existent
phantom sequence strictly above a still-present earlier-epoch manifest `mPrev`
(`mPrev.compactorEpoch < next.compactorEpoch` and `mPrev.seq < next.prevSeq`)
cannot bypass `mPrev`'s watermarks or `treeRoot`: `resolveLatestManifest` fails
closed (`none`)! -/
theorem resolveLatestManifest_rejects_phantom_prevSeq_skip {expectedStoreId : Bytes}
    {domain : Domain} {isTrusted : Manifest → Bool} {mPrev next : Manifest}
    (hpStore : mPrev.storeId = expectedStoreId) (hpDom : mPrev.domain = domain)
    (hpWf : mPrev.wellFormed = true) (hpTrust : isTrusted mPrev = true)
    (hnStore : next.storeId = expectedStoreId) (hnDom : next.domain = domain)
    (hnWf : next.wellFormed = true) (hnTrust : isTrusted next = true)
    (hEpLt : mPrev.compactorEpoch < next.compactorEpoch)
    (hBelowPrev : mPrev.seq < next.prevSeq) :
    resolveLatestManifest expectedStoreId domain isTrusted none [mPrev, next] = none := by
  have hPrevLt := manifestWellFormed_prevSeq_lt hnWf
  exact resolveLatestManifest_rejects_post_gc_stale_prevSeq
    hpStore hpDom hpWf hpTrust hnStore hnDom hnWf hnTrust hEpLt (by omega) (by omega)

/-- **Cross-Epoch Rollback to Stale Ancestor Rejected (P0-2):**
If earlier-epoch manifests `m₁ → m₂` form a valid chain (`m₁.seq < m₂.seq`,
`acceptManifest (some m₁) m₂ = true`) and a higher-epoch manifest `m₃`
(`m₃.seq > m₂.seq`, `m₃.compactorEpoch > m₁.compactorEpoch = m₂.compactorEpoch`)
links back to stale ancestor `m₃.prevSeq = m₁.seq` to wipe out `m₂`,
`resolveLatestManifest` fails closed (`none`)! -/
theorem resolveLatestManifest_rejects_stale_ancestor_rollback {expectedStoreId : Bytes}
    {domain : Domain} {isTrusted : Manifest → Bool} {m₁ m₂ m₃ : Manifest}
    (h1Store : m₁.storeId = expectedStoreId) (h1Dom : m₁.domain = domain)
    (h1Wf : m₁.wellFormed = true) (h1Trust : isTrusted m₁ = true)
    (h2Store : m₂.storeId = expectedStoreId) (h2Dom : m₂.domain = domain)
    (h2Wf : m₂.wellFormed = true) (h2Trust : isTrusted m₂ = true)
    (h3Store : m₃.storeId = expectedStoreId) (h3Dom : m₃.domain = domain)
    (h3Wf : m₃.wellFormed = true) (h3Trust : isTrusted m₃ = true)
    (hEp12 : m₁.compactorEpoch = m₂.compactorEpoch)
    (hEpLt : m₁.compactorEpoch < m₃.compactorEpoch)
    (hSeq12 : m₁.seq < m₂.seq) (hSeq23 : m₂.seq < m₃.seq)
    (hLinkStale : m₃.prevSeq = m₁.seq)
    (hChain12 : acceptManifest (some m₁) m₂ = true) :
    resolveLatestManifest expectedStoreId domain isTrusted none [m₁, m₂, m₃] = none := by
  have hSeq13 : m₁.seq < m₃.seq := by omega
  have hEp2Lt : m₂.compactorEpoch < m₃.compactorEpoch := by omega
  have hEp1Ne : (m₁.compactorEpoch == m₃.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hEp2Ne : (m₂.compactorEpoch == m₃.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hS12 : (m₁.seq == m₂.seq) = false := beq_false_of_ne (by omega)
  have hS21 : (m₂.seq == m₁.seq) = false := beq_false_of_ne (by omega)
  have hS13 : (m₁.seq == m₃.seq) = false := beq_false_of_ne (by omega)
  have hS31 : (m₃.seq == m₁.seq) = false := beq_false_of_ne (by omega)
  have hS23 : (m₂.seq == m₃.seq) = false := beq_false_of_ne (by omega)
  have hS32 : (m₃.seq == m₂.seq) = false := beq_false_of_ne (by omega)
  have hM2NeM1 : (m₂ == m₁) = false := beq_false_of_ne (fun h => by rw [h] at hSeq12; omega)
  have hInit1 : acceptManifest none m₁ = true := by simp [acceptManifest, h1Wf]
  have hEarlierRes : resolveFromTrusted [m₁, m₂] = some m₂ := by
    have hM12 : maxCompactorEpoch [m₁, m₂] = m₁.compactorEpoch := by
      simp [maxCompactorEpoch, ← hEp12]
    rw [resolveFromTrusted_step (firstTop := m₁) (restTop := [m₂]) rfl
      (by simp [hM12, ← hEp12, sortManifestsBySeq, insertManifestBySeq, hSeq12])]
    simp [hM12, ← hEp12, foldAccept, hInit1, hChain12]
  have hTrusted : ([m₁, m₂, m₃].filter fun m =>
      decide (m.storeId = expectedStoreId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [m₁, m₂, m₃] := by
    simp [h1Store, h1Dom, h1Wf, h1Trust, h2Store, h2Dom, h2Wf, h2Trust, h3Store, h3Dom, h3Wf, h3Trust]
  have hNoEq : hasSeqEquivocation [m₁, m₂, m₃] = false := by
    simp [hasSeqEquivocation, hS12, hS21, hS13, hS31, hS23, hS32]
  have hMaxEp : maxCompactorEpoch [m₁, m₂, m₃] = m₃.compactorEpoch := by
    simp only [maxCompactorEpoch, List.foldl_cons, List.foldl_nil]
    omega
  have hStep : resolveFromTrusted [m₁, m₂, m₃] = none := by
    rw [resolveFromTrusted_step (firstTop := m₃) (restTop := []) rfl
      (by simp [hMaxEp, hEp1Ne, hEp2Ne, sortManifestsBySeq, insertManifestBySeq])]
    simp [hMaxEp, hEpLt, hEp2Lt, hLinkStale, hS21, hSeq13, hSeq23, hEarlierRes, hM2NeM1]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted, hNoEq]
  exact hStep

/-- **Hidden Lower-Epoch Fork Rejected (P0-2):**
If an earlier-epoch fork manifest `m₂` sits between `m₁` and `m₃`
(`m₁.seq < m₂.seq < m₃.seq`, `acceptManifest (some m₁) m₂ = false`) and a
higher-epoch manifest `m₃` links to `m₃.prevSeq = m₁.seq`, `earlier` still
includes `m₂`, `resolveFromTrusted [m₁, m₂] = none`, and `resolveLatestManifest`
fails closed (`none`) instead of silently hiding the fork! -/
theorem resolveLatestManifest_rejects_hidden_lower_epoch_fork {expectedStoreId : Bytes}
    {domain : Domain} {isTrusted : Manifest → Bool} {m₁ m₂ m₃ : Manifest}
    (h1Store : m₁.storeId = expectedStoreId) (h1Dom : m₁.domain = domain)
    (h1Wf : m₁.wellFormed = true) (h1Trust : isTrusted m₁ = true)
    (h2Store : m₂.storeId = expectedStoreId) (h2Dom : m₂.domain = domain)
    (h2Wf : m₂.wellFormed = true) (h2Trust : isTrusted m₂ = true)
    (h3Store : m₃.storeId = expectedStoreId) (h3Dom : m₃.domain = domain)
    (h3Wf : m₃.wellFormed = true) (h3Trust : isTrusted m₃ = true)
    (hEp12 : m₁.compactorEpoch = m₂.compactorEpoch)
    (hEpLt : m₁.compactorEpoch < m₃.compactorEpoch)
    (hSeq12 : m₁.seq < m₂.seq) (hSeq23 : m₂.seq < m₃.seq)
    (hLinkStale : m₃.prevSeq = m₁.seq)
    (hFork12 : acceptManifest (some m₁) m₂ = false) :
    resolveLatestManifest expectedStoreId domain isTrusted none [m₁, m₂, m₃] = none := by
  have hSeq13 : m₁.seq < m₃.seq := by omega
  have hEp2Lt : m₂.compactorEpoch < m₃.compactorEpoch := by omega
  have hEp1Ne : (m₁.compactorEpoch == m₃.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hEp2Ne : (m₂.compactorEpoch == m₃.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hS12 : (m₁.seq == m₂.seq) = false := beq_false_of_ne (by omega)
  have hS21 : (m₂.seq == m₁.seq) = false := beq_false_of_ne (by omega)
  have hS13 : (m₁.seq == m₃.seq) = false := beq_false_of_ne (by omega)
  have hS31 : (m₃.seq == m₁.seq) = false := beq_false_of_ne (by omega)
  have hS23 : (m₂.seq == m₃.seq) = false := beq_false_of_ne (by omega)
  have hS32 : (m₃.seq == m₂.seq) = false := beq_false_of_ne (by omega)
  have hInit1 : acceptManifest none m₁ = true := by simp [acceptManifest, h1Wf]
  have hEarlierRes : resolveFromTrusted [m₁, m₂] = none := by
    have hM12 : maxCompactorEpoch [m₁, m₂] = m₁.compactorEpoch := by
      simp [maxCompactorEpoch, ← hEp12]
    rw [resolveFromTrusted_step (firstTop := m₁) (restTop := [m₂]) rfl
      (by simp [hM12, ← hEp12, sortManifestsBySeq, insertManifestBySeq, hSeq12])]
    simp [hM12, ← hEp12, foldAccept, hInit1, hFork12]
  have hTrusted : ([m₁, m₂, m₃].filter fun m =>
      decide (m.storeId = expectedStoreId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [m₁, m₂, m₃] := by
    simp [h1Store, h1Dom, h1Wf, h1Trust, h2Store, h2Dom, h2Wf, h2Trust, h3Store, h3Dom, h3Wf, h3Trust]
  have hNoEq : hasSeqEquivocation [m₁, m₂, m₃] = false := by
    simp [hasSeqEquivocation, hS12, hS21, hS13, hS31, hS23, hS32]
  have hMaxEp : maxCompactorEpoch [m₁, m₂, m₃] = m₃.compactorEpoch := by
    simp only [maxCompactorEpoch, List.foldl_cons, List.foldl_nil]
    omega
  have hStep : resolveFromTrusted [m₁, m₂, m₃] = none := by
    rw [resolveFromTrusted_step (firstTop := m₃) (restTop := []) rfl
      (by simp [hMaxEp, hEp1Ne, hEp2Ne, sortManifestsBySeq, insertManifestBySeq])]
    simp [hMaxEp, hEpLt, hEp2Lt, hLinkStale, hS21, hSeq13, hSeq23, hEarlierRes]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted, hNoEq]
  exact hStep

/-- **Cross-Epoch Watermark / `walHash` / `prevManifestHash` Rollback Rejected:**
If earlier-epoch manifest `prev` (`prev.compactorEpoch < next.compactorEpoch`,
`next.prevSeq = prev.seq`) is followed by a new-epoch manifest `next` that
violates `acceptManifest (some prev) next` (e.g., regresses a writer's watermark
`seq`, flips `walHash` at equal `seq`, or carries a forged `prevManifestHash ≠
manifestHash prev`), `resolveLatestManifest` fails closed (`none`)! -/
theorem resolveLatestManifest_no_cross_epoch_rollback {expectedStoreId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {prev next : Manifest}
    (hpStore : prev.storeId = expectedStoreId) (hpDom : prev.domain = domain)
    (hpWf : prev.wellFormed = true) (hpTrust : isTrusted prev = true)
    (hnStore : next.storeId = expectedStoreId) (hnDom : next.domain = domain)
    (hnWf : next.wellFormed = true) (hnTrust : isTrusted next = true)
    (hEpLt : prev.compactorEpoch < next.compactorEpoch)
    (hPrevLink : next.prevSeq = prev.seq)
    (hReject : acceptManifest (some prev) next = false) :
    resolveLatestManifest expectedStoreId domain isTrusted none [prev, next] = none := by
  have hSeqLt : prev.seq < next.seq := by
    have := manifestWellFormed_prevSeq_lt hnWf; omega
  have hMax : max prev.compactorEpoch next.compactorEpoch = next.compactorEpoch := by omega
  have hEpNe : (prev.compactorEpoch == next.compactorEpoch) = false := beq_false_of_ne (by omega)
  have hS12 : (prev.seq == next.seq) = false := beq_false_of_ne (by omega)
  have hS21 : (next.seq == prev.seq) = false := beq_false_of_ne (by omega)
  have hInitP : acceptManifest none prev = true := by simp [acceptManifest, hpWf]
  have hEarlierRes : resolveFromTrusted [prev] = some prev := by
    have hMp : maxCompactorEpoch [prev] = prev.compactorEpoch := by simp [maxCompactorEpoch]
    rw [resolveFromTrusted_step (firstTop := prev) (restTop := []) rfl
      (by simp [hMp, sortManifestsBySeq, insertManifestBySeq])]
    simp [hMp, foldAccept, hInitP]
  have hTrusted : ([prev, next].filter fun m =>
      decide (m.storeId = expectedStoreId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [prev, next] := by
    simp [hpStore, hpDom, hpWf, hpTrust, hnStore, hnDom, hnWf, hnTrust]
  have hNoEq : hasSeqEquivocation [prev, next] = false := by
    simp [hasSeqEquivocation, hS12, hS21]
  have hMaxEp : maxCompactorEpoch [prev, next] = next.compactorEpoch := by
    simp [maxCompactorEpoch, hMax]
  have hStep : resolveFromTrusted [prev, next] = none := by
    rw [resolveFromTrusted_step (firstTop := next) (restTop := []) rfl
      (by simp [hMaxEp, hEpNe, sortManifestsBySeq, insertManifestBySeq])]
    simp [hMaxEp, hEpLt, hPrevLink, hSeqLt, hEarlierRes, foldAccept, hReject]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted, hNoEq]
  exact hStep

/-- **Same-Epoch Fork Fails Closed (No Skipping Forked Manifests):**
If `m₁`, `m₂`, `m₃` are trusted manifests in the SAME `compactorEpoch` with
`m₁.seq < m₂.seq < m₃.seq` and `m₂` violates `acceptManifest (some m₁) m₂`
(e.g., regresses a watermark, flips `walHash`, or breaks `prevSeq`/`prevManifestHash`),
`resolveLatestManifest` returns `none` — it NEVER skips `m₂` to accept `m₃`! -/
theorem resolveLatestManifest_fails_closed_on_same_epoch_fork {expectedStoreId : Bytes}
    {domain : Domain} {isTrusted : Manifest → Bool} {m₁ m₂ m₃ : Manifest}
    (h1Store : m₁.storeId = expectedStoreId) (h1Dom : m₁.domain = domain)
    (h1Wf : m₁.wellFormed = true) (h1Trust : isTrusted m₁ = true)
    (h2Store : m₂.storeId = expectedStoreId) (h2Dom : m₂.domain = domain)
    (h2Wf : m₂.wellFormed = true) (h2Trust : isTrusted m₂ = true)
    (h3Store : m₃.storeId = expectedStoreId) (h3Dom : m₃.domain = domain)
    (h3Wf : m₃.wellFormed = true) (h3Trust : isTrusted m₃ = true)
    (hEp12 : m₁.compactorEpoch = m₂.compactorEpoch)
    (hEp23 : m₂.compactorEpoch = m₃.compactorEpoch)
    (hSeq12 : m₁.seq < m₂.seq) (hSeq23 : m₂.seq < m₃.seq)
    (hFork : acceptManifest (some m₁) m₂ = false) :
    resolveLatestManifest expectedStoreId domain isTrusted none [m₁, m₂, m₃] = none := by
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
      decide (m.storeId = expectedStoreId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [m₁, m₂, m₃] := by
    simp [h1Store, h1Dom, h1Wf, h1Trust, h2Store, h2Dom, h2Wf, h2Trust, h3Store, h3Dom, h3Wf, h3Trust]
  have hNoEq : hasSeqEquivocation [m₁, m₂, m₃] = false := by
    simp [hasSeqEquivocation, hS12, hS21, hS13, hS31, hS23, hS32]
  have hMaxEp : maxCompactorEpoch [m₁, m₂, m₃] = m₁.compactorEpoch := by
    simp [maxCompactorEpoch, ← hEp23, ← hEp12]
  have hStep : resolveFromTrusted [m₁, m₂, m₃] = none := by
    rw [resolveFromTrusted_step (firstTop := m₁) (restTop := [m₂, m₃]) rfl
      (by simp [hMaxEp, ← hEp23, ← hEp12, hSorted])]
    simp [hMaxEp, ← hEp23, ← hEp12, foldAccept, hInit1, hFork]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted, hNoEq]
  exact hStep

/-- A stale `_latest` hint is superseded by a valid, trusted, chain-linked
successor manifest discovered via `LIST manifests/`. -/
theorem resolveLatest_beats_stale_hint {expectedStoreId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {hint newer : Manifest}
    (hhStore : hint.storeId = expectedStoreId) (hhDom : hint.domain = domain)
    (hhWf : hint.wellFormed = true) (hhTrust : isTrusted hint = true)
    (hnStore : newer.storeId = expectedStoreId) (hnDom : newer.domain = domain)
    (hnWf : newer.wellFormed = true) (hnTrust : isTrusted newer = true)
    (hAccept : acceptManifest (some hint) newer = true) :
    resolveLatestManifest expectedStoreId domain isTrusted (some hint) [newer] = some newer := by
  have hParts : hint.seq < newer.seq ∧ newer.prevSeq = hint.seq ∧
      hint.compactorEpoch ≤ newer.compactorEpoch := by
    simp only [acceptManifest, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hAccept
    exact ⟨hAccept.2.1.1.1.1.2, hAccept.2.1.1.1.2, hAccept.2.1.2⟩
  have hMax : max hint.compactorEpoch newer.compactorEpoch = newer.compactorEpoch := by omega
  have hInitH : acceptManifest none hint = true := by simp [acceptManifest, hhWf]
  have hSeqNe1 : (hint.seq == newer.seq) = false := beq_false_of_ne (by omega)
  have hSeqNe2 : (newer.seq == hint.seq) = false := beq_false_of_ne (by omega)
  have hTrusted : ([hint, newer].filter fun m =>
      decide (m.storeId = expectedStoreId) && decide (m.domain = domain) && m.wellFormed && isTrusted m) =
      [hint, newer] := by
    simp [hhStore, hhDom, hhWf, hhTrust, hnStore, hnDom, hnWf, hnTrust]
  have hNoEq : hasSeqEquivocation [hint, newer] = false := by
    simp [hasSeqEquivocation, hSeqNe1, hSeqNe2]
  have hMaxEp : maxCompactorEpoch [hint, newer] = newer.compactorEpoch := by
    simp [maxCompactorEpoch, hMax]
  have hStep : resolveFromTrusted [hint, newer] = some newer := by
    by_cases hSameEp : hint.compactorEpoch = newer.compactorEpoch
    · rw [resolveFromTrusted_step (firstTop := hint) (restTop := [newer]) rfl
        (by simp [hMaxEp, hSameEp, sortManifestsBySeq, insertManifestBySeq, hParts.1])]
      simp [hMaxEp, hSameEp, foldAccept, hInitH, hAccept]
    · have hEpLt : hint.compactorEpoch < newer.compactorEpoch := by omega
      have hNe : (hint.compactorEpoch == newer.compactorEpoch) = false := beq_false_of_ne hSameEp
      have hEarlierRes : resolveFromTrusted [hint] = some hint := by
        have hMh : maxCompactorEpoch [hint] = hint.compactorEpoch := by simp [maxCompactorEpoch]
        rw [resolveFromTrusted_step (firstTop := hint) (restTop := []) rfl
          (by simp [hMh, sortManifestsBySeq, insertManifestBySeq])]
        simp [hMh, foldAccept, hInitH]
      rw [resolveFromTrusted_step (firstTop := newer) (restTop := []) rfl
        (by simp [hMaxEp, hNe, sortManifestsBySeq, insertManifestBySeq])]
      simp [hMaxEp, hEpLt, hParts.2.1, hParts.1, hEarlierRes, foldAccept, hAccept]
  unfold resolveLatestManifest
  dsimp only
  rw [hTrusted, hNoEq]
  exact hStep

/-- Cross-store manifest replay is rejected: manifests carrying a foreign
`storeId ≠ expectedStoreId` are filtered out before resolution. -/
theorem resolveLatest_rejects_foreign_store {expectedStoreId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {m : Manifest}
    (wrongStore : m.storeId ≠ expectedStoreId) :
    resolveLatestManifest expectedStoreId domain isTrusted (some m) [] = none := by
  have hNil : resolveFromTrusted [] = none := by rw [resolveFromTrusted]; rfl
  simp [resolveLatestManifest, wrongStore, hasSeqEquivocation, hNil]

/-! ## Concrete Bitset Bloom Filter & External Content-Addressed Hotcache -/

/-- Composite key bytes used for Bloom hashing and zone-map range checks:
`ns ++ [0x00] ++ key`. -/
def compositeKey (ns key : Bytes) : Bytes :=
  ns ++ 0x00 :: key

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

/-- Content-addressed BLAKE3 digest of an external multimap shard (`List Record`). -/
def shardDigest (rs : List Record) : Digest :=
  ⟨Blake3.hash256 (shardDomain ++ 0x00 :: Cbor.encode (shardLayout.toValue rs))⟩

/-- **Constructive Collision Extractor for `shardDigest`:**
Two `isValid` shards with equal `shardDigest` are either IDENTICAL or
constructively exhibit a `Blake3Collision` — an attacker cannot substitute a
forged shard under an authenticated `ZoneShardMeta.nodeId` without breaking
BLAKE3! -/
theorem shardDigest_injective_of_isValid {a b : List Record}
    (va : isValid a = true) (vb : isValid b = true)
    (same : shardDigest a = shardDigest b) : a = b ∨ Blake3Collision := by
  have ⟨haLen, haRecs⟩ := isValid_iff.mp va
  have ⟨hbLen, hbRecs⟩ := isValid_iff.mp vb
  rcases Blake3.eq_or_collision (Digest.mk.inj same) with hPre | hColl
  · obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective shardDomain_no_zero shardDomain_no_zero hPre
    have hWf : ∀ {xs : List Record}, xs.length < Cbor.limit → (∀ r ∈ xs, recordLayout.Valid r) →
        (shardLayout.toValue xs).wellFormed = true := by
      intro xs hLen hRs
      have hItems : ∀ (ys : List Record), (∀ r ∈ ys, (recordLayout.toValue r).wellFormed = true) →
          Cbor.wellFormedItems (ys.map recordLayout.toValue) = true := by
        intro ys
        induction ys with
        | nil => intro _; rfl
        | cons hd tl ih =>
          intro hAll
          simp only [List.map_cons, Cbor.wellFormedItems, hAll hd List.mem_cons_self, Bool.true_and]
          exact ih fun r hr => hAll r (List.mem_cons_of_mem _ hr)
      simp only [shardLayout, Cbor.Value.wellFormed, List.length_map, Bool.and_eq_true,
        decide_eq_true_eq]
      exact ⟨hLen, hItems xs fun r hr => (hRs r hr).1⟩
    have hVal := Cbor.encode_injective (hWf haLen haRecs) (hWf hbLen hbRecs) hEnc
    have hMapInj : ∀ {xs ys : List Record},
        (∀ r ∈ xs, recordLayout.Valid r) → (∀ r ∈ ys, recordLayout.Valid r) →
        xs.map recordLayout.toValue = ys.map recordLayout.toValue → xs = ys := by
      intro xs
      induction xs with
      | nil =>
        intro ys _ _ h; cases ys with
        | nil => rfl
        | cons _ _ => cases h
      | cons x xs ih =>
        intro ys vx vy h
        cases ys with
        | nil => cases h
        | cons y ys =>
          simp only [List.map_cons, List.cons.injEq] at h
          have hX := (vx x List.mem_cons_self).2
          have hY := (vy y List.mem_cons_self).2
          rw [h.1, hY] at hX
          have hEq : x = y := Option.some.inj hX.symm
          subst hEq
          exact congrArg (x :: ·) (ih
            (fun r hr => vx r (List.mem_cons_of_mem _ hr))
            (fun r hr => vy r (List.mem_cons_of_mem _ hr)) h.2)
    exact .inl (hMapInj haRecs hbRecs (Cbor.Value.array.inj hVal))
  · exact .inr hColl

/-- Compact zone-map metadata stored inside `Hotcache`: carries ONLY
`(minKey, maxKey, nodeId)` — NO inline copy of the shard's records! -/
structure ZoneShardMeta where
  minKey : Bytes
  maxKey : Bytes
  nodeId : Digest
  deriving DecidableEq, Repr

/-- Whether `k` lies within `[z.minKey, z.maxKey]` lexicographically. -/
def ZoneShardMeta.contains (z : ZoneShardMeta) (k : Bytes) : Bool :=
  decide (¬ (k < z.minKey)) && decide (¬ (z.maxKey < k))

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

private def zoneShardMetaToValue (z : ZoneShardMeta) : Cbor.Value :=
  .array [.bytes z.minKey, .bytes z.maxKey, Format.digestValue z.nodeId]

private def zoneShardMetaFromValue : Cbor.Value → Option ZoneShardMeta
  | .array [.bytes minK, .bytes maxK, nidV] =>
    (Format.readDigest nidV).map fun nid => ⟨minK, maxK, nid⟩
  | _ => none

private theorem zoneShardMeta_exact :
    ∀ v z, zoneShardMetaFromValue v = some z → zoneShardMetaToValue z = v := by
  intro v z h
  unfold zoneShardMetaFromValue at h
  split at h
  · obtain ⟨nid, hNid, rfl⟩ := Option.map_eq_some_iff.mp h
    simp only [zoneShardMetaToValue, Format.digestValue_of_readDigest hNid]
  · cases h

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

/-- Canonical BLAKE3 digest of a `Hotcache` (committed in `Manifest.hotcacheHash`
to prevent untrusted buckets/MitM from substituting a forged all-false Bloom
filter!). -/
def hotcacheDigest (hc : Hotcache) : Digest :=
  ⟨Blake3.hash256 (hotcacheDomain ++ 0x00 :: encodeHotcache hc)⟩

/-- **Constructive Collision Extractor for `hotcacheDigest`:**
Any two wire-valid `Hotcache`s (`hotcacheLayout.Valid`) with equal
`hotcacheDigest` are either identical or constructively exhibit a
`Blake3Collision`! -/
theorem hotcacheDigest_injective_of_valid {a b : Hotcache}
    (va : hotcacheLayout.Valid a) (vb : hotcacheLayout.Valid b)
    (same : hotcacheDigest a = hotcacheDigest b) : a = b ∨ Blake3Collision := by
  rcases Blake3.eq_or_collision (Digest.mk.inj same) with hPre | hColl
  · obtain ⟨_, hEnc⟩ :=
      Ident.zero_terminated_injective hotcacheDomain_no_zero hotcacheDomain_no_zero hPre
    exact .inl (hotcacheLayout.encode_injective va vb hEnc)
  · exact .inr hColl

/-- Whether a `ZoneShardMeta` has non-inverted interval bounds (`minKey ≤ maxKey`)
and a 32-byte shard digest. -/
def ZoneShardMeta.wellFormed (z : ZoneShardMeta) : Bool :=
  decide (¬ (z.maxKey < z.minKey)) && (z.nodeId.bytes.length == 32)

/-- Whether a `Hotcache`'s `ZoneShardMeta` list has well-formed, monotonically
ordered intervals (`minKey ≤ maxKey`, and `a.maxKey ≤ b.minKey` across adjacent
shards). -/
def shardsOrdered : List ZoneShardMeta → Bool
  | [] => true
  | [z] => z.wellFormed
  | a :: b :: rest =>
    a.wellFormed && decide (¬ (b.minKey < a.maxKey)) && shardsOrdered (b :: rest)

/-- Computable wire-validity + zone-interval check enforced by `hotcacheLookup`
before trusting a `Hotcache`'s Bloom filter or shard intervals:
equivalent to `hotcacheLayout.Valid hc ∧ shardsOrdered hc.shards = true`. -/
def hotcacheWellFormed (hc : Hotcache) : Bool :=
  (decodeHotcache (encodeHotcache hc) == some hc) && shardsOrdered hc.shards

theorem hotcacheWellFormed_iff (hc : Hotcache) :
    hotcacheWellFormed hc = true ↔ hotcacheLayout.Valid hc ∧ shardsOrdered hc.shards = true := by
  simp [hotcacheWellFormed, decodeHotcache_eq_some_iff]

/-- Groups a sorted multimap into contiguous chunks of size `n`. -/
def chunkListFuel (n : Nat) : Nat → List Record → List (List Record)
  | _, [] => []
  | 0, xs => [xs]
  | fuel + 1, xs =>
    if n == 0 then [xs]
    else xs.take n :: chunkListFuel n fuel (xs.drop n)

def chunkList (n : Nat) (xs : List Record) : List (List Record) :=
  chunkListFuel n xs.length xs

/-- Computes one `(ZoneShardMeta, chunk)` pair for a non-empty chunk, binding
`nodeId := shardDigest chunk` to the shard's full content. -/
def makeZoneShardPair (chunk : List Record) : Option (ZoneShardMeta × List Record) :=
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
    let nid := shardDigest chunk
    some (⟨minK, maxK, nid⟩, chunk)

/-- Builds BOTH the compact `Hotcache` metadata AND the external content-addressed
shard list `List (Digest × List Record)` from a `Multimap` `m`. -/
def buildHotcacheWithShards (treeRoot : Digest) (m : Multimap) (bloomBits shardSize : Nat) :
    Hotcache × List (Digest × List Record) :=
  let pairs := (chunkList shardSize m).filterMap makeZoneShardPair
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
1. guards `hc.root == manifest.treeRoot`, `hotcacheDigest hc == manifest.hotcacheHash`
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

/-- **Forged Hotcache Rejection:** Any untrusted `Hotcache` (e.g., an attacker's
all-false Bloom filter matching `manifest.treeRoot`) whose `hotcacheDigest` does
not match `manifest.hotcacheHash` ALWAYS returns `none` (NEVER `some []`)! -/
theorem hotcache_forged_bloom_rejected (manifest : Manifest) (hc : Hotcache)
    (fetchShard : Digest → Option (List Record)) (ns key : Bytes)
    (forged : hotcacheDigest hc ≠ manifest.hotcacheHash) :
    hotcacheLookup manifest hc fetchShard ns key = none := by
  have hBne : (hotcacheDigest hc != manifest.hotcacheHash) = true := bne_iff_ne.mpr forged
  simp [hotcacheLookup, hBne]

private theorem bytes_lt_asymm {a b : Bytes} (ab : a < b) : ¬ (b < a) :=
  List.lt_asymm ab

private theorem bytes_le_trans {a b c : Bytes} (ab : ¬ (b < a)) (bc : ¬ (c < b)) : ¬ (c < a) := by
  intro ca
  have tri : ∀ x y : Bytes, x < y ∨ x = y ∨ y < x := by
    intro x
    induction x with
    | nil => intro y; cases y; exact .inr (.inl rfl); exact .inl (by simp)
    | cons u us ih =>
      intro y
      cases y with
      | nil => exact .inr (.inr (by simp))
      | cons v vs =>
        by_cases huv : u < v
        · exact .inl (List.cons_lt_cons_iff.mpr (.inl huv))
        · by_cases hvu : v < u
          · exact .inr (.inr (List.cons_lt_cons_iff.mpr (.inl hvu)))
          · have heq : u = v := by
              have h1 : ¬ (u.toNat < v.toNat) := fun h => huv (UInt8.lt_iff_toNat_lt.mpr h)
              have h2 : ¬ (v.toNat < u.toNat) := fun h => hvu (UInt8.lt_iff_toNat_lt.mpr h)
              exact UInt8.toNat_inj.mp (by omega)
            subst heq
            rcases ih vs with h1 | rfl | h2
            · exact .inl (List.cons_lt_cons_iff.mpr (.inr ⟨rfl, h1⟩))
            · exact .inr (.inl rfl)
            · exact .inr (.inr (List.cons_lt_cons_iff.mpr (.inr ⟨rfl, h2⟩)))
  rcases tri b a with h | rfl | h
  · exact ab h
  · exact bc ca
  · exact bc (List.lt_trans ca h)

private theorem makeZoneShardPair_covers {chunk : List Record} {z : ZoneShardMeta}
    {out : List Record} (built : makeZoneShardPair chunk = some (z, out))
    {r : Record} (mem : r ∈ chunk) :
    z.contains (compositeKey r.rkey.ns r.rkey.key) = true ∧ z.nodeId = shardDigest chunk ∧ out = chunk := by
  cases chunk with
  | nil => cases built
  | cons first rest =>
    simp only [makeZoneShardPair, Option.some.injEq, Prod.mk.injEq] at built
    obtain ⟨rfl, rfl⟩ := built
    have foldMin : ∀ (rs : List Record) (init : Bytes),
        (¬ (init < rs.foldl (fun acc x =>
            let ck := compositeKey x.rkey.ns x.rkey.key; if ck < acc then ck else acc) init)) ∧
        ∀ x ∈ rs, ¬ (compositeKey x.rkey.ns x.rkey.key <
            rs.foldl (fun acc y =>
              let ck := compositeKey y.rkey.ns y.rkey.key; if ck < acc then ck else acc) init) := by
      intro rs
      induction rs with
      | nil => intro init; exact ⟨List.lt_irrefl _, fun _ h => by cases h⟩
      | cons hd tl ih =>
        intro init
        simp only [List.foldl_cons]
        split
        · rename_i hlt
          have ⟨hHd, hTl⟩ := ih (compositeKey hd.rkey.ns hd.rkey.key)
          refine ⟨bytes_le_trans hHd (bytes_lt_asymm hlt), fun x hx => ?_⟩
          rcases List.mem_cons.mp hx with rfl | hmem
          · exact hHd
          · exact hTl x hmem
        · rename_i hNotLt
          have ⟨hInit, hTl⟩ := ih init
          refine ⟨hInit, fun x hx => ?_⟩
          rcases List.mem_cons.mp hx with rfl | hmem
          · exact bytes_le_trans hInit hNotLt
          · exact hTl x hmem
    have foldMax : ∀ (rs : List Record) (init : Bytes),
        (¬ (rs.foldl (fun acc x =>
            let ck := compositeKey x.rkey.ns x.rkey.key; if acc < ck then ck else acc) init < init)) ∧
        ∀ x ∈ rs, ¬ (rs.foldl (fun acc y =>
            let ck := compositeKey y.rkey.ns y.rkey.key; if acc < ck then ck else acc) init <
            compositeKey x.rkey.ns x.rkey.key) := by
      intro rs
      induction rs with
      | nil => intro init; exact ⟨List.lt_irrefl _, fun _ h => by cases h⟩
      | cons hd tl ih =>
        intro init
        simp only [List.foldl_cons]
        split
        · rename_i hlt
          have ⟨hHd, hTl⟩ := ih (compositeKey hd.rkey.ns hd.rkey.key)
          refine ⟨bytes_le_trans (bytes_lt_asymm hlt) hHd, fun x hx => ?_⟩
          rcases List.mem_cons.mp hx with rfl | hmem
          · exact hHd
          · exact hTl x hmem
        · rename_i hNotLt
          have ⟨hInit, hTl⟩ := ih init
          refine ⟨hInit, fun x hx => ?_⟩
          rcases List.mem_cons.mp hx with rfl | hmem
          · exact bytes_le_trans hNotLt hInit
          · exact hTl x hmem
    have ⟨hMin0, hMinR⟩ := foldMin rest (compositeKey first.rkey.ns first.rkey.key)
    have ⟨hMax0, hMaxR⟩ := foldMax rest (compositeKey first.rkey.ns first.rkey.key)
    refine ⟨?_, rfl, rfl⟩
    simp only [ZoneShardMeta.contains, Bool.and_eq_true, decide_eq_true_eq]
    rcases List.mem_cons.mp mem with rfl | hRest
    · exact ⟨hMin0, hMax0⟩
    · exact ⟨hMinR r hRest, hMaxR r hRest⟩

private theorem chunkListFuel_flatten (n : Nat) : ∀ (fuel : Nat) (xs : List Record),
    (chunkListFuel n fuel xs).flatten = xs
  | _, [] => by simp [chunkListFuel]
  | 0, x :: xs => by simp [chunkListFuel]
  | fuel + 1, x :: xs => by
    unfold chunkListFuel
    split
    · simp
    · simp only [List.flatten_cons, chunkListFuel_flatten n fuel]
      exact List.take_append_drop n (x :: xs)

private theorem chunkList_flatten (n : Nat) (xs : List Record) :
    (chunkList n xs).flatten = xs :=
  chunkListFuel_flatten n xs.length xs

private theorem filterMap_makeZoneShardPair_flatten (chunks : List (List Record)) :
    ((chunks.filterMap makeZoneShardPair).map Prod.snd).flatten = chunks.flatten := by
  induction chunks with
  | nil => rfl
  | cons c cs ih =>
    cases c with
    | nil =>
      simp only [List.filterMap_cons, makeZoneShardPair, List.flatten_cons, List.nil_append]
      exact ih
    | cons r rs =>
      simp only [List.filterMap_cons, makeZoneShardPair, List.map_cons, List.flatten_cons, ih]

private theorem list_len_le_flatten {α : Type} : ∀ {xs : List α} {xss : List (List α)},
    xs ∈ xss → xs.length ≤ xss.flatten.length
  | _, [], h => by cases h
  | xs, hd :: tl, h => by
    simp only [List.flatten_cons, List.length_append]
    rcases List.mem_cons.mp h with rfl | hTl
    · exact Nat.le_add_right _ _
    · exact Nat.le_trans (list_len_le_flatten hTl) (Nat.le_add_left _ _)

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

private theorem makeZoneShardPair_endpoints {chunk : List Record} {z : ZoneShardMeta}
    {out : List Record} (built : makeZoneShardPair chunk = some (z, out)) :
    (∃ r ∈ chunk, compositeKey r.rkey.ns r.rkey.key = z.minKey) ∧
      (∃ r ∈ chunk, compositeKey r.rkey.ns r.rkey.key = z.maxKey) ∧
      z.wellFormed = true := by
  cases chunk with
  | nil => cases built
  | cons first rest =>
    simp only [makeZoneShardPair, Option.some.injEq, Prod.mk.injEq] at built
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
    have hMin := foldMinMem rest _ first List.mem_cons_self rfl
      (fun x hx => List.mem_cons_of_mem _ hx)
    have hMax := foldMaxMem rest _ first List.mem_cons_self rfl
      (fun x hx => List.mem_cons_of_mem _ hx)
    obtain ⟨rMin, hrMin, hEqMin⟩ := hMin
    have hBuiltSelf : makeZoneShardPair (first :: rest) =
        some (⟨rest.foldl (fun acc r => let ck := compositeKey r.rkey.ns r.rkey.key; if ck < acc then ck else acc)
              (compositeKey first.rkey.ns first.rkey.key),
            rest.foldl (fun acc r => let ck := compositeKey r.rkey.ns r.rkey.key; if acc < ck then ck else acc)
              (compositeKey first.rkey.ns first.rkey.key),
            shardDigest (first :: rest)⟩, first :: rest) := rfl
    have hCov := (makeZoneShardPair_covers hBuiltSelf hrMin).1
    simp only [ZoneShardMeta.contains, Bool.and_eq_true, decide_eq_true_eq] at hCov
    refine ⟨⟨rMin, hrMin, hEqMin⟩, hMax, ?_⟩
    simp only [ZoneShardMeta.wellFormed, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq,
      shardDigest, Blake3.hash256_length]
    exact ⟨by rw [← hEqMin]; exact hCov.2, trivial⟩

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
    (hCan : isCanonical m = true) (hValid : isValid m = true) (bloomBits shardSize : Nat) :
    shardsOrdered (buildHotcacheWithShards treeRoot m bloomBits shardSize).1.shards = true := by
  have hPairCan : m.Pairwise (fun a b => a.rkey.lt b.rkey = true) :=
    (isCanonical_iff.mp hCan).1
  have hAllNoZero : ∀ r ∈ m, (0x00 : UInt8) ∉ r.rkey.ns := by
    intro r hr
    have hV := (isValid_iff.mp hValid).2 r hr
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
  have hFlat : (chunkList shardSize m).flatten.Pairwise
      (fun a b => ¬ (compositeKey b.rkey.ns b.rkey.key < compositeKey a.rkey.ns a.rkey.key)) := by
    rw [chunkList_flatten]; exact hPairCk
  have hOrd : ∀ (chunks : List (List Record)),
      chunks.flatten.Pairwise
        (fun a b => ¬ (compositeKey b.rkey.ns b.rkey.key < compositeKey a.rkey.ns a.rkey.key)) →
      shardsOrdered ((chunks.filterMap makeZoneShardPair).map Prod.fst) = true := by
    intro chunks
    induction chunks with
    | nil => intro _; rfl
    | cons c rest ih =>
      intro hP
      have ⟨hCross, hRestP⟩ := pairwise_flatten_cross hP
      have hIh := ih hRestP
      cases c with
      | nil =>
        simp only [List.filterMap_cons, makeZoneShardPair]
        exact hIh
      | cons r rs =>
        let z : ZoneShardMeta :=
          ⟨rs.foldl (fun acc x => let ck := compositeKey x.rkey.ns x.rkey.key; if ck < acc then ck else acc)
              (compositeKey r.rkey.ns r.rkey.key),
           rs.foldl (fun acc x => let ck := compositeKey x.rkey.ns x.rkey.key; if acc < ck then ck else acc)
              (compositeKey r.rkey.ns r.rkey.key),
           shardDigest (r :: rs)⟩
        have hBuilt : makeZoneShardPair (r :: rs) = some (z, r :: rs) := rfl
        simp only [List.filterMap_cons, hBuilt, List.map_cons]
        obtain ⟨_, ⟨rMax, hrMax, hEqMax⟩, hZw⟩ := makeZoneShardPair_endpoints hBuilt
        cases hRestMap : (rest.filterMap makeZoneShardPair).map Prod.fst with
        | nil =>
          simp [shardsOrdered, hZw]
        | cons z₂ zs =>
          rw [hRestMap] at hIh
          have hZ2Mem : z₂ ∈ (rest.filterMap makeZoneShardPair).map Prod.fst := by
            rw [hRestMap]; exact List.mem_cons_self
          obtain ⟨⟨z₂', c₂⟩, hPairMem, hZ2Eq⟩ := List.mem_map.mp hZ2Mem
          dsimp only at hZ2Eq
          subst hZ2Eq
          obtain ⟨c₂Raw, hc₂In, hc₂Built⟩ := List.mem_filterMap.mp hPairMem
          obtain ⟨⟨rMin, hrMin, hEqMin⟩, _, _⟩ := makeZoneShardPair_endpoints hc₂Built
          have hLe := hCross rMax hrMax c₂Raw hc₂In rMin hrMin
          rw [hEqMax, hEqMin] at hLe
          simp [shardsOrdered, hZw, hLe, hIh]
  exact hOrd (chunkList shardSize m) hFlat

/-- Snapshot-authority authenticity contract binding an L1 `Manifest` to its
canonical multimap `l1`, `Hotcache` `hc`, and external shards `externalShards`. -/
def ManifestHotcacheAuthentic (manifest : Manifest) (l1 : Multimap)
    (hc : Hotcache) (externalShards : List (Digest × List Record))
    (bloomBits shardSize : Nat) : Prop :=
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
to the authentic `hc` or constructively exhibits a `Blake3Collision`! -/
theorem hotcacheLookup_no_forged_hotcache {manifest : Manifest} {l1 : Multimap} {hc hc' : Hotcache}
    {externalShards : List (Digest × List Record)} {bloomBits shardSize : Nat}
    (auth : ManifestHotcacheAuthentic manifest l1 hc externalShards bloomBits shardSize)
    {fetchShard : Digest → Option (List Record)} {ns key : Bytes} {res : List Record}
    (ok : hotcacheLookup manifest hc' fetchShard ns key = some res) :
    hc' = hc ∨ Blake3Collision := by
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
    exact hotcacheDigest_injective_of_valid hWf' auth.2.2.2.2.2.2.1 hDigEq

/-- **Non-Tautological External Content-Addressed Hotcache Equivalence:**
For ANY canonical, valid multimap `m`, ANY `bloomBits > 0`, ANY `shardSize`,
ANY wire-valid built Hotcache (`hotcacheLayout.Valid hc`) committed in
`manifest.hotcacheHash`, ANY faithful external `fetchShard` serving every
`(nid, chunk)` produced by `buildHotcacheWithShards` (verified via `isValid` +
`shardDigest`), and ANY `(ns, key)`:
`hotcacheLookup manifest hc fetchShard ns key = some (fullTreeLookup m ns key)`! -/
theorem hotcache_lookup_equiv (manifest : Manifest) (m : Multimap)
    (hCan : isCanonical m = true)
    (hValid : isValid m = true)
    {bloomBits : Nat} (pos : 0 < bloomBits) (shardSize : Nat)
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
  have ⟨hMLen, hMRecs⟩ := isValid_iff.mp hValid
  have hLenB : (buildBloom bloomBits m).length = bloomBits := buildBloom_length bloomBits m
  have hNe0 : (bloomBits == 0) = false := beq_false_of_ne (by omega)
  have hHcWf : hotcacheWellFormed (buildHotcacheWithShards manifest.treeRoot m bloomBits shardSize).1 = true :=
    (hotcacheWellFormed_iff _).mpr ⟨hHcValid,
      buildHotcacheWithShards_shardsOrdered manifest.treeRoot hCan hValid bloomBits shardSize⟩
  unfold hotcacheLookup
  rw [hHcHash, hHcWf]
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
    have hPairsOk : ∀ pair ∈ (chunkList shardSize m).filterMap makeZoneShardPair,
        fetchShard pair.1.nodeId = some pair.2 ∧
        isValid pair.2 = true ∧
        shardDigest pair.2 = pair.1.nodeId ∧
        ∀ r ∈ pair.2, pair.1.contains (compositeKey r.rkey.ns r.rkey.key) = true := by
      intro pair hPair
      obtain ⟨chunk, hChunkMem, hMake⟩ := List.mem_filterMap.mp hPair
      have hF : fetchShard pair.1.nodeId = some pair.2 :=
        hStore (pair.1.nodeId, pair.2) (List.mem_map.mpr ⟨pair, hPair, rfl⟩)
      cases chunk with
      | nil => cases hMake
      | cons hd tl =>
        have hBase := makeZoneShardPair_covers hMake List.mem_cons_self
        have hPairVal : isValid pair.2 = true := by
          rw [hBase.2.2]
          refine isValid_iff.mpr ⟨?_, fun r hr => ?_⟩
          · have hLenLe : (hd :: tl).length ≤ (chunkList shardSize m).flatten.length :=
              list_len_le_flatten hChunkMem
            rw [chunkList_flatten] at hLenLe
            omega
          · have hInFlat : r ∈ (chunkList shardSize m).flatten :=
              List.mem_flatten.mpr ⟨hd :: tl, hChunkMem, hr⟩
            rw [chunkList_flatten] at hInFlat
            exact hMRecs r hInFlat
        refine ⟨hF, hPairVal, ?_, fun r hr => ?_⟩
        · rw [hBase.2.2]; exact hBase.2.1.symm
        · rw [hBase.2.2] at hr
          exact (makeZoneShardPair_covers hMake hr).1
    rw [aux _ hPairsOk, filterMap_makeZoneShardPair_flatten, chunkList_flatten]
    have hCanLookup : isCanonical (m.filter p) = true :=
      isCanonical_iff.mpr (lookup_canonical (isCanonical_iff.mp hCan) ns key)
    simp [hCanLookup, fullTreeLookup, lookup, p]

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

/-- Prefix of all WAL delta-pack tombstones (`gc/trash-wal/`). -/
def walTrashPrefix : Bytes :=
  Format.Keys.gcPart ++ 0x2F :: Format.Keys.trashWalPart ++ [0x2F]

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
(which remains untouched): clears EVERY per-domain `<domain>/leases/compact`
AND all copied `gc/trash-wal/` WAL delta-pack tombstones from a restored raw
byte-keyed bucket so stale compaction leases and WAL tombstones from the source
store cannot persist into the restored store. -/
def restoreCatalog (bucket : Store.Bucket Bytes Bytes) : Store.Bucket Bytes Bytes :=
  { bucket with
    entries := fun k =>
      if isCompactLeaseKey k || Store.bytesPrefix walTrashPrefix k then none
      else bucket.entries k }

theorem restoreCatalog_clears_lease (bucket : Store.Bucket Bytes Bytes) {domain : Domain}
    (vd : Format.Keys.domainValid domain = true) :
    (restoreCatalog bucket).entries (compactLeaseKey domain) = none := by
  have hRender : (CatalogKey.compactLease domain).render = compactLeaseKey domain := rfl
  have hParse : CatalogKey.parse (compactLeaseKey domain) = some (.compactLease domain) := by
    rw [← hRender]
    exact CatalogKey.parse_render vd
  simp [restoreCatalog, isCompactLeaseKey, hParse]

theorem restoreCatalog_clears_wal_tombstones (bucket : Store.Bucket Bytes Bytes)
    (domain : Domain) (writer : Bytes) (packId : Digest) (nonce : Bytes) :
    (restoreCatalog bucket).entries
      (Format.Keys.render (.walTombstone domain writer packId nonce)) = none := by
  have hPre : Store.bytesPrefix walTrashPrefix
      (Format.Keys.render (.walTombstone domain writer packId nonce)) = true := by
    have hPref : ∀ (p q : Bytes), Store.bytesPrefix p (p ++ q) = true := by
      intro p
      induction p with
      | nil => intro _; simp [Store.bytesPrefix]
      | cons x xs ih => intro q; simp [Store.bytesPrefix, ih q]
    have hEq : Format.Keys.render (.walTombstone domain writer packId nonce) =
        walTrashPrefix ++ Refs.join (domainParts domain ++ [writer, packStem packId nonce]) := by
      unfold Format.Keys.render Format.Keys.Key.parts walTrashPrefix
      cases domain <;> simp [domainParts, Refs.join, List.append_assoc]
    rw [hEq]
    exact hPref walTrashPrefix _
  simp [restoreCatalog, hPre]

theorem restoreCatalog_preserves_other (bucket : Store.Bucket Bytes Bytes) {k : Bytes}
    (hNotLease : isCompactLeaseKey k = false)
    (hNotWalTrash : Store.bytesPrefix walTrashPrefix k = false) :
    (restoreCatalog bucket).entries k = bucket.entries k := by
  simp [restoreCatalog, hNotLease, hNotWalTrash]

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
  | writeSnapshot (domain : Domain) (seq : Nat) (payload : Bytes)
  | createTimestamp (domain : Domain) (payload : Bytes)
  | refreshTimestamp (domain : Domain) (tag : Nat) (payload : Bytes)
  | commitManifest (domain : Domain) (seq : Nat) (payload : Bytes)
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
  | .writeSnapshot d seq p => .create (CatalogKey.snapshot d seq).render p
  | .createTimestamp d p => .create (CatalogKey.timestamp d).render p
  | .refreshTimestamp d tag p => .swap (CatalogKey.timestamp d).render tag p
  | .commitManifest d seq p => .create (manifestKey d seq) p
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
  | .writeSnapshot d _ _ | .createTimestamp d _ | .refreshTimestamp d _ _
  | .commitManifest d _ _ | .createLatestHint d _ | .updateLatestHint d _ _
  | .createLease d _ | .swapLease d _ _ => some d

private theorem join_domain_prefix (d : Domain) (rest : List Bytes) (hNe : rest ≠ []) :
    Store.bytesPrefix (Refs.join (domainParts d) ++ [0x2F]) (Refs.join (domainParts d ++ rest)) = true := by
  have hJoin : Refs.join (domainParts d ++ rest) =
      (Refs.join (domainParts d) ++ [0x2F]) ++ Refs.join rest := by
    cases rest with
    | nil => exact absurd rfl hNe
    | cons r rs =>
      cases d <;> simp [domainParts, Refs.join, List.append_assoc]
  rw [hJoin]
  exact Store.bytesPrefix_append _ _

/-- **Type-Enforced Domain Confinement of Compactor Writes:** Every write
`CompactorOp` targeting domain `d` writes exclusively to a key starting with
`<d>/` (`Refs.join (domainParts d) ++ [0x2F]`), so a prefix-scoped `ScopedStore`
compactor for domain `d` never touches global keys or another domain's prefix. -/
theorem compactor_op_domain_confined {op : CompactorOp} {d : Domain}
    (hDom : op.writeDomain? = some d) :
    Store.bytesPrefix (Refs.join (domainParts d) ++ [0x2F]) (requestKey op.toRequest) = true := by
  cases op with
  | read _ => cases hDom
  | writeImmutablePack d' _ _ _ | writeImmutablePackIndex d' _ _ _
  | writeHotcache d' _ _ | writeShard d' _ _ | writePackDir d' _ _
  | writeSnapshot d' _ _ | createTimestamp d' _ | refreshTimestamp d' _ _
  | createLease d' _ | swapLease d' _ _ =>
    cases hDom
    exact join_domain_prefix d _ (by simp [CatalogKey.relParts])
  | commitManifest d' seq _ =>
    cases hDom
    dsimp only [CompactorOp.toRequest, requestKey, manifestKey, manifestsPrefix]
    have hEq : (Refs.join (domainParts d ++ [manifestsPart]) ++ [0x2F]) ++ seqText seq ++ manifestSuffix =
        (Refs.join (domainParts d) ++ [0x2F]) ++
          (manifestsPart ++ [0x2F] ++ seqText seq ++ manifestSuffix) := by
      cases d <;> simp [domainParts, Refs.join, List.append_assoc]
    rw [hEq]
    exact Store.bytesPrefix_append _ _
  | createLatestHint d' _ | updateLatestHint d' _ _ =>
    cases hDom
    dsimp only [CompactorOp.toRequest, requestKey, latestHintKey, manifestsPrefix]
    have hEq : (Refs.join (domainParts d ++ [manifestsPart]) ++ [0x2F]) ++ latestPart =
        (Refs.join (domainParts d) ++ [0x2F]) ++ (manifestsPart ++ [0x2F] ++ latestPart) := by
      cases d <;> simp [domainParts, Refs.join, List.append_assoc]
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
  | writeShard _ _ _ | writePackDir _ _ _ | writeSnapshot _ _ _ | createTimestamp _ _
  | commitManifest _ _ _ | createLatestHint _ _ | createLease _ _ =>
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

/-- Converts a provenance-attributed WAL entry (from `Wal.scanWriterChain`)
into a canonical `Multimap.Record`, deriving `variantId` and
`unsignedPayloadHash` deterministically and preserving issuer-signed root
`originClaims` + bounded `effectiveAttestedAt`. -/
def recordOfAttributed (hash : Hash) (authScheme : Authz.Scheme) (ae : Wal.AttributedEntry) :
    Record :=
  let tokId := ae.token.id hash authScheme
  let vid := Wal.computeVariantId ae.domain tokId ae.entry
  let uph := Wal.computeUnsignedPayloadHash ae.domain ae.entry
  ⟨⟨ae.entry.ns, ae.entry.key, vid⟩,
    ⟨ae.entry.contentId, uph, tokId, ae.entry.metadata,
      sortLabels ae.token.root.claims, ae.effectiveAttestedAt⟩⟩

private theorem domainValue_wellFormed : {d : Domain} → Format.Token.domainValid d = true →
    (Format.Token.domainValue d).wellFormed = true
  | .public, _ => by simp [Format.Token.domainValue, Cbor.Value.wellFormed, Cbor.limit]
  | .private name, hd => by
    simp only [Format.Token.domainValid, validUtf8Name, validName, Bool.and_eq_true,
      decide_eq_true_eq] at hd
    simp only [Format.Token.domainValue, Cbor.Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨by unfold Cbor.limit; omega, hd.1.2⟩

/-- **Constructive Collision Extractor for `KeyCompatible`:**
If two attributed WAL entries with valid domains, 32-byte token IDs, and
well-formed CBOR entry values produce records with the same `RecordKey` (same
`variantId`), then either their immutable `EntryValue` fields
`(contentId, unsignedPayloadHash, writerTokenId, metadata)` are identical, or
they constructively exhibit a `Blake3Collision`! -/
theorem recordOfAttributed_compatible {hash : Hash} {authScheme : Authz.Scheme}
    {a b : Wal.AttributedEntry}
    (da : Format.Token.domainValid a.domain = true) (db : Format.Token.domainValid b.domain = true)
    (ta : (a.token.id hash authScheme).bytes.length < Cbor.limit)
    (tb : (b.token.id hash authScheme).bytes.length < Cbor.limit)
    (ea : (Wal.entryValue a.entry).wellFormed = true) (eb : (Wal.entryValue b.entry).wellFormed = true)
    (sameKey : (recordOfAttributed hash authScheme a).rkey = (recordOfAttributed hash authScheme b).rkey) :
    (recordOfAttributed hash authScheme a).val.Compatible (recordOfAttributed hash authScheme b).val ∨
      Blake3Collision := by
  have hVid : Wal.computeVariantId a.domain (a.token.id hash authScheme) a.entry =
      Wal.computeVariantId b.domain (b.token.id hash authScheme) b.entry :=
    congrArg RecordKey.variantId sameKey
  unfold Wal.computeVariantId Wal.domainHash at hVid
  rcases Blake3.eq_or_collision (Digest.mk.inj hVid) with hPre | hColl
  · have hTagNoZero : (0 : UInt8) ∉ Wal.variantIdDomain := by decide
    obtain ⟨_, hEnc⟩ := Ident.zero_terminated_injective hTagNoZero hTagNoZero hPre
    have hWfA : (Cbor.Value.array [Format.Token.domainValue a.domain,
        .bytes (a.token.id hash authScheme).bytes, Wal.entryValue a.entry]).wellFormed = true := by
      simp only [Cbor.Value.wellFormed, Cbor.wellFormedItems, domainValue_wellFormed da, ea,
        Bool.and_eq_true, decide_eq_true_eq, List.length_cons, List.length_nil]
      refine ⟨by unfold Cbor.limit; omega, trivial, ta, trivial, trivial⟩
    have hWfB : (Cbor.Value.array [Format.Token.domainValue b.domain,
        .bytes (b.token.id hash authScheme).bytes, Wal.entryValue b.entry]).wellFormed = true := by
      simp only [Cbor.Value.wellFormed, Cbor.wellFormedItems, domainValue_wellFormed db, eb,
        Bool.and_eq_true, decide_eq_true_eq, List.length_cons, List.length_nil]
      refine ⟨by unfold Cbor.limit; omega, trivial, tb, trivial, trivial⟩
    have hVal := Cbor.encode_injective hWfA hWfB hEnc
    simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.bytes.injEq] at hVal
    obtain ⟨hDomVal, hTokBytes, hEntVal, _⟩ := hVal
    have hDomEq : a.domain = b.domain := by
      have h := congrArg Format.Token.domainOf hDomVal
      rw [Format.Token.domain_roundtrip da, Format.Token.domain_roundtrip db] at h
      exact Option.some.inj h
    have hTokEq : a.token.id hash authScheme = b.token.id hash authScheme := by
      cases ha : a.token.id hash authScheme; cases hb : b.token.id hash authScheme
      rw [ha, hb] at hTokBytes; exact congrArg Digest.mk hTokBytes
    unfold Wal.entryValue at hEntVal
    simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.bytes.injEq,
      Cbor.Value.uint.injEq] at hEntVal
    obtain ⟨hNs, hK, hCidBytes, hMeta, hAtt, _⟩ := hEntVal
    have hCidEq : a.entry.contentId = b.entry.contentId := by
      cases ha : a.entry.contentId; cases hb : b.entry.contentId
      rw [ha, hb] at hCidBytes; exact congrArg Digest.mk hCidBytes
    have hEntEq : a.entry = b.entry := by
      cases ha : a.entry; cases hb : b.entry
      rw [ha, hb] at hNs hK hCidEq hMeta hAtt
      simp only at hNs hK hCidEq hMeta hAtt
      subst hNs; subst hK; subst hCidEq; subst hMeta; subst hAtt; rfl
    refine .inl ⟨hCidEq, ?_, hTokEq, hMeta⟩
    simp [recordOfAttributed, hDomEq, hEntEq]
  · exact .inr hColl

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
      if sid.length == Wal.storeIdBytes && decide (0 < seq) && decide (seq < seqLimit) then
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

/-- Parses `<domain>/manifests/<20-digit-seq>.manifest` into `(domain, seq)`
via the unified `CatalogKey.parse` grammar. -/
def parseManifestKey (bs : Bytes) : Option (Domain × Nat) :=
  match CatalogKey.parse bs with
  | some (.manifest d seq) => some (d, seq)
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
`manifestKey d seq` with `domainValid d` and `0 < seq < seqLimit`. -/
theorem parseManifestKey_eq_some_iff (bs : Bytes) (d : Domain) (seq : Nat) :
    parseManifestKey bs = some (d, seq) ↔
      (Format.Keys.domainValid d = true ∧ 0 < seq ∧ seq < seqLimit) ∧
        manifestKey d seq = bs := by
  have hRender : (CatalogKey.manifest d seq).render = manifestKey d seq := by
    unfold CatalogKey.render CatalogKey.parts CatalogKey.domain CatalogKey.relParts
      manifestKey manifestsPrefix
    cases d <;> simp [domainParts, Refs.join, List.append_assoc]
  unfold parseManifestKey
  constructor
  · intro h
    cases hP : CatalogKey.parse bs with
    | none => rw [hP] at h; cases h
    | some ck =>
      rw [hP] at h
      cases ck with
      | manifest d' seq' =>
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        obtain ⟨hVal, hEq⟩ := (CatalogKey.parse_eq_some_iff bs (.manifest d' seq')).mp hP
        simp only [CatalogKey.valid, Bool.and_eq_true, decide_eq_true_eq] at hVal
        exact ⟨⟨hVal.1.1, hVal.1.2, hVal.2⟩, hRender.symm.trans hEq⟩
      | _ => cases h
  · rintro ⟨⟨hd, hPos, hLt⟩, rfl⟩
    have hVal : (CatalogKey.manifest d seq).valid = true := by
      simp [CatalogKey.valid, hd, hPos, hLt]
    rw [← hRender, CatalogKey.parse_render hVal]

/-- `parseLatestHintKey` accepts EXACTLY valid rendered `_latest` hint keys
`latestHintKey d` with `domainValid d`. -/
theorem parseLatestHintKey_eq_some_iff (bs : Bytes) (d : Domain) :
    parseLatestHintKey bs = some d ↔
      Format.Keys.domainValid d = true ∧ latestHintKey d = bs := by
  have hRender : (CatalogKey.manifestLatest d).render = latestHintKey d := by
    unfold CatalogKey.render CatalogKey.parts CatalogKey.domain CatalogKey.relParts
      latestHintKey manifestsPrefix
    cases d <;> simp [domainParts, Refs.join, List.append_assoc]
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
theorem latestHintKey_disjoint_manifestKey {d₁ d₂ : Domain} {seq : Nat}
    (vd₁ : Format.Keys.domainValid d₁ = true) (vd₂ : Format.Keys.domainValid d₂ = true)
    (hPos : 0 < seq) (hLt : seq < seqLimit) :
    latestHintKey d₁ ≠ manifestKey d₂ seq := by
  intro hEq
  have h1 := (parseLatestHintKey_eq_some_iff (latestHintKey d₁) d₁).mpr ⟨vd₁, rfl⟩
  have h2 := (parseManifestKey_eq_some_iff (manifestKey d₂ seq) d₂ seq).mpr ⟨⟨vd₂, hPos, hLt⟩, rfl⟩
  rw [← hEq] at h2
  unfold parseLatestHintKey at h1
  unfold parseManifestKey at h2
  cases hP : CatalogKey.parse (latestHintKey d₁) with
  | none => rw [hP] at h1; cases h1
  | some ck =>
    rw [hP] at h1 h2
    cases ck <;> simp at h1 h2

/-- Key-bound manifest resolution: verifies every listed `(keyBytes, manifest)`
entry parses via `parseManifestKey` with matching `(domain, keySeq == m.seq)`.
Fails closed (`none`) if any listed key for `domain` has `keySeq ≠ m.seq` on a
valid trusted manifest (blocking bucket key-renaming attacks!). -/
def resolveLatestManifestKeyed (expectedStoreId : Bytes) (domain : Domain)
    (isTrusted : Manifest → Bool)
    (latestHint : Option Manifest) (listed : List (Bytes × Manifest)) : Option Manifest :=
  let hasKeyMismatch := listed.any fun p =>
    match parseManifestKey p.1 with
    | some (keyDom, keySeq) =>
      keyDom == domain && keySeq != p.2.seq &&
        decide (p.2.storeId = expectedStoreId) && decide (p.2.domain = domain) &&
        p.2.wellFormed && isTrusted p.2
    | none => false
  if hasKeyMismatch then none
  else
    let matched := listed.filterMap fun p =>
      match parseManifestKey p.1 with
      | some (keyDom, keySeq) =>
        if keyDom == domain && keySeq == p.2.seq then some p.2 else none
      | none => none
    resolveLatestManifest expectedStoreId domain isTrusted latestHint matched

/-- **Key-Seq Mismatch Fails Closed:** If ANY listed `(keyBytes, m)` pair for
`domain` parses with `keySeq ≠ m.seq` on a valid, trusted manifest for
`(expectedStoreId, domain)`, `resolveLatestManifestKeyed` returns `none`
(blocking bucket key-renaming attacks!). -/
theorem resolveLatestManifestKeyed_rejects_mismatch {expectedStoreId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {latestHint : Option Manifest}
    {listed : List (Bytes × Manifest)} {keyBytes : Bytes} {m : Manifest} {keySeq : Nat}
    (hMem : (keyBytes, m) ∈ listed)
    (hParse : parseManifestKey keyBytes = some (domain, keySeq))
    (hNe : keySeq ≠ m.seq)
    (hStore : m.storeId = expectedStoreId) (hDom : m.domain = domain)
    (hWf : m.wellFormed = true) (hTrust : isTrusted m = true) :
    resolveLatestManifestKeyed expectedStoreId domain isTrusted latestHint listed = none := by
  have hMismatch : (listed.any fun p =>
      match parseManifestKey p.1 with
      | some (keyDom, ks) =>
        keyDom == domain && ks != p.2.seq &&
          decide (p.2.storeId = expectedStoreId) && decide (p.2.domain = domain) &&
          p.2.wellFormed && isTrusted p.2
      | none => false) = true := by
    refine List.any_eq_true.mpr ⟨(keyBytes, m), hMem, ?_⟩
    simp [hParse, bne_iff_ne.mpr hNe, hStore, hDom, hWf, hTrust]
  simp [resolveLatestManifestKeyed, hMismatch]

/-- **Keyed Resolution Agrees With `resolveLatestManifest` on Properly Keyed Listings:**
When every manifest `m ∈ ms` is stored under its own canonical
`manifestKey domain m.seq` (with `domainValid domain` and `0 < m.seq < seqLimit`),
`resolveLatestManifestKeyed` produces the EXACT same result as
`resolveLatestManifest`! -/
theorem resolveLatestManifestKeyed_eq {expectedStoreId : Bytes} {domain : Domain}
    {isTrusted : Manifest → Bool} {latestHint : Option Manifest} {ms : List Manifest}
    (hDomValid : Format.Keys.domainValid domain = true)
    (hSeqOk : ∀ m ∈ ms, 0 < m.seq ∧ m.seq < seqLimit) :
    resolveLatestManifestKeyed expectedStoreId domain isTrusted latestHint
      (ms.map fun m => (manifestKey domain m.seq, m)) =
    resolveLatestManifest expectedStoreId domain isTrusted latestHint ms := by
  have hNoMismatch : ((ms.map fun m => (manifestKey domain m.seq, m)).any fun p =>
      match parseManifestKey p.1 with
      | some (keyDom, ks) =>
        keyDom == domain && ks != p.2.seq &&
          decide (p.2.storeId = expectedStoreId) && decide (p.2.domain = domain) &&
          p.2.wellFormed && isTrusted p.2
      | none => false) = false := by
    apply List.any_eq_false.mpr
    intro p hp
    obtain ⟨m, hm, rfl⟩ := List.mem_map.mp hp
    have ⟨hPos, hLt⟩ := hSeqOk m hm
    have hParse := (parseManifestKey_eq_some_iff (manifestKey domain m.seq) domain m.seq).mpr
      ⟨⟨hDomValid, hPos, hLt⟩, rfl⟩
    rw [hParse]
    simp
  have hMatched : ((ms.map fun m => (manifestKey domain m.seq, m)).filterMap fun p =>
      match parseManifestKey p.1 with
      | some (keyDom, ks) =>
        if keyDom == domain && ks == p.2.seq then some p.2 else none
      | none => none) = ms := by
    clear hNoMismatch
    induction ms with
    | nil => rfl
    | cons m rest ih =>
      have ⟨hPos, hLt⟩ := hSeqOk m List.mem_cons_self
      have hParse := (parseManifestKey_eq_some_iff (manifestKey domain m.seq) domain m.seq).mpr
        ⟨⟨hDomValid, hPos, hLt⟩, rfl⟩
      simp only [List.map_cons, List.filterMap_cons, hParse, beq_self_eq_true, Bool.and_self,
        ↓reduceIte]
      exact congrArg (m :: ·) (ih fun x hx => hSeqOk x (List.mem_cons_of_mem _ hx))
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
  Refs.validUtf8Name_no_slash vd

/-- General domain-prefix disjointness lemma: for valid domains `d₁, d₂`, if two
keys render as `domainPath d₁ ++ 0x2F :: b₁ :: r₁` and `domainPath d₂ ++ 0x2F :: b₂ :: r₂`
with `b₁ ≠ b₂`, the keys can NEVER be equal! -/
private theorem domain_tag_disjoint {d₁ d₂ : Domain}
    (vd₁ : Format.Keys.domainValid d₁ = true) (vd₂ : Format.Keys.domainValid d₂ = true)
    {b₁ b₂ : UInt8} (hNe : b₁ ≠ b₂) (r₁ r₂ : Bytes) :
    Refs.join (domainParts d₁ ++ [b₁ :: r₁]) ≠ Refs.join (domainParts d₂ ++ [b₂ :: r₂]) := by
  intro hEq
  cases d₁ with
  | «public» =>
    cases d₂ with
    | «public» =>
      simp only [domainParts, List.cons_append, List.nil_append, Refs.join] at hEq
      have hTail := (List.cons.inj (List.append_cancel_left hEq)).2
      exact hNe (List.cons.inj hTail).1
    | «private» n₂ =>
      simp [domainParts, Refs.join, publicPart, privatePart, ascii] at hEq
  | «private» n₁ =>
    cases d₂ with
    | «public» =>
      simp [domainParts, Refs.join, publicPart, privatePart, ascii] at hEq
    | «private» n₂ =>
      simp only [domainParts, List.cons_append, List.nil_append, Refs.join] at hEq
      have hAfterPriv := (List.cons.inj (List.append_cancel_left hEq)).2
      have ⟨_, hAfterName⟩ := slash_delim_injective (domain_no_slash vd₁) (domain_no_slash vd₂) hAfterPriv
      exact hNe (List.cons.inj hAfterName).1

private theorem join_cons_tail (d : Domain) (b : UInt8) (hd : Bytes) (rest : List Bytes) :
    ∃ r, Refs.join (domainParts d ++ (b :: hd) :: rest) = Refs.join (domainParts d ++ [b :: r]) := by
  cases rest with
  | nil => exact ⟨hd, rfl⟩
  | cons p ps =>
    refine ⟨hd ++ 0x2F :: Refs.join (p :: ps), ?_⟩
    cases d <;> simp [domainParts, Refs.join]

private theorem walPart_eq : walPart = 0x77 :: [0x61, 0x6C] := rfl
private theorem refsPart_eq : refsPart = 0x72 :: [0x65, 0x66, 0x73] := rfl
private theorem logsPart_eq : logsPart = 0x6C :: [0x6F, 0x67, 0x73] := rfl
private theorem packsPart_eq : packsPart = 0x70 :: [0x61, 0x63, 0x6B, 0x73] := rfl

private theorem manifestKey_tag_form (d : Domain) (seq : Nat) :
    manifestKey d seq =
      Refs.join (domainParts d ++ [0x6D :: (ascii "anifests/" ++ seqText seq ++ manifestSuffix)]) := by
  unfold manifestKey manifestsPrefix
  cases d <;> simp [domainParts, Refs.join, manifestsPart, ascii, List.append_assoc]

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
theorem manifestKey_disjoint_wal_keys {d₁ : Domain} {seq : Nat} {wk : Wal.WalKey}
    (vd₁ : Format.Keys.domainValid d₁ = true) (vd₂ : Format.Keys.domainValid wk.domain = true) :
    manifestKey d₁ seq ≠ wk.render := by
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
never equals `refs`, `logs`, `packs`, `STORE`, `gc`, or `PROBE`). -/
theorem manifestKey_disjoint_format_keys {d₁ : Domain} {seq : Nat} {k : Format.Keys.Key}
    (vd₁ : Format.Keys.domainValid d₁ = true)
    (vd₂ : ∀ d, k.domain? = some d → Format.Keys.domainValid d = true) :
    manifestKey d₁ seq ≠ Format.Keys.render k := by
  cases k with
  | store | lease | probe _ =>
    cases d₁ <;> intro hEq <;> simp [manifestKey_tag_form, Format.Keys.render, Format.Keys.Key.parts,
      domainParts, Refs.join, storePart, gcPart, leasePart, probePart, publicPart, privatePart, ascii] at hEq
  | tombstone d₂ _ _ | walTombstone d₂ _ _ _ =>
    cases d₁ <;> cases d₂ <;> intro hEq <;> simp [manifestKey_tag_form, Format.Keys.render, Format.Keys.Key.parts,
      domainParts, Refs.join, gcPart, trashPart, trashWalPart, publicPart, privatePart, ascii] at hEq
  | ref d₂ name =>
    have hvd₂ := vd₂ d₂ rfl
    rw [manifestKey_tag_form]
    unfold Format.Keys.render Format.Keys.Key.parts
    simp only [refsPart_eq]
    obtain ⟨r, hr⟩ := join_cons_tail d₂ 0x72 [0x65, 0x66, 0x73] _
    rw [hr]
    exact domain_tag_disjoint vd₁ hvd₂ (by decide) _ r
  | log d₂ name n =>
    have hvd₂ := vd₂ d₂ rfl
    rw [manifestKey_tag_form]
    unfold Format.Keys.render Format.Keys.Key.parts
    simp only [logsPart_eq]
    obtain ⟨r, hr⟩ := join_cons_tail d₂ 0x6C [0x6F, 0x67, 0x73] _
    rw [hr]
    exact domain_tag_disjoint vd₁ hvd₂ (by decide) _ r
  | pack d₂ id nonce | index d₂ id nonce =>
    have hvd₂ := vd₂ d₂ rfl
    rw [manifestKey_tag_form]
    unfold Format.Keys.render Format.Keys.Key.parts
    simp only [packsPart_eq]
    obtain ⟨r, hr⟩ := join_cons_tail d₂ 0x70 [0x61, 0x63, 0x6B, 0x73] _
    rw [hr]
    exact domain_tag_disjoint vd₁ hvd₂ (by decide) _ r

end Terrane.Multimap
