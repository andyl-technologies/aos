import Terrane.Wal.Keys
import Terrane.Authz
import Terrane.Format.Commit
import Terrane.Format.Layout
import Terrane.Format.Token

/-!
# Writer-scoped WAL segments, RFC 6962 Binary Merkle Trees, and Pull Validation

Writers append immutable, hash-chained WAL segments under their own prefix
`<domain>/wal/<writer_id>/<20-digit-seq>.wal` using create-if-absent
(`Request.create`, i.e. `If-None-Match: *` / `ifGenerationMatch=0`). Because the
key names only `seq` (not the commit digest), create-if-absent prevents writer
self-forking on faithful stores. Writers never overwrite or delete segments.

Each `SegmentHeader` commits to `(domain, writerId, seq, prevWalHash,
baseL1Epoch, deltaPacks, token, segmentMerkleRoot, filterSummary, signer)` and
is signed **once per segment** under `token.holder` with domain separation
`"terrane-wal-segment-sig-v1"` (distinct from the segment identity hash domain
`"terrane-wal-segment-id-v1"`).

## Pull-based validation (never trusted on write)

1. **Size & depth budgets (`Budget`)**: bounded entry count, binary Merkle
   depth, delta-pack count (each 32B), filter size, metadata size, and full
   token wire well-formedness & DoS bounds (`Format.Token.wellFormed` and
   `Format.Token.withinLimits`).
2. **RFC 6962 binary Merkle commitment (`merkleRoot`)**: domain-separated
   leaves (`0x00`) and internal nodes (`0x01`) committed in
   `header.segmentMerkleRoot`.
3. **Strict RFC 8032 Ed25519 signature** (`Format.Commit.Scheme.Binding` / `Ed25519Wire`):
   32-byte public key, 64-byte signature over `segmentPreimage`.
4. **Server-time token validity (no pull-time expiry bricking)**: validates
   `token.authorizesWriter` against the object store's server-observed creation
   time `serverCreatedAt` (not reader pull-time `now`), over the specific WAL
   ref path `some ["wal", writerId]` so `Grant.pattern` and `Caveat.ref` are
   strictly enforced!
5. **Bounded `attestedAt`**: rejects `e.attestedAt > serverCreatedAt + maxAttestSkew`
   and exposes `effectiveAttestedAt := min e.attestedAt serverCreatedAt`, so an
   adversarial writer cannot set `attestedAt = 2^64 - 1` to hijack a tier.

## Theorems

* `appendSegment_immutable`, `appendSegment_never_deletes`: create-if-absent
  immutability and anti-forking per `(writer, seq)`.
* `segmentPreimage_ne_hash`: signature preimages and segment identity hashes
  live in disjoint domains.
* `unsignedHeaderValue_injective` & `validateSegment_binds_header`: under
  `Format.Commit.Scheme.Binding`, a verified signature cryptographically binds
  EVERY unsigned field of `SegmentHeader` (domain, writerId, seq, prevWalHash, baseL1Epoch,
  deltaPacks, token, segmentMerkleRoot, filterSummary, signer) and rests on an
  issuer-signed authority block (`Authz.authorize_issued` pattern).
* `invalid_segment_skipped`, `per_writer_isolation_scoped`: pull validation
  skips corrupt segments fail-closed, and a bad writer confined in `ScopedStore`
  cannot disturb any other writer's inbox.
-/

namespace Terrane.Wal

open Terrane.Domains (Domain)
open Terrane.Ident (ascii)

/-- Domain separation tag for WAL segment header signatures. -/
def segmentSigDomain : Bytes := ascii "terrane-wal-segment-sig-v1"

/-- Domain separation tag for WAL segment identity hashes (used as `prevWalHash`
and stored in L1 watermarks). Distinct from `segmentSigDomain`. -/
def segmentIdDomain : Bytes := ascii "terrane-wal-segment-id-v1"

/-- Domain separation tag for RFC 6962 binary Merkle tree leaves (`0x00` prefix). -/
def merkleLeafDomain : Bytes := ascii "terrane-wal-merkle-v1"

/-- Domain separation tag for canonical signature-free unsigned payload digests. -/
def unsignedPayloadDomain : Bytes := ascii "terrane-entry-unsigned-v1"

/-- Domain separation tag for deterministic content+provenance `variantId`s. -/
def variantIdDomain : Bytes := ascii "terrane-variant-id-v1"

/-- Genesis `prevWalHash` sentinel for segment `seq = 1` (32 zero bytes). -/
def genesisHash : Digest := ⟨List.replicate 32 0⟩

/-- Maximum permitted forward clock skew between writer-claimed `attestedAt`
and server-observed `serverCreatedAt` (300 seconds, matching `Format.Token.skew`). -/
def maxAttestSkew : Nat := 300

/-- One entry appended inside a WAL segment. Verified origin labels are derived
solely from the enclosing segment's issuer-signed root token claims, never from
untrusted entry metadata. -/
structure WalEntry where
  /-- Multimap namespace (e.g. `"nix"`, `"reapi-ac"`). -/
  ns : Bytes
  /-- Lookup key inside `ns`. -/
  key : Bytes
  /-- Content-addressed payload digest (`objects/<contentId>/`). -/
  contentId : Digest
  /-- Opaque surface metadata bytes. -/
  metadata : Bytes
  /-- Writer-claimed attestation timestamp (seconds), bounded against
  `serverCreatedAt` on pull. -/
  attestedAt : Nat
  /-- Whether this entry carries a live realization or an explicit deletion
  tombstone (defaults to `.live`). -/
  kind : EntryKind := .live
  deriving DecidableEq, Repr

/-- Standard upper bound on raw encoded WAL segment size (16 MiB), checked
prior to CBOR decoding in `decodeSegment` and enforced in `withinBudget`. -/
def maxStandardSegmentBytes : Nat := 16777216

/-- Resource and DoS budgets enforced on pull before trusting any WAL segment. -/
structure Budget where
  /-- Maximum number of entries in one WAL segment. -/
  maxEntries : Nat
  /-- Maximum binary Merkle tree depth (`entries.length ≤ 2 ^ maxDepth`). -/
  maxDepth : Nat
  /-- Maximum number of delta pack digests referenced by one segment. -/
  maxDeltaPacks : Nat
  /-- Maximum encoded byte length of `filterSummary`. -/
  maxFilterBytes : Nat
  /-- Maximum byte length of a single entry's `ns`. -/
  maxNsBytes : Nat
  /-- Maximum byte length of a single entry's `key`. -/
  maxKeyBytes : Nat
  /-- Maximum byte length of a single entry's `metadata`. -/
  maxMetadataBytes : Nat
  /-- Maximum token attenuation chain length. -/
  maxTokenLinks : Nat
  /-- Maximum raw encoded byte length of one `.wal` segment file (checked before
  CBOR decoding and inside `withinBudget`). -/
  maxSegmentBytes : Nat := maxStandardSegmentBytes
  deriving DecidableEq, Repr

/-- Standard conservative pull-validation budget. -/
def Budget.standard : Budget where
  maxEntries := 4096
  maxDepth := 16
  maxDeltaPacks := 64
  maxFilterBytes := 65536
  maxNsBytes := 255
  maxKeyBytes := 2048
  maxMetadataBytes := 65536
  maxTokenLinks := Format.Token.maxLinks
  maxSegmentBytes := maxStandardSegmentBytes

/-- Byte length of the store identity (`STORE` `id` field: 16 random bytes). -/
def catalogIdBytes : Nat := 16

/-- The signed header of one immutable WAL segment. Every security-critical
field — including `catalogId`, `domain`, and nonce-qualified `deltaPacks` — is
inside `SegmentHeader` and signed directly under `signer = token.holder`. -/
structure SegmentHeader where
  /-- 16-byte catalog identity from `STORE`, blocking cross-store replay between
  distinct stores (DR `restore` preserves `catalogId` and rotates `uuid` to
  fence leases). -/
  catalogId : Bytes
  /-- Disclosure domain (`public` or `private/<name>`) this segment belongs to. -/
  domain : Domain
  /-- Writer inbox identifier under `<domain>/wal/<writerId>/`. -/
  writerId : Bytes
  /-- Strictly monotonic 1-indexed per-writer sequence number. -/
  seq : Nat
  /-- `segmentHash` of segment `seq - 1` (`genesisHash` when `seq = 1`). -/
  prevWalHash : Digest
  /-- L1 manifest epoch observed by the writer when constructing this segment
  (used by GC to protect deduplicated L1 packs). -/
  baseL1Epoch : Nat
  /-- Writer-scoped delta packs `(packId, nonce)` referenced by this segment
  (each 32B pack digest + 16B per-upload nonce). -/
  deltaPacks : List (Digest × Bytes)
  /-- Writer token chain authorizing appends to `(domain, wal/<writerId>)`. -/
  token : Authz.Token
  /-- RFC 6962 binary Merkle root committing all `entries` in the segment. -/
  segmentMerkleRoot : Digest
  /-- Compact Bloom / zone-map filter summary over segment keys. -/
  filterSummary : Bytes
  /-- Public key that signed this segment (must equal `token.holder`). -/
  signer : Bytes
  /-- Strict RFC 8032 Ed25519 signature over `segmentPreimage`. -/
  signature : Bytes
  deriving DecidableEq, Repr

/-- One complete WAL segment stored under `<domain>/wal/<writer>/<seq>.wal`. -/
structure Segment where
  /-- Signed segment header. -/
  header : SegmentHeader
  /-- Ordered batch of entries committed by `header.segmentMerkleRoot`. -/
  entries : List WalEntry
  deriving DecidableEq, Repr

/-- A pulled WAL segment paired with the sequence number parsed from its
object-store key (`<20-digit-seq>.wal`) and the object store's authoritative
`Entry.created` server timestamp (`serverCreatedAt`). Binding `keySeq ==
segment.header.seq` closes key/header sequence mismatch bypasses of
create-if-absent anti-forking. -/
structure PulledSegment where
  segment : Segment
  keySeq : Nat
  serverCreatedAt : Nat
  deriving DecidableEq, Repr

/-- One listed object in a writer's WAL inbox `<domain>/wal/<writer>/<keySeq>.wal`.
Retains `keySeq` even when decoding fails (`parsed = none`) so corrupt objects at
`keySeq` are never silently erased and misclassified as a missing-sequence gap. -/
structure ListedWalObject where
  keySeq : Nat
  parsed : Option PulledSegment
  deriving DecidableEq, Repr

/-- Pull-validation result for one listed slot in a writer's WAL inbox:
either a cryptographically validated `PulledSegment` or a `.corrupt keySeq`
marker recording that an object existed at `keySeq` but failed decoding,
writer-ID binding, or `validateSegment`. -/
inductive PulledSlot where
  | valid (ps : PulledSegment)
  | corrupt (keySeq : Nat)
  deriving DecidableEq, Repr

/-- Domain-separated BLAKE3 digest helper. -/
def domainHash (tag body : Bytes) : Digest :=
  ⟨Blake3.hash256 (tag ++ 0x00 :: body)⟩

/-- Canonical CBOR encoding of one `WalEntry` (signature-free, binding `kind`). -/
def entryValue (e : WalEntry) : Cbor.Value :=
  .array [.bytes e.ns, .bytes e.key, .bytes e.contentId.bytes, .bytes e.metadata,
    .uint e.attestedAt, .uint e.kind.toNat]

/-- Canonical signature-free, timestamp-free unsigned payload digest for an entry
in `domain`. Excludes both raw signature bytes AND writer-chosen `e.attestedAt`,
while binding `e.kind` so live entries and deletion tombstones live in disjoint
recall spaces. -/
def computeUnsignedPayloadHash (domain : Domain) (e : WalEntry) : Digest :=
  domainHash unsignedPayloadDomain
    (Cbor.encode (.array [Format.Token.domainValue domain, .bytes e.ns, .bytes e.key,
      .bytes e.contentId.bytes, .bytes e.metadata, .uint e.kind.toNat]))

/-- Mutating writer-chosen `attestedAt` does not alter `computeUnsignedPayloadHash`. -/
theorem computeUnsignedPayloadHash_attestedAt_invariant (domain : Domain) (e : WalEntry) (t : Nat) :
    computeUnsignedPayloadHash domain { e with attestedAt := t } =
      computeUnsignedPayloadHash domain e := rfl

/-- Domain-separated digest under an arbitrary byte-string hash function `h`. -/
def domainHashWith (h : Bytes → Bytes) (tag body : Bytes) : Digest :=
  ⟨h (tag ++ 0x00 :: body)⟩

/-- Deterministic `variantId` under an arbitrary byte-string hash function `h`. -/
def computeVariantIdWith (h : Bytes → Bytes) (domain : Domain) (writerTokenId : Digest)
    (e : WalEntry) : Digest :=
  domainHashWith h variantIdDomain
    (Cbor.encode (.array [Format.Token.domainValue domain, .bytes writerTokenId.bytes,
      entryValue e]))

/-- Deterministic `variantId` derived from `(domain, writerTokenId, entry)` so
re-applying the same entry from the same token always produces the exact same
`variantId` while distinct realizations produce distinct `variantId`s. -/
def computeVariantId (domain : Domain) (writerTokenId : Digest) (e : WalEntry) : Digest :=
  computeVariantIdWith Blake3.hash256 domain writerTokenId e

/-- Effective attestation timestamp symmetrically clamped to
`[serverCreatedAt - maxAttestSkew, serverCreatedAt]`: prevents a writer with a
fast clock from setting `attestedAt = 2^64 - 1` AND prevents an adversarial
writer from backdating `attestedAt = 0` to hijack earliest-wins tags. -/
def effectiveAttestedAt (e : WalEntry) (serverCreatedAt : Nat) : Nat :=
  max (serverCreatedAt - maxAttestSkew) (min e.attestedAt serverCreatedAt)

/-- `effectiveAttestedAt` never exceeds `serverCreatedAt`. -/
theorem effectiveAttestedAt_le_serverCreatedAt (e : WalEntry) (serverCreatedAt : Nat) :
    effectiveAttestedAt e serverCreatedAt ≤ serverCreatedAt := by
  unfold effectiveAttestedAt
  omega

/-- `effectiveAttestedAt` never drops below `serverCreatedAt - maxAttestSkew`,
closing unbounded backdating attacks (`attestedAt = 0`). -/
theorem effectiveAttestedAt_lower_bound (e : WalEntry) (serverCreatedAt : Nat) :
    serverCreatedAt - maxAttestSkew ≤ effectiveAttestedAt e serverCreatedAt := by
  unfold effectiveAttestedAt
  exact Nat.le_max_left _ _

/-! ## RFC 6962 Binary Merkle Tree -/

/-- RFC 6962 leaf hash under an arbitrary byte-string hash function `h`. -/
def merkleLeafHashWith (h : Bytes → Bytes) (e : WalEntry) : Digest :=
  domainHashWith h merkleLeafDomain (0x00 :: Cbor.encode (entryValue e))

/-- RFC 6962 internal node hash under an arbitrary byte-string hash function `h`. -/
def merkleNodeHashWith (h : Bytes → Bytes) (left right : Digest) : Digest :=
  domainHashWith h merkleLeafDomain (0x01 :: (left.bytes ++ right.bytes))

/-- RFC 6962 empty-tree sentinel hash under an arbitrary byte-string hash function `h`. -/
def merkleEmptyHashWith (h : Bytes → Bytes) : Digest :=
  domainHashWith h merkleLeafDomain [0x02]

/-- Combines adjacent pairs in one Merkle level under `h`. -/
def merkleStepWith (h : Bytes → Bytes) : List Digest → List Digest
  | [] => []
  | [x] => [x]
  | a :: b :: rest => merkleNodeHashWith h a b :: merkleStepWith h rest

private theorem merkleStepWith_length_lt (h : Bytes → Bytes) :
    ∀ (a b : Digest) (rest : List Digest),
      (merkleStepWith h (a :: b :: rest)).length < (a :: b :: rest).length
  | _, _, [] => by simp [merkleStepWith]
  | _, _, [c] => by simp [merkleStepWith]
  | _, _, c :: d :: tl => by
    have ih := merkleStepWith_length_lt h c d tl
    simp only [merkleStepWith, List.length_cons] at ih ⊢
    omega

/-- Reduces a list of digests pairwise up to the single binary Merkle root
under `h` (`merkleEmptyHashWith h` when empty). -/
def merkleReduceWith (h : Bytes → Bytes) : List Digest → Digest
  | [] => merkleEmptyHashWith h
  | [r] => r
  | a :: b :: rest =>
    have _ : (merkleStepWith h (a :: b :: rest)).length < (a :: b :: rest).length :=
      merkleStepWith_length_lt h a b rest
    merkleReduceWith h (merkleStepWith h (a :: b :: rest))
termination_by xs => xs.length

/-- Deterministic RFC 6962 binary Merkle root over `entries` under `h`. -/
def merkleRootWith (h : Bytes → Bytes) (entries : List WalEntry) : Digest :=
  merkleReduceWith h (entries.map (merkleLeafHashWith h))

/-- RFC 6962 leaf hash: `BLAKE3(merkleLeafDomain || 0x00 || 0x00 || CBOR(entry))`. -/
def merkleLeafHash (e : WalEntry) : Digest :=
  merkleLeafHashWith Blake3.hash256 e

/-- RFC 6962 internal node hash: `BLAKE3(merkleLeafDomain || 0x00 || 0x01 || left || right)`. -/
def merkleNodeHash (left right : Digest) : Digest :=
  merkleNodeHashWith Blake3.hash256 left right

/-- RFC 6962 empty-tree sentinel hash: `BLAKE3(merkleLeafDomain || 0x00 || 0x02)`. -/
def merkleEmptyHash : Digest :=
  merkleEmptyHashWith Blake3.hash256

/-- Combines adjacent pairs in one Merkle level; an odd trailing node is
promoted unchanged to the next level. -/
def merkleStep : List Digest → List Digest :=
  merkleStepWith Blake3.hash256

/-- Reduces a list of digests pairwise up to the single binary Merkle root
(`merkleEmptyHash` when empty). -/
def merkleReduce : List Digest → Digest :=
  merkleReduceWith Blake3.hash256

/-- Deterministic RFC 6962 binary Merkle root over `entries` (`merkleEmptyHash`
when empty). -/
def merkleRoot (entries : List WalEntry) : Digest :=
  merkleRootWith Blake3.hash256 entries

private inductive MerkleTree where
  | empty
  | leaf (e : WalEntry)
  | node (l r : MerkleTree)

private def MerkleTree.leaves : MerkleTree → List WalEntry
  | .empty => []
  | .leaf e => [e]
  | .node l r => l.leaves ++ r.leaves

private def MerkleTree.preimage (h : Bytes → Bytes) : MerkleTree → Bytes
  | .empty => merkleLeafDomain ++ 0x00 :: [0x02]
  | .leaf e => merkleLeafDomain ++ 0x00 :: 0x00 :: Cbor.encode (entryValue e)
  | .node l r => merkleLeafDomain ++ 0x00 :: 0x01 :: ((h (l.preimage h)) ++ (h (r.preimage h)))

private def MerkleTree.hashWith (h : Bytes → Bytes) : MerkleTree → Digest
  | .empty => merkleEmptyHashWith h
  | .leaf e => merkleLeafHashWith h e
  | .node l r => merkleNodeHashWith h (l.hashWith h) (r.hashWith h)

private theorem MerkleTree.hashWith_eq (h : Bytes → Bytes) (t : MerkleTree) :
    (t.hashWith h).bytes = h (t.preimage h) := by
  induction t with
  | empty => rfl
  | leaf e => rfl
  | node l r ihl ihr =>
    simp only [MerkleTree.hashWith, merkleNodeHashWith, domainHashWith, MerkleTree.preimage, ihl, ihr]

private def MerkleTree.wellFormed : MerkleTree → Prop
  | .empty => True
  | .leaf e => (entryValue e).wellFormed = true
  | .node l r => l.wellFormed ∧ r.wellFormed

private def merkleStepTree : List MerkleTree → List MerkleTree
  | [] => []
  | [t] => [t]
  | a :: b :: rest => MerkleTree.node a b :: merkleStepTree rest

private theorem merkleStepTree_length_lt : ∀ (a b : MerkleTree) (rest : List MerkleTree),
    (merkleStepTree (a :: b :: rest)).length < (a :: b :: rest).length
  | _, _, [] => by simp [merkleStepTree]
  | _, _, [c] => by simp [merkleStepTree]
  | _, _, c :: d :: tl => by
    have ih := merkleStepTree_length_lt c d tl
    simp only [merkleStepTree, List.length_cons] at ih ⊢
    omega

private theorem merkleStepTree_map_hashWith (h : Bytes → Bytes) : ∀ (ts : List MerkleTree),
    (merkleStepTree ts).map (MerkleTree.hashWith h) = merkleStepWith h (ts.map (MerkleTree.hashWith h))
  | [] => rfl
  | [_] => rfl
  | a :: b :: rest => by
    simp only [merkleStepTree, List.map_cons, merkleStepWith, MerkleTree.hashWith,
      merkleStepTree_map_hashWith h rest]

private theorem merkleStepTree_leaves : ∀ (ts : List MerkleTree),
    (merkleStepTree ts).flatMap MerkleTree.leaves = ts.flatMap MerkleTree.leaves
  | [] => rfl
  | [_] => rfl
  | a :: b :: rest => by
    simp only [merkleStepTree, List.flatMap_cons, MerkleTree.leaves, List.append_assoc,
      merkleStepTree_leaves rest]

private theorem merkleStepTree_wf : ∀ {ts : List MerkleTree},
    (∀ t ∈ ts, t.wellFormed) → ∀ t ∈ merkleStepTree ts, t.wellFormed
  | [], _, _, h => by cases h
  | [a], hwf, t, ht => by
    simp only [merkleStepTree, List.mem_singleton] at ht
    subst ht; exact hwf t List.mem_cons_self
  | a :: b :: rest, hwf, t, ht => by
    simp only [merkleStepTree, List.mem_cons] at ht
    rcases ht with rfl | hTl
    · exact ⟨hwf a List.mem_cons_self, hwf b (List.mem_cons_of_mem _ List.mem_cons_self)⟩
    · exact merkleStepTree_wf (fun x hx => hwf x (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx))) t hTl

private def merkleReduceTree : List MerkleTree → MerkleTree
  | [] => .empty
  | [t] => t
  | a :: b :: rest =>
    have _ : (merkleStepTree (a :: b :: rest)).length < (a :: b :: rest).length :=
      merkleStepTree_length_lt a b rest
    merkleReduceTree (merkleStepTree (a :: b :: rest))
termination_by ts => ts.length

private theorem merkleReduceTree_hashWith (h : Bytes → Bytes) : ∀ (ts : List MerkleTree),
    (merkleReduceTree ts).hashWith h = merkleReduceWith h (ts.map (MerkleTree.hashWith h))
  | [] => by simp [merkleReduceTree, merkleReduceWith, MerkleTree.hashWith]
  | [t] => by simp [merkleReduceTree, merkleReduceWith]
  | a :: b :: rest => by
    have _ : (merkleStepTree (a :: b :: rest)).length < (a :: b :: rest).length :=
      merkleStepTree_length_lt a b rest
    rw [merkleReduceTree, merkleReduceTree_hashWith h (merkleStepTree (a :: b :: rest)),
      merkleStepTree_map_hashWith h]
    simp only [List.map_cons]
    rw [merkleReduceWith]
termination_by ts => ts.length

private theorem merkleReduceTree_leaves : ∀ (ts : List MerkleTree),
    (merkleReduceTree ts).leaves = ts.flatMap MerkleTree.leaves
  | [] => by simp [merkleReduceTree, MerkleTree.leaves]
  | [t] => by simp [merkleReduceTree]
  | a :: b :: rest => by
    have _ : (merkleStepTree (a :: b :: rest)).length < (a :: b :: rest).length :=
      merkleStepTree_length_lt a b rest
    rw [merkleReduceTree, merkleReduceTree_leaves (merkleStepTree (a :: b :: rest)),
      merkleStepTree_leaves]
termination_by ts => ts.length

private theorem merkleReduceTree_wf : ∀ (ts : List MerkleTree),
    (∀ t ∈ ts, t.wellFormed) → (merkleReduceTree ts).wellFormed
  | [], _ => by simp [merkleReduceTree, MerkleTree.wellFormed]
  | [t], hwf => by
    rw [merkleReduceTree]
    exact hwf t List.mem_cons_self
  | a :: b :: rest, hwf => by
    have _ : (merkleStepTree (a :: b :: rest)).length < (a :: b :: rest).length :=
      merkleStepTree_length_lt a b rest
    rw [merkleReduceTree]
    exact merkleReduceTree_wf (merkleStepTree (a :: b :: rest)) (merkleStepTree_wf hwf)
termination_by ts => ts.length

private theorem merkleLeafDomain_no_zero : (0 : UInt8) ∉ merkleLeafDomain := by decide

private theorem entryValue_injective {a b : WalEntry} (h : entryValue a = entryValue b) : a = b := by
  unfold entryValue at h
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.bytes.injEq,
    Cbor.Value.uint.injEq] at h
  cases a with | mk ns₁ k₁ c₁ m₁ t₁ kind₁ =>
  cases b with | mk ns₂ k₂ c₂ m₂ t₂ kind₂ =>
  cases c₁; cases c₂
  simp only at h
  obtain ⟨rfl, rfl, rfl, rfl, rfl, hKind, _⟩ := h
  cases EntryKind.toNat_injective hKind
  rfl

private theorem merkleTree_hashWith_injective {h : Bytes → Bytes}
    (inj : Blake3.HashInjective h)
    (prefixFree : ∀ a b c d, h a ++ b = h c ++ d → h a = h c ∧ b = d) :
    ∀ {t₁ t₂ : MerkleTree}, t₁.wellFormed → t₂.wellFormed → t₁.hashWith h = t₂.hashWith h →
      t₁ = t₂
  | .empty, .empty, _, _, _ => rfl
  | .empty, .leaf e, _, _, eq => by
    have hPre := inj (Digest.mk.inj eq)
    obtain ⟨_, hBody⟩ := Ident.zero_terminated_injective merkleLeafDomain_no_zero merkleLeafDomain_no_zero hPre
    cases hBody
  | .empty, .node l r, _, _, eq => by
    have hPre := inj (Digest.mk.inj eq)
    obtain ⟨_, hBody⟩ := Ident.zero_terminated_injective merkleLeafDomain_no_zero merkleLeafDomain_no_zero hPre
    cases hBody
  | .leaf e, .empty, _, _, eq => by
    have hPre := inj (Digest.mk.inj eq)
    obtain ⟨_, hBody⟩ := Ident.zero_terminated_injective merkleLeafDomain_no_zero merkleLeafDomain_no_zero hPre
    cases hBody
  | .leaf e₁, .leaf e₂, wf₁, wf₂, eq => by
    have hPre := inj (Digest.mk.inj eq)
    obtain ⟨_, hBody⟩ := Ident.zero_terminated_injective merkleLeafDomain_no_zero merkleLeafDomain_no_zero hPre
    simp only [List.cons.injEq] at hBody
    exact congrArg MerkleTree.leaf (entryValue_injective (Cbor.encode_injective wf₁ wf₂ hBody.2))
  | .leaf e, .node l r, _, _, eq => by
    have hPre := inj (Digest.mk.inj eq)
    obtain ⟨_, hBody⟩ := Ident.zero_terminated_injective merkleLeafDomain_no_zero merkleLeafDomain_no_zero hPre
    cases hBody
  | .node l r, .empty, _, _, eq => by
    have hPre := inj (Digest.mk.inj eq)
    obtain ⟨_, hBody⟩ := Ident.zero_terminated_injective merkleLeafDomain_no_zero merkleLeafDomain_no_zero hPre
    cases hBody
  | .node l r, .leaf e, _, _, eq => by
    have hPre := inj (Digest.mk.inj eq)
    obtain ⟨_, hBody⟩ := Ident.zero_terminated_injective merkleLeafDomain_no_zero merkleLeafDomain_no_zero hPre
    cases hBody
  | .node l₁ r₁, .node l₂ r₂, wf₁, wf₂, eq => by
    have hPre := inj (Digest.mk.inj eq)
    obtain ⟨_, hBody⟩ := Ident.zero_terminated_injective merkleLeafDomain_no_zero merkleLeafDomain_no_zero hPre
    simp only [List.cons.injEq] at hBody
    have hCat := hBody.2
    rw [MerkleTree.hashWith_eq h l₁, MerkleTree.hashWith_eq h r₁,
        MerkleTree.hashWith_eq h l₂, MerkleTree.hashWith_eq h r₂] at hCat
    obtain ⟨hLBytes, hRBytes⟩ := prefixFree _ _ _ _ hCat
    have hL : l₁.hashWith h = l₂.hashWith h := by
      cases hl₁ : l₁.hashWith h; cases hl₂ : l₂.hashWith h
      have e₁ := MerkleTree.hashWith_eq h l₁; rw [hl₁] at e₁
      have e₂ := MerkleTree.hashWith_eq h l₂; rw [hl₂] at e₂
      exact congrArg Digest.mk (e₁.trans (hLBytes.trans e₂.symm))
    have hR : r₁.hashWith h = r₂.hashWith h := by
      cases hr₁ : r₁.hashWith h; cases hr₂ : r₂.hashWith h
      have e₁ := MerkleTree.hashWith_eq h r₁; rw [hr₁] at e₁
      have e₂ := MerkleTree.hashWith_eq h r₂; rw [hr₂] at e₂
      exact congrArg Digest.mk (e₁.trans (hRBytes.trans e₂.symm))
    rw [merkleTree_hashWith_injective inj prefixFree wf₁.1 wf₂.1 hL,
        merkleTree_hashWith_injective inj prefixFree wf₁.2 wf₂.2 hR]

/-- **Injectivity of RFC 6962 Binary Merkle Roots (`merkleRootWith_injective`):**
Under any injective, prefix-free hash function `h` (genuinely inhabited by
`Blake3.selfDelimitingHash`), any two lists of CBOR-well-formed `WalEntry`s
with equal `merkleRootWith h` (including empty vs. non-empty and odd vs. even
lengths) are strictly equal! -/
theorem merkleRootWith_injective {h : Bytes → Bytes}
    (inj : Blake3.HashInjective h)
    (prefixFree : ∀ a b c d, h a ++ b = h c ++ d → h a = h c ∧ b = d)
    {xs ys : List WalEntry}
    (wxs : ∀ e ∈ xs, (entryValue e).wellFormed = true)
    (wys : ∀ e ∈ ys, (entryValue e).wellFormed = true)
    (same : merkleRootWith h xs = merkleRootWith h ys) : xs = ys := by
  have hMapX : (xs.map MerkleTree.leaf).map (MerkleTree.hashWith h) = xs.map (merkleLeafHashWith h) := by
    simp [List.map_map, Function.comp_def, MerkleTree.hashWith]
  have hMapY : (ys.map MerkleTree.leaf).map (MerkleTree.hashWith h) = ys.map (merkleLeafHashWith h) := by
    simp [List.map_map, Function.comp_def, MerkleTree.hashWith]
  have hTreeHash : (merkleReduceTree (xs.map MerkleTree.leaf)).hashWith h =
      (merkleReduceTree (ys.map MerkleTree.leaf)).hashWith h := by
    rw [merkleReduceTree_hashWith h, merkleReduceTree_hashWith h, hMapX, hMapY]
    exact same
  have hWfX : (merkleReduceTree (xs.map MerkleTree.leaf)).wellFormed :=
    merkleReduceTree_wf _ fun t ht => by
      obtain ⟨e, he, rfl⟩ := List.mem_map.mp ht
      exact wxs e he
  have hWfY : (merkleReduceTree (ys.map MerkleTree.leaf)).wellFormed :=
    merkleReduceTree_wf _ fun t ht => by
      obtain ⟨e, he, rfl⟩ := List.mem_map.mp ht
      exact wys e he
  have hTreeEq := merkleTree_hashWith_injective inj prefixFree hWfX hWfY hTreeHash
  have hLeaves := congrArg MerkleTree.leaves hTreeEq
  rw [merkleReduceTree_leaves, merkleReduceTree_leaves] at hLeaves
  have hFlat : ∀ zs : List WalEntry, (zs.map MerkleTree.leaf).flatMap MerkleTree.leaves = zs := by
    intro zs; induction zs with
    | nil => rfl
    | cons z rest ih => simp [MerkleTree.leaves, ih]
  rw [hFlat xs, hFlat ys] at hLeaves
  exact hLeaves

/-- Non-vacuity specialization of `merkleRootWith_injective` to
`Blake3.selfDelimitingHash`. -/
theorem merkleRootWith_selfDelimiting_injective {xs ys : List WalEntry}
    (wxs : ∀ e ∈ xs, (entryValue e).wellFormed = true)
    (wys : ∀ e ∈ ys, (entryValue e).wellFormed = true)
    (same : merkleRootWith Blake3.selfDelimitingHash xs =
      merkleRootWith Blake3.selfDelimitingHash ys) : xs = ys :=
  merkleRootWith_injective Blake3.selfDelimitingHash_injective
    Blake3.selfDelimitingHash_prefixFree wxs wys same

/-! ## Canonical Unsigned Header Preimage vs. Segment Identity Hash -/

/-- Canonical CBOR encoding of one nonce-qualified delta pack `(id, nonce)`. -/
def deltaPackValue (p : Digest × Bytes) : Cbor.Value :=
  .array [.bytes p.1.bytes, .bytes p.2]

/-- Decodes one nonce-qualified delta pack `[id(32B), nonce(16B)]`. -/
def readDeltaPack : Cbor.Value → Option (Digest × Bytes)
  | .array [idV, .bytes nonce] =>
    if nonce.length == Format.Keys.nonceBytes then
      (Format.readDigest idV).map fun id => (id, nonce)
    else none
  | _ => none

theorem deltaPackValue_of_readDeltaPack {v : Cbor.Value} {p : Digest × Bytes}
    (h : readDeltaPack v = some p) : deltaPackValue p = v := by
  unfold readDeltaPack at h
  split at h
  · split at h
    · obtain ⟨id, hId, rfl⟩ := Option.map_eq_some_iff.mp h
      have hIdEq : Cbor.Value.bytes id.bytes = _ := Format.digestValue_of_readDigest hId
      simp only [deltaPackValue, hIdEq]
    · cases h
  · cases h

/-- Canonical CBOR encoding of all unsigned fields of a `SegmentHeader`. -/
def unsignedHeaderValue (h : SegmentHeader) : Cbor.Value :=
  .array [
    .bytes h.catalogId,
    Format.Token.domainValue h.domain,
    .bytes h.writerId,
    .uint h.seq,
    .bytes h.prevWalHash.bytes,
    .uint h.baseL1Epoch,
    .array (h.deltaPacks.map deltaPackValue),
    Format.Token.tokenValue h.token,
    .bytes h.segmentMerkleRoot.bytes,
    .bytes h.filterSummary,
    .bytes h.signer
  ]

/-- Whether two `SegmentHeader`s agree on every unsigned field (everything
except `signature`). -/
def SegmentHeader.sameUnsigned (a b : SegmentHeader) : Prop :=
  a.catalogId = b.catalogId ∧
    a.domain = b.domain ∧
    a.writerId = b.writerId ∧
    a.seq = b.seq ∧
    a.prevWalHash = b.prevWalHash ∧
    a.baseL1Epoch = b.baseL1Epoch ∧
    a.deltaPacks = b.deltaPacks ∧
    a.token = b.token ∧
    a.segmentMerkleRoot = b.segmentMerkleRoot ∧
    a.filterSummary = b.filterSummary ∧
    a.signer = b.signer

/-- Domain-separated byte preimage signed once per WAL segment under
`segmentSigDomain` (`"terrane-wal-segment-sig-v1"`). -/
def segmentPreimage (h : SegmentHeader) : Bytes :=
  segmentSigDomain ++ 0x00 :: Cbor.encode (unsignedHeaderValue h)

/-- Canonical segment identity hash preimage under `segmentIdDomain`
(`"terrane-wal-segment-id-v1"`), distinct from `segmentPreimage`. -/
def segmentHashPreimage (seg : Segment) : Bytes :=
  segmentIdDomain ++ 0x00 :: Cbor.encode (unsignedHeaderValue seg.header) ++ seg.header.signature

/-- Canonical domain-separated BLAKE3 hash of a WAL segment (used as
`prevWalHash` by segment `seq + 1` and stored in L1 writer watermarks). -/
def segmentHash (seg : Segment) : Digest :=
  ⟨Blake3.hash256 (segmentHashPreimage seg)⟩

theorem segmentSigDomain_no_zero : (0 : UInt8) ∉ segmentSigDomain := by decide
theorem segmentIdDomain_no_zero : (0 : UInt8) ∉ segmentIdDomain := by decide

/-- Signature preimages and segment identity hash preimages are strictly
disjoint across domains. -/
theorem segmentPreimage_ne_hash (h : SegmentHeader) (seg : Segment) :
    segmentPreimage h ≠ segmentHashPreimage seg := by
  intro eq
  unfold segmentPreimage segmentHashPreimage at eq
  rw [List.append_assoc] at eq
  have ⟨hTag, _⟩ := Ident.zero_terminated_injective segmentSigDomain_no_zero segmentIdDomain_no_zero eq
  exact absurd hTag (by decide)

private theorem map_deltaPack_inj : ∀ {xs ys : List (Digest × Bytes)},
    xs.map deltaPackValue = ys.map deltaPackValue →
    xs = ys
  | [], [], _ => rfl
  | _ :: _, [], h => by cases h
  | [], _ :: _, h => by cases h
  | (⟨a⟩, na) :: xs, (⟨b⟩, nb) :: ys, h => by
    simp only [List.map_cons, deltaPackValue, List.cons.injEq, Cbor.Value.array.injEq,
      Cbor.Value.bytes.injEq] at h
    rw [h.1.1, h.1.2.1, map_deltaPack_inj h.2]

/-- If two headers with valid domains and tokens produce equal
`unsignedHeaderValue`s, every unsigned field of the header is equal! -/
theorem unsignedHeaderValue_injective {a b : SegmentHeader}
    (da : Format.Token.domainValid a.domain = true) (db : Format.Token.domainValid b.domain = true)
    (ta : Format.Token.tokenValid a.token = true) (tb : Format.Token.tokenValid b.token = true)
    (same : unsignedHeaderValue a = unsignedHeaderValue b) :
    a.sameUnsigned b := by
  unfold unsignedHeaderValue at same
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.bytes.injEq,
    Cbor.Value.uint.injEq] at same
  obtain ⟨hStore, hDom, hWri, hSeq, hPrev, hBase, hDeltas, hTok, hMerkle, hFilt, hSig, _⟩ := same
  have hDomEq : a.domain = b.domain := by
    have h := congrArg Format.Token.domainOf hDom
    rw [Format.Token.domain_roundtrip da, Format.Token.domain_roundtrip db] at h
    exact Option.some.inj h
  have hTokEq : a.token = b.token := by
    have h := congrArg Format.Token.tokenOf hTok
    rw [Format.Token.token_roundtrip ta, Format.Token.token_roundtrip tb] at h
    exact Option.some.inj h
  have hPrevEq : a.prevWalHash = b.prevWalHash := by
    cases ha : a.prevWalHash; cases hb : b.prevWalHash
    rw [ha, hb] at hPrev; exact congrArg Digest.mk hPrev
  have hMerkleEq : a.segmentMerkleRoot = b.segmentMerkleRoot := by
    cases ha : a.segmentMerkleRoot; cases hb : b.segmentMerkleRoot
    rw [ha, hb] at hMerkle; exact congrArg Digest.mk hMerkle
  exact ⟨hStore, hDomEq, hWri, hSeq, hPrevEq, hBase, map_deltaPack_inj hDeltas, hTokEq,
    hMerkleEq, hFilt, hSig⟩

/-- Well-formed unsigned segment headers determine all unsigned header fields
injectively through `segmentPreimage`. -/
theorem segmentPreimage_injective {a b : SegmentHeader}
    (wfa : (unsignedHeaderValue a).wellFormed = true)
    (wfb : (unsignedHeaderValue b).wellFormed = true)
    (da : Format.Token.domainValid a.domain = true) (db : Format.Token.domainValid b.domain = true)
    (ta : Format.Token.tokenValid a.token = true) (tb : Format.Token.tokenValid b.token = true)
    (same : segmentPreimage a = segmentPreimage b) :
    a.sameUnsigned b := by
  obtain ⟨_, encoded⟩ :=
    Ident.zero_terminated_injective segmentSigDomain_no_zero segmentSigDomain_no_zero same
  exact unsignedHeaderValue_injective da db ta tb (Cbor.encode_injective wfa wfb encoded)

/-! ## Pull-Based Validation (Server-Time Expiry & Bounded `attestedAt`) -/

/-- Executable duplicate-free check on a list of pack digests. -/
def digestsNoDup : List Digest → Bool
  | [] => true
  | d :: ds => !ds.contains d && digestsNoDup ds

theorem digestsNoDup_iff : ∀ ds : List Digest, digestsNoDup ds = true ↔ ds.Nodup
  | [] => by simp [digestsNoDup]
  | d :: ds => by
    simp [digestsNoDup, List.nodup_cons, digestsNoDup_iff ds]

/-- Executable check that a WAL segment's `deltaPacks` list has pairwise
distinct pack IDs (and therefore `deltaPacks.Nodup`). -/
def deltaPacksDistinct (ds : List (Digest × Bytes)) : Bool :=
  digestsNoDup (ds.map Prod.fst)

theorem deltaPacksDistinct_iff (ds : List (Digest × Bytes)) :
    deltaPacksDistinct ds = true ↔ (ds.map Prod.fst).Nodup :=
  digestsNoDup_iff (ds.map Prod.fst)

theorem deltaPacksDistinct_nodup {ds : List (Digest × Bytes)}
    (h : deltaPacksDistinct ds = true) : ds.Nodup := by
  have hMap : (ds.map Prod.fst).Nodup := (deltaPacksDistinct_iff ds).mp h
  induction ds with
  | nil => exact .nil
  | cons x xs ih =>
    simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists, not_and] at hMap
    exact List.nodup_cons.mpr ⟨fun mem => hMap.1 x mem rfl, ih ((deltaPacksDistinct_iff xs).mpr hMap.2) hMap.2⟩

/-! ## Concrete Canonical `Format.Layout` Wire Codec for `.wal` Segments -/

/-- Canonical CBOR `Format.Layout` for one `WalEntry`:
`[ns, key, contentId(32B), metadata, attestedAt, kindTag]`. -/
def walEntryLayout : Format.Layout WalEntry where
  toValue := entryValue
  fromValue
    | .array [.bytes ns, .bytes key, cidV, .bytes meta_, .uint att, .uint kindTag] =>
      if validCatalogNamespace ns && !key.contains 0x00 then
        match Format.readDigest cidV, EntryKind.ofNat? kindTag with
        | some cid, some kind => some ⟨ns, key, cid, meta_, att, kind⟩
        | _, _ => none
      else none
    | _ => none

theorem walEntryLayout_exact : walEntryLayout.Exact := by
  intro v e h
  simp only [walEntryLayout] at h ⊢
  split at h
  · split at h
    · split at h
      · rename_i hCid hKind
        cases h
        have hCidEq : Cbor.Value.bytes _ = _ := Format.digestValue_of_readDigest hCid
        have hKindEq := EntryKind.toNat_of_ofNat? hKind
        simp only [entryValue, hCidEq, hKindEq]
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

/-- Canonical CBOR `Format.Layout` for `SegmentHeader`:
`[unsignedHeaderValue, signature(64B)]`, enforcing `domainValid`,
`validWriterName`, `0 < seq < seqLimit`, 32-byte digests/signer, 64-byte
signature, and canonical `Format.Token.wellFormed`. -/
def segmentHeaderLayout : Format.Layout SegmentHeader where
  toValue h := .array [unsignedHeaderValue h, .bytes h.signature]
  fromValue
    | .array [
        .array [.bytes sid, domV, .bytes wid, .uint seq, prevV, .uint baseEp,
          .array deltaVs, tokV, merkleV, .bytes filt, .bytes signer],
        .bytes sig
      ] =>
      if sid.length == catalogIdBytes && validWriterName wid &&
          decide (0 < seq) && decide (seq < Format.Keys.seqLimit) &&
          signer.length == 32 && sig.length == 64 then
        match Format.Token.domainOf domV, Format.readDigest prevV,
            Format.traverse readDeltaPack deltaVs, Format.Token.tokenOf tokV,
            Format.readDigest merkleV with
        | some dom, some prev, some deltas, some tok, some merkle =>
          if deltaPacksDistinct deltas && Format.Token.wellFormed tok && tokV.wellFormed &&
              (Cbor.encode (Format.Token.tokenValue tok) == Cbor.encode tokV) then
            some {
              catalogId := sid
              domain := dom
              writerId := wid
              seq := seq
              prevWalHash := prev
              baseL1Epoch := baseEp
              deltaPacks := deltas
              token := tok
              segmentMerkleRoot := merkle
              filterSummary := filt
              signer := signer
              signature := sig
            }
          else none
        | _, _, _, _, _ => none
      else none
    | _ => none

theorem segmentHeaderLayout_exact : segmentHeaderLayout.Exact := by
  intro v h read
  simp only [segmentHeaderLayout] at read ⊢
  split at read
  · split at read
    · split at read
      · rename_i hDom hPrev hDeltas hTok hMerkle
        split at read
        · rename_i hTokExact
          cases read
          simp only [Bool.and_eq_true, beq_iff_eq] at hTokExact
          have hw := hTokExact.1.1.2
          simp only [Format.Token.wellFormed, Bool.and_eq_true] at hw
          have hTokEq := Cbor.encode_injective hw.1.1 hTokExact.1.2 hTokExact.2
          have hPrevEq : Cbor.Value.bytes _ = _ := Format.digestValue_of_readDigest hPrev
          have hMerkleEq : Cbor.Value.bytes _ = _ := Format.digestValue_of_readDigest hMerkle
          have hDeltasEq : List.map deltaPackValue _ = _ :=
            Format.traverse_inv (fun _ _ => deltaPackValue_of_readDeltaPack) hDeltas
          simp only [unsignedHeaderValue, domainValue_of_domainOf hDom, hPrevEq, hMerkleEq,
            hDeltasEq, hTokEq]
        · cases read
      · cases read
    · cases read
  · cases read

/-- Canonical CBOR `Format.Layout` for a complete `.wal` segment file:
`[header, entries]`. -/
def segmentLayout : Format.Layout Segment where
  toValue s := .array [segmentHeaderLayout.toValue s.header, .array (s.entries.map walEntryLayout.toValue)]
  fromValue
    | .array [hdrV, .array entVs] =>
      match segmentHeaderLayout.fromValue hdrV, Format.traverse walEntryLayout.fromValue entVs with
      | some hdr, some ents => some ⟨hdr, ents⟩
      | _, _ => none
    | _ => none

theorem segmentLayout_exact : segmentLayout.Exact := by
  intro v s read
  simp only [segmentLayout] at read ⊢
  split at read
  · split at read
    · rename_i hHdr hEnts
      cases read
      simp only [segmentHeaderLayout_exact _ _ hHdr, Format.traverse_inv walEntryLayout_exact hEnts]
    · cases read
  · cases read

/-- Encodes a WAL `Segment` to canonical CBOR bytes. -/
def encodeSegment (s : Segment) : Bytes := segmentLayout.encode s

/-- Decodes a WAL `Segment` from canonical CBOR bytes, enforcing
`bs.length ≤ budget.maxSegmentBytes` PRIOR to CBOR parsing to bound decoder work. -/
def decodeSegment (bs : Bytes) (budget : Budget := Budget.standard) : Option Segment :=
  if bs.length ≤ budget.maxSegmentBytes then segmentLayout.decode bs else none

/-- `decodeSegment` accepts EXACTLY the canonical CBOR encodings of valid WAL
segments within `budget.maxSegmentBytes`. -/
theorem decodeSegment_eq_some_iff (bs : Bytes) (s : Segment)
    (budget : Budget := Budget.standard) :
    decodeSegment bs budget = some s ↔
      bs.length ≤ budget.maxSegmentBytes ∧ segmentLayout.Valid s ∧ encodeSegment s = bs := by
  unfold decodeSegment
  split
  · rename_i hLe
    simp [Format.Layout.decode_eq_some_iff segmentLayout_exact bs s, encodeSegment, hLe]
  · rename_i hGt
    simp [hGt]

/-- Whether a segment satisfies pull-validation resource and DoS budgets,
including raw encoded size `≤ budget.maxSegmentBytes`, token wire DoS limits
(`Format.Token.withinLimits`), and `deltaPacks.Nodup` (`deltaPacksDistinct`). -/
def withinBudget (budget : Budget) (seg : Segment) : Bool :=
  decide ((encodeSegment seg).length ≤ budget.maxSegmentBytes) &&
    decide (seg.entries.length ≤ budget.maxEntries) &&
    decide (seg.entries.length ≤ 2 ^ budget.maxDepth) &&
    decide (seg.header.deltaPacks.length ≤ budget.maxDeltaPacks) &&
    deltaPacksDistinct seg.header.deltaPacks &&
    (seg.header.deltaPacks.all fun p =>
      p.1.bytes.length == 32 && p.2.length == Format.Keys.nonceBytes) &&
    decide (seg.header.filterSummary.length ≤ budget.maxFilterBytes) &&
    decide (seg.header.token.links.length ≤ budget.maxTokenLinks) &&
    Format.Token.withinLimits seg.header.token (Format.Token.encode seg.header.token).length &&
    (seg.entries.all fun e =>
      validCatalogNamespace e.ns &&
        !e.key.contains 0x00 &&
        decide (e.ns.length ≤ budget.maxNsBytes) &&
        decide (e.key.length ≤ budget.maxKeyBytes) &&
        decide (e.metadata.length ≤ budget.maxMetadataBytes) &&
        (e.contentId.bytes.length == 32) &&
        (entryValue e).wellFormed)

/-- ASCII `"refs"` namespace identifier (matching `Refs.refsNamespace`). -/
def refsNamespaceBytes : Bytes := Ident.ascii "refs"

/-- ASCII `"catalog"` ref-path prefix for non-ref catalog namespaces. -/
def catalogSpaceBytes : Bytes := Ident.ascii "catalog"

/-- ASCII `"heads"` ref space component. -/
def headsSpaceBytes : Bytes := Ident.ascii "heads"

/-- ASCII `"tags"` ref space component. -/
def tagsSpaceBytes : Bytes := Ident.ascii "tags"

/-- ASCII `"jobs"` ref space component. -/
def jobsSpaceBytes : Bytes := Ident.ascii "jobs"

/-- Per-entry write authorization checked by `validateSegment` for every
`WalEntry` in a segment:
* For `ns = "refs"`, parses `e.key` as `<space>/<path...>` (requiring non-empty
  `validUtf8Name` components, matching `Refs.Name.parse`): `"tags"` requires
  `Authz.Verb.tag`, `"heads"` and `"jobs"` require `Authz.Verb.commit`, and
  any unknown/malformed ref name is rejected fail-closed.
* For any non-empty non-`"refs"` namespace `e.ns`, checks
  `tok.scope.permits now ⟨domain, some ["catalog", e.ns], .commit⟩`. -/
def authorizesEntry (domain : Domain) (now : Nat) (tok : Authz.Token) (e : WalEntry) : Bool :=
  if e.ns == refsNamespaceBytes then
    match SlashPath.split e.key with
    | first :: rest =>
      if !rest.isEmpty && rest.all validUtf8Name then
        if first == headsSpaceBytes || first == jobsSpaceBytes then
          tok.scope.permits now ⟨domain, some (first :: rest), .commit⟩
        else if first == tagsSpaceBytes then
          tok.scope.permits now ⟨domain, some (first :: rest), .tag⟩
        else
          false
      else
        false
    | [] => false
  else
    !e.ns.isEmpty &&
      tok.scope.permits now ⟨domain, some [catalogSpaceBytes, e.ns], .commit⟩

/-- Pull-based cryptographic & budget validation of one `PulledSegment` against
its expected 16-byte `expectedCatalogId`, object-store key sequence `ps.keySeq`,
and authoritative creation time `ps.serverCreatedAt`.

Never trusts the storage layer or writer claims on write, binds
`seg.header.catalogId == expectedCatalogId` (blocking cross-store replay between
distinct stores; DR `restore` preserves `catalogId` and rotates `uuid` to fence
leases), binds `ps.keySeq == seg.header.seq`, forbids wildcard writer IDs,
validates token expiry against `ps.serverCreatedAt` (NOT reader pull-time
`now`), and enforces per-entry namespace/ref write authorization
(`authorizesEntry`) on every entry in `seg.entries`. -/
def validateSegment (sigScheme : Format.Commit.Scheme) (authScheme : Authz.Scheme)
    (issuers : List Authz.Key) (budget : Budget) (expectedCatalogId : Bytes) (domain : Domain)
    (ps : PulledSegment) : Bool :=
  let seg := ps.segment
  withinBudget budget seg &&
    Format.Token.wellFormed seg.header.token &&
    (unsignedHeaderValue seg.header).wellFormed &&
    (seg.header.catalogId.length == catalogIdBytes) &&
    decide (seg.header.catalogId = expectedCatalogId) &&
    decide (seg.header.domain = domain) &&
    Format.Token.domainValid seg.header.domain &&
    Authz.validWriterId seg.header.writerId &&
    decide (ps.keySeq = seg.header.seq) &&
    decide (0 < seg.header.seq) &&
    decide (seg.header.seq < Format.Keys.seqLimit) &&
    (seg.header.prevWalHash.bytes.length == 32) &&
    (seg.header.segmentMerkleRoot.bytes.length == 32) &&
    (seg.header.signer.length == 32) &&
    (seg.header.signature.length == 64) &&
    (seg.entries.all fun e =>
      decide (e.attestedAt ≤ ps.serverCreatedAt + maxAttestSkew) &&
      decide (ps.serverCreatedAt ≤ e.attestedAt + maxAttestSkew)) &&
    sigScheme.verify seg.header.signer (segmentPreimage seg.header) seg.header.signature &&
    seg.header.token.authorizesWriter authScheme issuers ps.serverCreatedAt
      ⟨seg.header.signer, domain, seg.header.writerId, seg.header.token.root.expiry⟩ &&
    decide (merkleRoot seg.entries = seg.header.segmentMerkleRoot) &&
    seg.entries.all (authorizesEntry domain ps.serverCreatedAt seg.header.token)

/-- Pull-based reader validator for a single writer's inbox that **preserves
corrupt-slot presence** at `item.keySeq` (`PulledSlot.corrupt item.keySeq`)
instead of silently erasing unparseable or invalid segments. This allows
`scanWriterSlots` to classify garbage bytes at `seq = wm.seq + 1` as
`.corruptChain` (quarantining ONLY the offending writer) rather than
misclassifying them as a missing-sequence `.gapDetected`! -/
def pullWriterSlots (sigScheme : Format.Commit.Scheme) (authScheme : Authz.Scheme)
    (issuers : List Authz.Key) (budget : Budget) (expectedCatalogId : Bytes) (domain : Domain)
    (writerId : Bytes) (raw : List ListedWalObject) : List PulledSlot :=
  raw.map fun item =>
    match item.parsed with
    | none => .corrupt item.keySeq
    | some ps =>
      if ps.keySeq == item.keySeq && ps.segment.header.writerId == writerId &&
         validateSegment sigScheme authScheme issuers budget expectedCatalogId domain ps then
        .valid ps
      else
        .corrupt item.keySeq

/-- Every `.valid ps` slot emitted by `pullWriterSlots` belongs to `writerId` and
passed `validateSegment`. -/
theorem pullWriterSlots_valid_sound {sigScheme : Format.Commit.Scheme}
    {authScheme : Authz.Scheme} {issuers : List Authz.Key} {budget : Budget}
    {expectedCatalogId : Bytes} {domain : Domain} {writerId : Bytes}
    {raw : List ListedWalObject} {ps : PulledSegment}
    (mem : PulledSlot.valid ps ∈ pullWriterSlots sigScheme authScheme issuers budget
      expectedCatalogId domain writerId raw) :
    ps.segment.header.writerId = writerId ∧
      validateSegment sigScheme authScheme issuers budget expectedCatalogId domain ps = true := by
  simp only [pullWriterSlots, List.mem_map] at mem
  obtain ⟨item, _, hEq⟩ := mem
  cases hP : item.parsed with
  | none => rw [hP] at hEq; cases hEq
  | some s =>
    rw [hP] at hEq
    dsimp only at hEq
    split at hEq
    · rename_i hOk
      cases hEq
      simp only [Bool.and_eq_true, beq_iff_eq] at hOk
      exact ⟨hOk.1.2, hOk.2⟩
    · cases hEq

/-- Pull-based reader filter for a single writer's inbox: filters strictly to
`expectedCatalogId` and `writerId`, checks `validateSegment`, and skips invalid
or malformed (`none`) segments fail-closed. -/
def pullValidSegments (sigScheme : Format.Commit.Scheme) (authScheme : Authz.Scheme)
    (issuers : List Authz.Key) (budget : Budget) (expectedCatalogId : Bytes) (domain : Domain)
    (writerId : Bytes) (raw : List (Option PulledSegment)) : List PulledSegment :=
  raw.filterMap fun item =>
    match item with
    | none => none
    | some ps =>
      if ps.segment.header.writerId == writerId &&
         validateSegment sigScheme authScheme issuers budget expectedCatalogId domain ps then
        some ps
      else none

/-- Create-if-absent append of a serialized WAL segment under
`<domain>/wal/<writer>/<20-digit-seq>.wal` (`If-None-Match: *`). Because the
key is determined by `(domain, writer, seq)` alone, at most one segment can
ever be created for a given `(writer, seq)` (anti-forking). -/
def appendSegment (bucket : Store.Bucket Bytes Bytes) (domain : Domain) (writer : Bytes)
    (seq : Nat) (payload : Bytes) : Store.Answer Bytes × Store.Bucket Bytes Bytes :=
  bucket.apply (.create (WalKey.segment domain writer seq).render payload)

/-- Anti-forking / immutability: once a segment is created at `(domain, writer,
seq)`, create-if-absent refuses any second segment at the same `seq`. -/
theorem appendSegment_immutable {bucket : Store.Bucket Bytes Bytes} {domain : Domain}
    {writer : Bytes} {seq : Nat} {existing : Store.Entry Bytes}
    (taken : bucket.entries (WalKey.segment domain writer seq).render = some existing)
    (payload : Bytes) :
    appendSegment bucket domain writer seq payload = (.taken, bucket) :=
  Store.create_once payload taken

/-- A writer WAL append never deletes or modifies any already-existing key. -/
theorem appendSegment_never_deletes (bucket : Store.Bucket Bytes Bytes) (domain : Domain)
    (writer : Bytes) (seq : Nat) (payload : Bytes)
    {k : Bytes} {e : Store.Entry Bytes} (present : bucket.entries k = some e) :
    (appendSegment bucket domain writer seq payload).2.entries k = some e := by
  simp only [appendSegment, Store.Bucket.apply]
  cases h : bucket.entries (WalKey.segment domain writer seq).render with
  | some _ => exact present
  | none =>
    simp only [Store.Bucket.write]
    split
    · rename_i eq
      rw [eq, h] at present
      cases present
    · exact present

/-- **Cryptographic Header Binding + Unforgeability:** Under
`Format.Commit.Scheme.Binding`:
1. Any `ps` passing `validateSegment` has exact 32-byte signer, 64-byte
   signature, valid binary Merkle root, bounded `attestedAt`, and verified
   writer authorization at `ps.serverCreatedAt` on `some ["wal", writerId]`.
2. If two validated segments share the same signer key and signature, ALL of
   their unsigned header fields are equal (`sameUnsigned`) — proving the
   signature cryptographically binds `(domain, writerId, seq, prevWalHash,
   baseL1Epoch, deltaPacks, token, segmentMerkleRoot, filterSummary, signer)`. -/
theorem validateSegment_binds_header {sigScheme : Format.Commit.Scheme}
    (binding : sigScheme.Binding) {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {budget : Budget} {expectedCatalogId : Bytes} {domain : Domain}
    {ps₁ ps₂ : PulledSegment}
    (v₁ : validateSegment sigScheme authScheme issuers budget expectedCatalogId domain ps₁ = true)
    (v₂ : validateSegment sigScheme authScheme issuers budget expectedCatalogId domain ps₂ = true)
    (sameSigner : ps₁.segment.header.signer = ps₂.segment.header.signer)
    (sameSig : ps₁.segment.header.signature = ps₂.segment.header.signature) :
    ps₁.segment.header.sameUnsigned ps₂.segment.header ∧
      merkleRoot ps₁.segment.entries = ps₁.segment.header.segmentMerkleRoot ∧
      ps₁.serverCreatedAt < ps₁.segment.header.token.root.expiry ∧
      (Authz.writerIdClaimKey, ps₁.segment.header.writerId) ∈ ps₁.segment.header.token.root.claims := by
  simp only [validateSegment, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at v₁ v₂
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨_, hTokWf₁⟩, hHdrWf₁⟩, _⟩, _⟩, _⟩, hDomV₁⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, hSig₁⟩, hAuth₁⟩, hMerkle₁⟩, _⟩ := v₁
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨_, hTokWf₂⟩, hHdrWf₂⟩, _⟩, _⟩, _⟩, hDomV₂⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩, hSig₂⟩, _⟩, _⟩, _⟩ := v₂
  have hPreEq : segmentPreimage ps₁.segment.header = segmentPreimage ps₂.segment.header :=
    binding ps₁.segment.header.signer _ _ ps₁.segment.header.signature hSig₁
      (by rw [sameSigner, sameSig]; exact hSig₂)
  simp only [Format.Token.wellFormed, Bool.and_eq_true] at hTokWf₁ hTokWf₂
  have hSame := segmentPreimage_injective hHdrWf₁ hHdrWf₂ hDomV₁ hDomV₂ hTokWf₁.2 hTokWf₂.2 hPreEq
  have hSpec := Authz.authorizesWriter_spec hAuth₁
  exact ⟨hSame, hMerkle₁, hSpec.2.2.2.2.2.1, hSpec.2.2.2.2.2.2⟩

/-- **Per-Entry Namespace & Ref Write Authorization (`wal_entry_namespace_authorized`):**
Every entry in a segment that passes `validateSegment` satisfies
`authorizesEntry` under `seg.header.token` at `ps.serverCreatedAt` (for non-ref
namespaces, the token's scope permits `.commit` on `["catalog", e.ns]`). -/
theorem wal_entry_namespace_authorized {sigScheme : Format.Commit.Scheme}
    {authScheme : Authz.Scheme} {issuers : List Authz.Key} {budget : Budget}
    {expectedCatalogId : Bytes} {domain : Domain} {ps : PulledSegment}
    (hVal : validateSegment sigScheme authScheme issuers budget expectedCatalogId domain ps = true)
    {e : WalEntry} (hMem : e ∈ ps.segment.entries) :
    authorizesEntry domain ps.serverCreatedAt ps.segment.header.token e = true ∧
      (e.ns ≠ refsNamespaceBytes →
        ps.segment.header.token.scope.permits ps.serverCreatedAt
          ⟨domain, some [catalogSpaceBytes, e.ns], .commit⟩ = true) := by
  simp only [validateSegment, Bool.and_eq_true] at hVal
  have hEnt : authorizesEntry domain ps.serverCreatedAt ps.segment.header.token e = true :=
    List.all_eq_true.mp hVal.2 e hMem
  refine ⟨hEnt, ?_⟩
  intro hNotRefs
  have hNe : (e.ns == refsNamespaceBytes) = false := beq_false_of_ne hNotRefs
  simp only [authorizesEntry, hNe, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true] at hEnt
  exact hEnt.2

/-- **WAL Job Token Isolation (`wal_job_cannot_advance_baseline`):**
A WAL segment whose token chain ends in `Authz.walJobBlock domain writerId
baseline branch deadline holder` (with `baseline = ["heads", "main"]`,
`branch = ["heads", "jobs", job]`) CANNOT pass `validateSegment` if any entry
targets the baseline ref (`ns = "refs", key = "heads/main"`) OR any non-ref
catalog namespace (e.g. `ns = "nix"`). -/
theorem wal_job_cannot_advance_baseline {sigScheme : Format.Commit.Scheme}
    {authScheme : Authz.Scheme} {issuers : List Authz.Key} {budget : Budget}
    {expectedCatalogId : Bytes} {domain : Domain} {writerId : Bytes}
    {baseline branch : List Bytes} {deadline : Nat} {holder : Authz.Key}
    {baseTok : Authz.Token} {sig : Authz.Signature} {ps : PulledSegment}
    (hTok : ps.segment.header.token =
      baseTok.append (Authz.walJobBlock domain writerId baseline branch deadline holder) sig)
    (hBaseNeBranch : baseline ≠ branch)
    (hBaseNotWal : baseline ≠ Authz.walRefPath writerId)
    {e : WalEntry} (hMem : e ∈ ps.segment.entries)
    (hDisallowed :
      (e.ns = refsNamespaceBytes ∧ SlashPath.split e.key = baseline) ∨
      (e.ns ≠ refsNamespaceBytes ∧
        [catalogSpaceBytes, e.ns] ≠ baseline ∧
        [catalogSpaceBytes, e.ns] ≠ branch)) :
    validateSegment sigScheme authScheme issuers budget expectedCatalogId domain ps = false := by
  have hAuthFalse :
      authorizesEntry domain ps.serverCreatedAt ps.segment.header.token e = false := by
    rw [hTok]
    rcases hDisallowed with ⟨hNs, hSplit⟩ | ⟨hNotRefs, hNeBase, hNeBranch⟩
    · simp only [authorizesEntry, hNs, beq_self_eq_true, ↓reduceIte]
      cases hSp : SlashPath.split e.key with
      | nil => rfl
      | cons first rest =>
        have hEqBase : first :: rest = baseline := hSp ▸ hSplit
        dsimp only
        split
        · split
          · rw [hEqBase, Authz.Token.scope_append, Authz.Scope.permits_meet,
              Authz.walJobBlock_permits]
            simp [Authz.Verb.implies, hBaseNeBranch, hBaseNotWal]
          · split
            · rw [hEqBase, Authz.Token.scope_append, Authz.Scope.permits_meet,
                Authz.walJobBlock_permits]
              simp [Authz.Verb.implies, hBaseNeBranch, hBaseNotWal]
            · rfl
        · rfl
    · have hNe : (e.ns == refsNamespaceBytes) = false := beq_false_of_ne hNotRefs
      have hNotWal : [catalogSpaceBytes, e.ns] ≠ Authz.walRefPath writerId := by
        intro hEq
        have hFirst := congrArg List.head? hEq
        simp [catalogSpaceBytes, Authz.walRefPath, Authz.walRefSpace, Ident.ascii] at hFirst
      simp only [authorizesEntry, hNe, Bool.false_eq_true, ↓reduceIte]
      rw [Authz.Token.scope_append, Authz.Scope.permits_meet, Authz.walJobBlock_permits]
      simp [Authz.Verb.implies, hNotWal, hNeBase, hNeBranch]
  unfold validateSegment
  have hAllFalse :
      ps.segment.entries.all
        (authorizesEntry domain ps.serverCreatedAt ps.segment.header.token) = false := by
    cases hAll : ps.segment.entries.all
        (authorizesEntry domain ps.serverCreatedAt ps.segment.header.token) with
    | false => rfl
    | true =>
      have := List.all_eq_true.mp hAll e hMem
      rw [hAuthFalse] at this
      cases this
  simp [hAllFalse]

/-- Cross-store replay is rejected: a WAL segment signed for a different store
`catalogId ≠ expectedCatalogId` (e.g., copied from another store's bucket)
always fails `validateSegment`. -/
theorem cross_store_segment_rejected (sigScheme : Format.Commit.Scheme) (authScheme : Authz.Scheme)
    (issuers : List Authz.Key) (budget : Budget) (expectedCatalogId : Bytes) (domain : Domain)
    (ps : PulledSegment)
    (wrongStore : ps.segment.header.catalogId ≠ expectedCatalogId) :
    validateSegment sigScheme authScheme issuers budget expectedCatalogId domain ps = false := by
  simp [validateSegment, decide_eq_false wrongStore]

/-- Every segment emitted by `pullValidSegments` belongs to `writerId` and
passed `validateSegment`. -/
theorem invalid_segment_skipped {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme}
    {issuers : List Authz.Key} {budget : Budget} {expectedCatalogId : Bytes} {domain : Domain}
    {writerId : Bytes} {raw : List (Option PulledSegment)}
    {ps : PulledSegment}
    (mem : ps ∈ pullValidSegments sigScheme authScheme issuers budget expectedCatalogId domain
      writerId raw) :
    ps.segment.header.writerId = writerId ∧
      validateSegment sigScheme authScheme issuers budget expectedCatalogId domain ps = true := by
  simp only [pullValidSegments, List.mem_filterMap] at mem
  obtain ⟨item, _, hSome⟩ := mem
  cases item with
  | none => cases hSome
  | some s =>
    simp only at hSome
    split at hSome
    · rename_i hOk
      cases hSome
      simp only [Bool.and_eq_true, beq_iff_eq] at hOk
      exact hOk
    · cases hSome

/-- **Storage-Level Per-Writer Isolation over `ScopedStore`:**
In a `ScopedStore` where writer `badWriter`'s non-`readOnly` routes are confined
to `walPrefix domain badWriter`, NO request issued by `badWriter` can mutate
any valid `WalKey` belonging to a healthy writer `healthyWriter ≠ badWriter`! -/
theorem per_writer_isolation_scoped {credId bucketId : Type} [DecidableEq bucketId]
    (store : Store.ScopedStore credId bucketId Bytes)
    {domain : Domain} {badWriter healthyWriter : Bytes}
    (vd : Format.Keys.domainValid domain = true)
    (vBad : validUtf8Name badWriter = true)
    (distinct : badWriter ≠ healthyWriter)
    (badConfined : ∀ r ∈ store.routes, r.mode ≠ .readOnly →
      Store.bytesPrefix (Format.Keys.walPrefix domain badWriter) r.prefix_ = true)
    {targetKey : WalKey} (vTarget : targetKey.valid = true)
    (hTargetWri : targetKey.writer = healthyWriter)
    (req : Store.Request Bytes Bytes) (hReqKey : req.key = targetKey.render) :
    (store.apply req).2 = store := by
  have hOutside : Store.bytesPrefix (Format.Keys.walPrefix domain badWriter) req.key = false := by
    rw [hReqKey]
    cases hPre : Store.bytesPrefix (Format.Keys.walPrefix domain badWriter) targetKey.render with
    | false => rfl
    | true =>
      have ⟨_, hEq⟩ := writer_inboxes_disjoint vd vBad vTarget hPre
      rw [hTargetWri] at hEq
      exact absurd hEq distinct
  exact Store.ScopedStore.confined store (Format.Keys.walPrefix domain badWriter) badConfined hOutside

/-! ## Gateway/Writer WAL Micro-Batching (`MicroBatch`) -/

/-- Deduplicates nonce-qualified delta pack references by pack digest (`Prod.fst`),
preserving the first occurrence so `deltaPacksDistinct` always holds. -/
def dedupDeltaPacks : List (Digest × Bytes) → List (Digest × Bytes)
  | [] => []
  | p :: rest => p :: (dedupDeltaPacks rest).filter fun q => q.1 != p.1

/-- `dedupDeltaPacks` always satisfies `deltaPacksDistinct`. -/
theorem dedupDeltaPacks_distinct : ∀ (dps : List (Digest × Bytes)),
    deltaPacksDistinct (dedupDeltaPacks dps) = true
  | [] => rfl
  | hd :: tl => by
    rw [deltaPacksDistinct_iff]
    simp only [dedupDeltaPacks, List.map_cons, List.nodup_cons]
    refine ⟨?_, ?_⟩
    · intro hIn
      obtain ⟨q, hq, hEq⟩ := List.mem_map.mp hIn
      have hNe := (List.mem_filter.mp hq).2
      simp [hEq] at hNe
    · have hTl : ((dedupDeltaPacks tl).map Prod.fst).Nodup :=
        (deltaPacksDistinct_iff _).mp (dedupDeltaPacks_distinct tl)
      have hEqMap : ((dedupDeltaPacks tl).filter (fun q => q.1 != hd.1)).map Prod.fst =
          ((dedupDeltaPacks tl).map Prod.fst).filter (fun d => d != hd.1) := by
        induction dedupDeltaPacks tl with
        | nil => rfl
        | cons x xs ih =>
          simp only [List.filter_cons, List.map_cons]
          split <;> simp [ih]
      rw [hEqMap]
      exact hTl.filter _

/-- In-memory micro-batch buffer for gateways and high-throughput writers:
accumulates multiple `WalEntry` records and their supporting `deltaPacks`, then
flushes them as a SINGLE signed `Wal.Segment` (1 S3 `PUT`, 1 Ed25519 signature)
while preserving exact per-entry ordering and hash-chain continuity. -/
structure MicroBatch where
  /-- Buffered entries in insertion order. -/
  entries : List WalEntry
  /-- Supporting delta packs referenced by the buffered entries. -/
  deltaPacks : List (Digest × Bytes)
  /-- Entry-count flush threshold (`> 0`). -/
  maxEntries : Nat
  /-- Byte-size flush threshold (`> 0`). -/
  maxBytes : Nat
  /-- Deduplicated delta-pack count flush threshold (`> 0`). -/
  maxDeltaPacks : Nat := Budget.standard.maxDeltaPacks
  deriving DecidableEq, Repr

/-- Creates an empty micro-batch buffer with the given entry, byte, and
delta-pack thresholds. -/
def MicroBatch.empty (maxEntries maxBytes : Nat)
    (maxDeltaPacks : Nat := Budget.standard.maxDeltaPacks) : MicroBatch :=
  ⟨[], [], maxEntries, maxBytes, maxDeltaPacks⟩

/-- Approximate encoded byte weight of one `WalEntry` for micro-batch flushing. -/
def entryApproxBytes (e : WalEntry) : Nat :=
  e.ns.length + e.key.length + e.contentId.bytes.length + e.metadata.length

/-- Total buffered byte weight across all staged entries. -/
def MicroBatch.bufferedBytes (mb : MicroBatch) : Nat :=
  mb.entries.foldl (fun acc e => acc + entryApproxBytes e) 0

/-- Appends one entry and its optional supporting delta packs to the micro-batch
(preserving FIFO entry order). -/
def MicroBatch.stageEntry (mb : MicroBatch) (entry : WalEntry)
    (packs : List (Digest × Bytes) := []) : MicroBatch :=
  { mb with
    entries := mb.entries ++ [entry]
    deltaPacks := mb.deltaPacks ++ packs }

/-- Whether the micro-batch has reached its entry count, byte-size, or
deduplicated delta-pack count threshold. -/
def MicroBatch.shouldFlush (mb : MicroBatch) : Bool :=
  !mb.entries.isEmpty &&
    (decide (mb.maxEntries ≤ mb.entries.length) ||
     decide (mb.maxBytes ≤ mb.bufferedBytes) ||
     decide (mb.maxDeltaPacks ≤ (dedupDeltaPacks mb.deltaPacks).length))

/-- Flushes a micro-batch into a SINGLE signed `Wal.Segment` at sequence `seq`
chained to `prevWalHash`, with `segmentMerkleRoot := merkleRoot mb.entries` and
deduplicated `deltaPacks`. -/
def MicroBatch.flushSegment (mb : MicroBatch) (sigScheme : Format.Commit.Scheme)
    (catalogId : Bytes) (domain : Domain) (writerId : Bytes)
    (seq : Nat) (prevWalHash : Digest) (baseL1Epoch : Nat)
    (token : Authz.Token) (secret : Bytes) (filterSummary : Bytes := []) : Segment :=
  let signer := sigScheme.publicKey secret
  let dps := dedupDeltaPacks mb.deltaPacks
  let unsigned : SegmentHeader := {
    catalogId := catalogId
    domain := domain
    writerId := writerId
    seq := seq
    prevWalHash := prevWalHash
    baseL1Epoch := baseL1Epoch
    token := token
    segmentMerkleRoot := merkleRoot mb.entries
    deltaPacks := dps
    filterSummary := filterSummary
    signer := signer
    signature := []
  }
  let sig := sigScheme.sign secret (segmentPreimage unsigned)
  { header := { unsigned with signature := sig }, entries := mb.entries }

/-- Budget-checked micro-batch flush: rejects empty micro-batches and any
segment that would violate `withinBudget budget seg`. -/
def MicroBatch.flushSegmentChecked (budget : Budget) (mb : MicroBatch)
    (sigScheme : Format.Commit.Scheme) (catalogId : Bytes) (domain : Domain)
    (writerId : Bytes) (seq : Nat) (prevWalHash : Digest) (baseL1Epoch : Nat)
    (token : Authz.Token) (secret : Bytes) (filterSummary : Bytes := []) :
    Option Segment :=
  if mb.entries.isEmpty then none
  else
    let seg := mb.flushSegment sigScheme catalogId domain writerId seq
      prevWalHash baseL1Epoch token secret filterSummary
    if withinBudget budget seg then some seg else none

/-- Any segment emitted by `flushSegmentChecked` satisfies `withinBudget budget`. -/
theorem flushSegmentChecked_withinBudget {budget : Budget} {mb : MicroBatch}
    {sigScheme : Format.Commit.Scheme} {catalogId : Bytes} {domain : Domain}
    {writerId : Bytes} {seq : Nat} {prevWalHash : Digest} {baseL1Epoch : Nat}
    {token : Authz.Token} {secret : Bytes} {filterSummary : Bytes} {seg : Segment}
    (h : mb.flushSegmentChecked budget sigScheme catalogId domain writerId seq
      prevWalHash baseL1Epoch token secret filterSummary = some seg) :
    withinBudget budget seg = true := by
  unfold MicroBatch.flushSegmentChecked at h
  split at h
  · cases h
  · dsimp only at h
    split at h
    · rename_i hBud; cases h; exact hBud
    · cases h

/-- Any segment emitted by `flushSegmentChecked` has at least one entry. -/
theorem flushSegmentChecked_nonempty {budget : Budget} {mb : MicroBatch}
    {sigScheme : Format.Commit.Scheme} {catalogId : Bytes} {domain : Domain}
    {writerId : Bytes} {seq : Nat} {prevWalHash : Digest} {baseL1Epoch : Nat}
    {token : Authz.Token} {secret : Bytes} {filterSummary : Bytes} {seg : Segment}
    (h : mb.flushSegmentChecked budget sigScheme catalogId domain writerId seq
      prevWalHash baseL1Epoch token secret filterSummary = some seg) :
    seg.entries ≠ [] := by
  unfold MicroBatch.flushSegmentChecked at h
  split at h
  · cases h
  · rename_i hNe
    dsimp only at h
    split at h
    · cases h
      intro hEmpty
      simp [MicroBatch.flushSegment] at hEmpty
      simp [hEmpty] at hNe
    · cases h

/-- Flushing a micro-batch preserves EVERY staged entry in exact insertion order. -/
theorem flushSegment_entries_exact (mb : MicroBatch) (sigScheme : Format.Commit.Scheme)
    (catalogId : Bytes) (domain : Domain) (writerId : Bytes)
    (seq : Nat) (prevWalHash : Digest) (baseL1Epoch : Nat)
    (token : Authz.Token) (secret : Bytes) (filterSummary : Bytes := []) :
    (mb.flushSegment sigScheme catalogId domain writerId seq prevWalHash baseL1Epoch
      token secret filterSummary).entries = mb.entries := rfl

/-- Flushing a micro-batch produces a properly chained, Merkle-committed,
deduplicated-delta-pack segment (`seq`, `prevWalHash`, `segmentMerkleRoot`,
`deltaPacksDistinct`, and `signer` all match). -/
theorem flushSegment_preserves_chain (mb : MicroBatch) (sigScheme : Format.Commit.Scheme)
    (catalogId : Bytes) (domain : Domain) (writerId : Bytes)
    (seq : Nat) (prevWalHash : Digest) (baseL1Epoch : Nat)
    (token : Authz.Token) (secret : Bytes) (filterSummary : Bytes := []) :
    let seg := mb.flushSegment sigScheme catalogId domain writerId seq prevWalHash baseL1Epoch
      token secret filterSummary
    seg.header.catalogId = catalogId ∧
      seg.header.domain = domain ∧
      seg.header.writerId = writerId ∧
      seg.header.seq = seq ∧
      seg.header.prevWalHash = prevWalHash ∧
      seg.header.baseL1Epoch = baseL1Epoch ∧
      seg.header.token = token ∧
      seg.header.signer = sigScheme.publicKey secret ∧
      seg.header.segmentMerkleRoot = merkleRoot seg.entries ∧
      deltaPacksDistinct seg.header.deltaPacks = true :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, dedupDeltaPacks_distinct mb.deltaPacks⟩

end Terrane.Wal
