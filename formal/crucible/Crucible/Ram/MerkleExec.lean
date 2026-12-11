import Crucible.Codec.ContentEnvelope
import Crucible.Codec.Jcs
import Crucible.Crypto.Blake3

/-!
# Concrete bit-identical RAM Merkle tree, `TopologyDigest`, and `RamRootDigest`

Exact executable specification of `crates/crucible/crucible-ram/src/{digest,tree,topology,codec}.rs`
using pure Lean 4 BLAKE3 (`Crucible.Crypto.Blake3`):

```text
PageDigest       = BLAKE3("crucible.ram.page.v1\0"        || u32be(len) || bytes)
leafDigest       = BLAKE3("crucible.ram.leaf.v1\0"        || page_digest)
emptyLeafDigest  = BLAKE3("crucible.ram.empty.v1\0")
innerDigest      = BLAKE3("crucible.ram.node.v1\0"        || u32be(height) || left || right)
RegionTreeDigest = BLAKE3("crucible.ram.region-tree.v1\0" || u64be(len) || u64be(count)
                          || u32be(height) || root_node_digest)
TopologyDigest   = BLAKE3("crucible.ram.topology.v1\0"    || u32be(4096) || u32be(count)
                          || sorted_descriptors)
RamRootDigest    = BLAKE3("crucible.ram.root.v1\0"        || u32be(1) || u32be(4096)
                          || S(scope) || topology_digest || u32be(selected_count)
                          || (descriptor || region_tree_digest)*)
```

All integer fields are big-endian.

## Theorems

* `pageDigest_size`, `leafDigest_size`, `emptyLeafDigest_size`,
  `innerDigest_size`, `regionTreeDigest_size`, `topologyDigest_size`,
  `ramRootDigest_size`: every RAM commitment is structurally 32 bytes.
* `pageDigest_rejects_empty`, `pageDigest_rejects_oversized`: `PageDigest.hash`
  enforces `1 ≤ len ≤ 4096`.
* `innerDigest_rejects_zero`, `innerDigest_rejects_above_52`: `innerDigest`
  enforces `1 ≤ height ≤ 52`.
* `geometry_rejects_zero`: `Geometry.new 0` fails closed.
* `empty_region_deterministic`: identical logical lengths produce identical
  zeroed `RegionTree` commitments.
-/

namespace Crucible.Ram.MerkleExec

open Crucible.Crypto.Blake3 (Blake3Digest hash_size)
open Crucible.Codec.Jcs (u32BE u64BE)
open Crucible.Codec.ContentEnvelope (cmpBytes)

private abbrev blake3Hash (bs : ByteArray) : Blake3Digest :=
  Crucible.Crypto.Blake3.hash bs

/-! ## Constants and domain tags -/

/-- Canonical logical page size in bytes (`4096`). -/
def LOGICAL_PAGE_SIZE : UInt32 := 4096

/-- Canonical logical encoding edition (`1`). -/
def LOGICAL_ENCODING_EDITION : UInt32 := 1

/-- Maximum valid Merkle height (`52`). -/
def MAX_TREE_HEIGHT : UInt32 := 52

/-- Maximum regions permitted in one canonical `Topology` (`4096`). -/
def MAX_TOPOLOGY_REGIONS : Nat := 4096

/-- Builds the exact null-terminated RAM domain tag `"crucible.ram.<name>.v1\0"`. -/
def ramTag (name : String) : ByteArray :=
  ("crucible.ram." ++ name ++ ".v1").toUTF8.push 0

/-- Errors returned by RAM Merkle construction and validation. -/
inductive RamExecError where
  | invalidLength
  | outOfRange
  | invalidRegionId
  | invalidOrder
  | resourceLimit
  | overflow
  | invalidEncoding
  deriving DecidableEq, Repr, BEq

/-! ## Typed 32-byte commitment wrappers -/

/-- Commits to a logical page's valid length and content. -/
structure PageDigest where
  digest : Blake3Digest
  deriving BEq, DecidableEq, Repr

/-- Commits to a leaf, padding sentinel, or height-bound inner node. -/
structure NodeDigest where
  digest : Blake3Digest
  deriving BEq, DecidableEq, Repr

/-- Commits to a region's exact geometry and ordered page tree. -/
structure RegionTreeDigest where
  digest : Blake3Digest
  deriving BEq, DecidableEq, Repr

/-- Commits to the complete canonical region inventory. -/
structure TopologyDigest where
  digest : Blake3Digest
  deriving BEq, DecidableEq, Repr

/-- Commits to a named scope, topology, and selected ordered region roots. -/
structure RamRootDigest where
  digest : Blake3Digest
  deriving BEq, DecidableEq, Repr

def PageDigest.toHex (d : PageDigest) : String := d.digest.toHex
def NodeDigest.toHex (d : NodeDigest) : String := d.digest.toHex
def RegionTreeDigest.toHex (d : RegionTreeDigest) : String := d.digest.toHex
def TopologyDigest.toHex (d : TopologyDigest) : String := d.digest.toHex
def RamRootDigest.toHex (d : RamRootDigest) : String := d.digest.toHex

/-! ## Page, leaf, empty, and inner digests (`digest.rs`) -/

/-- Hashes one logical page (`1 ≤ bytes.size ≤ 4096`). -/
def PageDigest.hash (bytes : ByteArray) : Except RamExecError PageDigest :=
  if bytes.size = 0 || bytes.size > LOGICAL_PAGE_SIZE.toNat then
    .error .invalidLength
  else
    let preimage := ramTag "page" ++ u32BE bytes.size.toUInt32 ++ bytes
    .ok ⟨blake3Hash preimage⟩

/-- Wraps a `PageDigest` in the canonical leaf domain (`crucible.ram.leaf.v1\0`). -/
def leafDigest (page : PageDigest) : NodeDigest :=
  ⟨blake3Hash (ramTag "leaf" ++ page.digest.bytes)⟩

/-- Returns the padding sentinel (`crucible.ram.empty.v1\0`), distinct from every
real zero page. -/
def emptyLeafDigest : NodeDigest :=
  ⟨blake3Hash (ramTag "empty")⟩

/-- Hashes two ordered children at `height` (`1 ≤ height ≤ 52`). -/
def innerDigest (height : UInt32) (left right : NodeDigest) :
    Except RamExecError NodeDigest :=
  if height < 1 || height > MAX_TREE_HEIGHT then
    .error .outOfRange
  else
    let preimage :=
      ramTag "node" ++ u32BE height ++ left.digest.bytes ++ right.digest.bytes
    .ok ⟨blake3Hash preimage⟩

/-! ## Checked logical geometry (`topology.rs`) -/

/-- Checked canonical region geometry with fixed 4096-byte logical pages. -/
structure Geometry where
  logicalLength : UInt64
  pageCount : UInt64
  height : UInt32
  deriving BEq, DecidableEq, Repr

private def ceilLog2Loop (fuel h : Nat) (pow2 target : Nat) : Nat :=
  match fuel with
  | 0 => h
  | f + 1 =>
    if pow2 ≥ target then h
    else ceilLog2Loop f (h + 1) (pow2 * 2) target

namespace Geometry

/-- Computes canonical page count and padded height for a positive `logicalLength`. -/
def new (logicalLength : UInt64) : Except RamExecError Geometry :=
  if logicalLength = 0 then
    .error .invalidLength
  else
    let pageSize64 : UInt64 := LOGICAL_PAGE_SIZE.toUInt64
    let pageCount : UInt64 := 1 + (logicalLength - 1) / pageSize64
    let heightNat := ceilLog2Loop 53 0 1 pageCount.toNat
    if heightNat > MAX_TREE_HEIGHT.toNat then
      .error .overflow
    else
      .ok { logicalLength, pageCount, height := UInt32.ofNat heightNat }

/-- Returns the padded power-of-two leaf count (`1 <<< height`). -/
def paddedLeafCount (g : Geometry) : UInt64 :=
  (1 : UInt64) <<< g.height.toUInt64

/-- Returns the required valid byte length for a real page coordinate. -/
def validLength (g : Geometry) (pageIndex : UInt64) : Except RamExecError UInt32 :=
  if pageIndex ≥ g.pageCount then
    .error .outOfRange
  else
    let offsetNat := pageIndex.toNat * LOGICAL_PAGE_SIZE.toNat
    if offsetNat ≥ g.logicalLength.toNat then
      .error .overflow
    else
      let rem := min (g.logicalLength.toNat - offsetNat) LOGICAL_PAGE_SIZE.toNat
      .ok (UInt32.ofNat rem)

end Geometry

/-- Binds a reduced root `NodeDigest` to its region's checked geometry. -/
def regionTreeDigest (geometry : Geometry) (root : NodeDigest) : RegionTreeDigest :=
  let preimage :=
    ramTag "region-tree"
      ++ u64BE geometry.logicalLength
      ++ u64BE geometry.pageCount
      ++ u32BE geometry.height
      ++ root.digest.bytes
  ⟨blake3Hash preimage⟩

/-! ## Region Merkle tree construction (`tree.rs`) -/

/-- Full 4096-byte zero page digest. -/
def zeroFullPageDigest : PageDigest :=
  let zeros := ByteArray.mk (Array.replicate LOGICAL_PAGE_SIZE.toNat (0 : UInt8))
  ⟨blake3Hash (ramTag "page" ++ u32BE LOGICAL_PAGE_SIZE ++ zeros)⟩

/-- Computes the digest of a uniform subtree of `height` where every leaf is
`baseLeaf` (`O(height)` compressions). -/
def uniformSubtreeDigest (baseLeaf : NodeDigest) : Nat → Except RamExecError NodeDigest
  | 0 => .ok baseLeaf
  | h + 1 => do
    let child ← uniformSubtreeDigest baseLeaf h
    innerDigest (UInt32.ofNat (h + 1)) child child

/-- Uniform padding subtree digest at `height`. -/
def uniformEmptySubtree (height : Nat) : Except RamExecError NodeDigest :=
  uniformSubtreeDigest emptyLeafDigest height

/-- Uniform full-zero-page subtree digest at `height`. -/
def uniformZeroSubtree (height : Nat) : Except RamExecError NodeDigest :=
  uniformSubtreeDigest (leafDigest zeroFullPageDigest) height

/-- Builds the canonical root `NodeDigest` of a zeroed region in `O(height)`
hash evaluations, matching `build_zero` in `crucible-ram/src/tree.rs`. -/
def buildZeroRoot (start : Nat) (height : Nat) (geometry : Geometry) :
    Except RamExecError NodeDigest :=
  if start ≥ geometry.pageCount.toNat then
    uniformEmptySubtree height
  else
    let span := 2 ^ height
    let fullPages := geometry.logicalLength.toNat / LOGICAL_PAGE_SIZE.toNat
    if start + span ≤ fullPages then
      uniformZeroSubtree height
    else
      match height with
      | 0 => do
        let len ← geometry.validLength (UInt64.ofNat start)
        let zeros := ByteArray.mk (Array.replicate len.toNat (0 : UInt8))
        let pd ← PageDigest.hash zeros
        return leafDigest pd
      | h + 1 => do
        let half := 2 ^ h
        let left ← buildZeroRoot start h geometry
        let right ← buildZeroRoot (start + half) h geometry
        innerDigest (UInt32.ofNat (h + 1)) left right

/-- Builds the canonical root `NodeDigest` from an explicit array of page
digests, padding absent leaves with `emptyLeafDigest`, matching `build_digests`
in `crucible-ram/src/tree.rs`. -/
def buildDigestsRoot (start : Nat) (height : Nat) (pages : Array PageDigest) :
    Except RamExecError NodeDigest :=
  if start ≥ pages.size then
    uniformEmptySubtree height
  else
    match height with
    | 0 =>
      if h : start < pages.size then
        .ok (leafDigest pages[start])
      else
        .error .outOfRange
    | h + 1 => do
      let half := 2 ^ h
      let left ← buildDigestsRoot start h pages
      let right ← buildDigestsRoot (start + half) h pages
      innerDigest (UInt32.ofNat (h + 1)) left right

/-- Concrete region Merkle tree holding its checked geometry and reduced root. -/
structure RegionTree where
  geometry : Geometry
  rootNode : NodeDigest
  deriving BEq, DecidableEq, Repr

namespace RegionTree

/-- Constructs a sparse zeroed region tree for `logicalLength`. -/
def zeroed (logicalLength : UInt64) : Except RamExecError RegionTree := do
  let geometry ← Geometry.new logicalLength
  let rootNode ← buildZeroRoot 0 geometry.height.toNat geometry
  return { geometry, rootNode }

/-- Constructs a checked region tree from one `PageDigest` per real page. -/
def fromPageDigests (logicalLength : UInt64) (pages : Array PageDigest) :
    Except RamExecError RegionTree := do
  let geometry ← Geometry.new logicalLength
  if pages.size != geometry.pageCount.toNat then
    throw .invalidLength
  let rootNode ← buildDigestsRoot 0 geometry.height.toNat pages
  return { geometry, rootNode }

/-- Computes the canonical `RegionTreeDigest` binding geometry to `rootNode`. -/
def rootDigest (t : RegionTree) : RegionTreeDigest :=
  regionTreeDigest t.geometry t.rootNode

end RegionTree

/-! ## Region classification, scope, topology, and scoped root (`topology.rs`, `codec.rs`) -/

/-- Closed region classification with fixed scope coverage mask. -/
inductive RegionClass where
  /-- Ordinary guest-observable mutable RAM (code 1, mask 7). -/
  | mutableMain
  /-- Guest-observable mutable device RAM (code 2, mask 7). -/
  | mutableDevice
  /-- Admitted immutable launch/image bytes (code 3, mask 6). -/
  | immutableImage
  /-- Reconstruction RAM outside execution RAM identity (code 4, mask 6). -/
  | continuationPrivate
  deriving DecidableEq, Repr, BEq

namespace RegionClass

/-- Canonical `u8` discriminant matching `#[repr(u8)]` in `topology.rs`. -/
def code : RegionClass → UInt8
  | .mutableMain => 1
  | .mutableDevice => 2
  | .immutableImage => 3
  | .continuationPrivate => 4

/-- Fixed execution/exact/lifecycle coverage mask (`7` or `6`). -/
def coverageMask : RegionClass → UInt8
  | .mutableMain => 7
  | .mutableDevice => 7
  | .immutableImage => 6
  | .continuationPrivate => 6

/-- Parses a canonical wire code (`1..4`). -/
def parseCode? : UInt8 → Option RegionClass
  | 1 => some .mutableMain
  | 2 => some .mutableDevice
  | 3 => some .immutableImage
  | 4 => some .continuationPrivate
  | _ => none

end RegionClass

/-- Named RAM commitment scope matching `crucible_ram::Scope`. -/
inductive Scope where
  | execution
  | exact
  | lifecycle
  deriving DecidableEq, Repr, BEq

namespace Scope

/-- Exact ASCII scope string committed by `RamRootDigest`. -/
def asStr : Scope → String
  | .execution => "execution"
  | .exact => "exact"
  | .lifecycle => "lifecycle"

/-- Whether `scope` includes regions of `rc`. -/
def includes (scope : Scope) (rc : RegionClass) : Bool :=
  let bit : UInt8 :=
    match scope with
    | .execution => 1
    | .exact => 2
    | .lifecycle => 4
  (rc.coverageMask &&& bit) != 0

end Scope

/-- Validates a stable region identifier matching `validate_id` in `topology.rs`. -/
def validateRegionId (id : String) : Bool :=
  let utf8 := id.toUTF8
  !id.isEmpty && utf8.size ≤ 255 &&
    id.toList.all fun c => c.toNat > 0x1F && c.toNat ≠ 0x7F

/-- Validated portable region descriptor. -/
structure RegionDescriptor where
  id : String
  regionClass : RegionClass
  geometry : Geometry
  deriving BEq, DecidableEq, Repr

namespace RegionDescriptor

/-- Builds a validated `RegionDescriptor`. -/
def new (id : String) (regionClass : RegionClass) (logicalLength : UInt64) :
    Except RamExecError RegionDescriptor := do
  if !validateRegionId id then
    throw .invalidRegionId
  let geometry ← Geometry.new logicalLength
  return { id, regionClass, geometry }

/-- Canonical descriptor encoding:
`u32be(id.len) || id || u8(class) || u8(mask) || u64be(length)`. -/
def encode (r : RegionDescriptor) : ByteArray :=
  let idBytes := r.id.toUTF8
  u32BE idBytes.size.toUInt32
    ++ idBytes
    ++ ByteArray.mk #[r.regionClass.code, r.regionClass.coverageMask]
    ++ u64BE r.geometry.logicalLength

end RegionDescriptor

/-- Complete canonical RAM inventory sorted by unsigned UTF-8 `id` bytes. -/
structure Topology where
  regions : List RegionDescriptor
  digest : TopologyDigest
  totalLength : UInt64
  deriving BEq, DecidableEq, Repr

namespace Topology

/-- Computes `TopologyDigest` over an already-sorted region list. -/
def computeDigest (regions : List RegionDescriptor) : TopologyDigest :=
  let header :=
    ramTag "topology"
      ++ u32BE LOGICAL_PAGE_SIZE
      ++ u32BE regions.length.toUInt32
  let preimage := regions.foldl (fun acc r => acc ++ r.encode) header
  ⟨blake3Hash preimage⟩

private def checkSortedUniqueAndTotal
    (prev : Option String) (total : Nat) :
    List RegionDescriptor → Except RamExecError UInt64
  | [] => .ok (UInt64.ofNat total)
  | r :: rest =>
    if prev = some r.id then
      .error .invalidOrder
    else
      let nextTotal := total + r.geometry.logicalLength.toNat
      if nextTotal ≥ 2 ^ 64 then
        .error .overflow
      else
        checkSortedUniqueAndTotal (some r.id) nextTotal rest

/-- Builds a canonical `Topology` from an arbitrary list of descriptors,
sorting by unsigned UTF-8 identifier bytes and rejecting duplicates or overflow. -/
def new (regions : List RegionDescriptor) : Except RamExecError Topology := do
  if regions.length > MAX_TOPOLOGY_REGIONS then
    throw .resourceLimit
  let sorted := regions.mergeSort fun a b => cmpBytes a.id.toUTF8 b.id.toUTF8 != .gt
  let totalLength ← checkSortedUniqueAndTotal none 0 sorted
  return { regions := sorted, digest := computeDigest sorted, totalLength }

end Topology

/-- Computes the exact scoped `RamRootDigest` matching `RootRecord::new` in
`crates/crucible/crucible-ram/src/codec.rs`. -/
def computeRamRootDigest
    (topology : Topology)
    (scope : Scope)
    (roots : List RegionTreeDigest) : Except RamExecError RamRootDigest := do
  let selected := topology.regions.filter fun r => scope.includes r.regionClass
  if roots.length != selected.length then
    throw .invalidLength
  let scopeBytes := scope.asStr.toUTF8
  let header :=
    ramTag "root"
      ++ u32BE LOGICAL_ENCODING_EDITION
      ++ u32BE LOGICAL_PAGE_SIZE
      ++ u32BE scopeBytes.size.toUInt32
      ++ scopeBytes
      ++ topology.digest.digest.bytes
      ++ u32BE roots.length.toUInt32
  let preimage := (selected.zip roots).foldl
    (fun acc (r, rt) => acc ++ r.encode ++ rt.digest.bytes)
    header
  return ⟨blake3Hash preimage⟩

/-! ## Structural theorems -/

/-- Every successful `PageDigest.hash` produces a 32-byte digest. -/
theorem pageDigest_size (bytes : ByteArray) (d : PageDigest)
    (h : PageDigest.hash bytes = .ok d) : d.digest.bytes.size = 32 := by
  unfold PageDigest.hash at h
  split at h
  · cases h
  · cases h
    exact hash_size _

/-- `leafDigest` always produces a 32-byte digest. -/
theorem leafDigest_size (page : PageDigest) : (leafDigest page).digest.bytes.size = 32 :=
  hash_size _

/-- `emptyLeafDigest` always has length 32 bytes. -/
theorem emptyLeafDigest_size : emptyLeafDigest.digest.bytes.size = 32 :=
  hash_size _

/-- Every successful `innerDigest` produces a 32-byte digest. -/
theorem innerDigest_size (height : UInt32) (left right out : NodeDigest)
    (h : innerDigest height left right = .ok out) : out.digest.bytes.size = 32 := by
  unfold innerDigest at h
  split at h
  · cases h
  · cases h
    exact hash_size _

/-- `regionTreeDigest` always produces a 32-byte digest. -/
theorem regionTreeDigest_size (g : Geometry) (root : NodeDigest) :
    (regionTreeDigest g root).digest.bytes.size = 32 :=
  hash_size _

/-- `Topology.computeDigest` always produces a 32-byte digest. -/
theorem topologyDigest_size (regions : List RegionDescriptor) :
    (Topology.computeDigest regions).digest.bytes.size = 32 :=
  hash_size _

/-- Every successful `computeRamRootDigest` produces a 32-byte digest. -/
theorem ramRootDigest_size (top : Topology) (scope : Scope)
    (roots : List RegionTreeDigest) (out : RamRootDigest)
    (h : computeRamRootDigest top scope roots = .ok out) :
    out.digest.bytes.size = 32 := by
  unfold computeRamRootDigest at h
  simp only [bind, Except.bind] at h
  split at h
  · cases h
  · cases h
    exact hash_size _

/-- `PageDigest.hash` rejects empty pages (`0` bytes). -/
theorem pageDigest_rejects_empty :
    PageDigest.hash ByteArray.empty = .error .invalidLength := rfl

/-- `PageDigest.hash` rejects pages larger than 4096 bytes. -/
theorem pageDigest_rejects_oversized (bytes : ByteArray) (h : bytes.size > 4096) :
    PageDigest.hash bytes = .error .invalidLength := by
  unfold PageDigest.hash LOGICAL_PAGE_SIZE
  simp [h]

/-- `innerDigest` rejects height `0`. -/
theorem innerDigest_rejects_zero (left right : NodeDigest) :
    innerDigest 0 left right = .error .outOfRange := rfl

/-- `innerDigest` rejects heights above `52`. -/
theorem innerDigest_rejects_above_52 (height : UInt32) (left right : NodeDigest)
    (h : height > 52) :
    innerDigest height left right = .error .outOfRange := by
  unfold innerDigest MAX_TREE_HEIGHT
  simp [h]

/-- `Geometry.new` rejects zero logical length. -/
theorem geometry_rejects_zero : Geometry.new 0 = .error .invalidLength := rfl

/-- Zeroed region trees are deterministic in their logical length. -/
theorem empty_region_deterministic (len₁ len₂ : UInt64) (h : len₁ = len₂) :
    RegionTree.zeroed len₁ = RegionTree.zeroed len₂ := by
  subst h; rfl

end Crucible.Ram.MerkleExec
