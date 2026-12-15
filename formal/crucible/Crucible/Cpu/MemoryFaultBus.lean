import Crucible.Core.Machine
import Crucible.Crypto.Sha256
import Crucible.Ram.MerkleExec

/-!
# Fault-aware 4 KiB page-granular guest RAM and atomic memory-mutation bus

Apache-2.0 formal model of Crucible's guest memory fault bus and atomic
memory-mutation engine, corresponding to:

* `crates/crucible/crucible-engine/src/model/fault_signal/node_effect.rs`
  (`MemoryMutation`, `MemoryAccessTransform`, `MemoryEccEvent`,
   `MemoryRegionState`, `MemoryService`)
* `Crucible.Protocol.NodeFaultCodec` (`CRUCMEM1`, `CRUMBAT1`, `CRUCMER1`, `CRUMBAV1`)
* `Crucible.Ram.MerkleExec` (`LOGICAL_PAGE_SIZE = 4096`, `PageDigest.hash`, `RegionTree`)
* `Crucible.Crypto.Sha256` (batch `beforeSha256` / `afterSha256` digests)

This module contains **zero** GPL QEMU code or private QEMU layouts; it models
only the host-side Apache-2.0 memory fault semantics and canonical commitment
projections across the process boundary.

## Scope

1. **Sparse 4 KiB page-granular guest RAM (`PagedGuestRam`)**:
   canonical 4096-byte pages (`PAGE_BYTES = 4096`), zero-page fallback,
   `readPage`, `writePage`, `readBytes`, `writeBytes`, `dirtyPages`,
   pure byte transforms (`applyBitFlip`, `applyReplace`, `applyStuck`), and
   direct BLAKE3 Merkle projection `toMerklePageDigests` calling
   `Crucible.Ram.MerkleExec.PageDigest.hash`.
2. **Atomic `memory.mutation` batch engine (`AllOrNothing`)**:
   `MemoryActionSpec`, full pre-commit validation (`writable`, mask/value
   lengths, bounds), exact `beforeSha256` and `afterSha256` via
   `Crucible.Crypto.Sha256`, touched 4 KiB dirty-page tracking, and
   translation-block invalidation (`required` for GPA and executable GVA).
3. **Fault-aware memory access bus**:
   closed 6-phase `MemoryAccessPhase`, `MemoryAccessMutation` with strict
   access-class compatibility, stateful `MemoryRegionStateKind` (`failed`,
   `retention`, deterministic `rowhammer` with `rowAccessCounts` and victim-row
   bit-flips), `MemoryServiceConfig` with ticket ledger, and `MemoryEccRecord`.
4. **6-part `StepMachine`** with `Rules` (weakened flag
   `allowPartialBatchCommit : Bool := false`), `Inv`, `Inv.reach`, safety and
   reachability theorems, and the weakened counterexample
   `partialBatchCommit_corrupts_atomicity`.

## Theorems

* `Inv.reach`: every reachable strict state satisfies the inductive invariant.
* `allOrNothing_rollback_preserves_ram`: failed strict batch leaves guest RAM
  untouched across `applyMutationBatch`, `StepMachine.attempt`, and `apply`.
* `untargeted_page_unchanged`: writing page `p₁` never alters `readPage` on
  `p₂ ≠ p₁` (with `untargeted_page_unchanged_writeBytes` for byte ranges).
* `dirty_pages_cover_mutated`: every 4 KiB page touched by a committed batch
  is recorded in both the batch outcome and `ram.dirtyPages`.
* `merkle_digest_deterministic`: equal `PagedGuestRam` states yield identical
  `toMerklePageDigests` (and `merkle_digest_extensional` for page-equivalent RAM).
* `access_class_compatibility_enforced`: write-only mutations (`lostWrite`,
  `tornWrite`) are always rejected on read phases (`fetch`, `cpuLoad`,
  `dmaRead`, `pageTableWalk`).
* `can_reach_mutated_and_merkle_updated`: reachable witness committing a valid
  atomic batch and synchronizing Merkle digests.
* `partialBatchCommit_corrupts_atomicity`: weakened counterexample proving that
  setting `allowPartialBatchCommit = true` lets a 2-action batch whose 2nd
  action targets read-only memory corrupt RAM from action 1 and violate `Inv`.
-/

namespace Crucible.Cpu.MemoryFaultBus

open Crucible
open Crucible.Crypto.Sha256 (Sha256Digest)
open Crucible.Ram.MerkleExec (PageDigest RamExecError RegionTree)

/-! ## Section 1: Byte helpers, pure transforms, and sparse 4 KiB `PagedGuestRam` -/

/-- Canonical guest RAM page size in bytes (4 KiB), matching `MerkleExec.LOGICAL_PAGE_SIZE`. -/
def PAGE_BYTES : Nat := 4096

/-- `PAGE_BYTES` agrees identically with `Crucible.Ram.MerkleExec.LOGICAL_PAGE_SIZE`. -/
theorem page_bytes_eq_merkle :
    PAGE_BYTES = Crucible.Ram.MerkleExec.LOGICAL_PAGE_SIZE.toNat := rfl

/-- Total byte lookup returning `0` when `i` is out of bounds. -/
def byteAtOrZero (bs : ByteArray) (i : Nat) : UInt8 :=
  if h : i < bs.size then bs[i] else 0

/-- Constructs a `ByteArray` of exact length `n` from a byte generator `f`. -/
def mkBytes (n : Nat) (f : Nat → UInt8) : ByteArray :=
  ByteArray.mk (Array.ofFn (n := n) (fun i => f i.val))

/-- `mkBytes n f` always has exact length `n`. -/
theorem mkBytes_size (n : Nat) (f : Nat → UInt8) : (mkBytes n f).size = n := by
  simp [mkBytes, ByteArray.size]

/-- Indexing inside bounds into `mkBytes n f` yields `f i`. -/
theorem byteAtOrZero_mkBytes {n i : Nat} {f : Nat → UInt8} (hi : i < n) :
    byteAtOrZero (mkBytes n f) i = f i := by
  have hsz : i < (mkBytes n f).size := by rw [mkBytes_size]; exact hi
  simp only [byteAtOrZero, hsz, ↓reduceDIte]
  change (Array.ofFn (n := n) (fun j => f j.val))[i]'(by simpa using hi) = f i
  simp

/-- Returns `true` iff `bs` contains at least one nonzero byte. -/
def hasNonzeroByte (bs : ByteArray) : Bool :=
  (List.range bs.size).any fun i => byteAtOrZero bs i != 0

/-- Canonical 4096-byte all-zero page used as the fallback for unallocated sparse pages. -/
def zeroPage : ByteArray :=
  ByteArray.mk (Array.replicate PAGE_BYTES 0)

/-- `zeroPage` has exact length `PAGE_BYTES` (4096). -/
theorem zeroPage_size : zeroPage.size = PAGE_BYTES := by
  simp [zeroPage, ByteArray.size]

/-- Reading any index from `zeroPage` returns `0`. -/
theorem byteAtOrZero_zeroPage (i : Nat) : byteAtOrZero zeroPage i = 0 := by
  unfold byteAtOrZero
  split
  · rename_i h
    have hi : i < PAGE_BYTES := by simpa [zeroPage_size] using h
    change (Array.replicate PAGE_BYTES (0 : UInt8))[i]'(by simpa using hi) = 0
    simp
  · rfl

/-- Normalizes any `ByteArray` into an exact 4096-byte page image (zero-padded or truncated). -/
def normalizePage (bs : ByteArray) : ByteArray :=
  mkBytes PAGE_BYTES (byteAtOrZero bs)

/-- Every normalized page has exact length `PAGE_BYTES`. -/
theorem normalizePage_size (bs : ByteArray) : (normalizePage bs).size = PAGE_BYTES :=
  mkBytes_size PAGE_BYTES (byteAtOrZero bs)

/-- Indexing inside `PAGE_BYTES` into `normalizePage bs` agrees with `byteAtOrZero bs`. -/
theorem byteAtOrZero_normalizePage {bs : ByteArray} {i : Nat} (hi : i < PAGE_BYTES) :
    byteAtOrZero (normalizePage bs) i = byteAtOrZero bs i :=
  byteAtOrZero_mkBytes hi

/-- Pure byte-level XOR bit-flip transform; cycles `mask` across `orig` when nonempty. -/
def applyBitFlip (orig mask : ByteArray) : ByteArray :=
  if mask.size == 0 then
    orig
  else
    mkBytes orig.size fun i =>
      byteAtOrZero orig i ^^^ byteAtOrZero mask (i % mask.size)

/-- Pure masked replacement transform: bits set in `mask` take `vals`, unmasked bits keep `orig`. -/
def applyReplace (orig mask vals : ByteArray) : ByteArray :=
  if mask.size == 0 || vals.size == 0 then
    orig
  else
    mkBytes orig.size fun i =>
      let o := byteAtOrZero orig i
      let m := byteAtOrZero mask (i % mask.size)
      let v := byteAtOrZero vals (i % vals.size)
      (o &&& (~~~m)) ||| (v &&& m)

/-- Pure stuck-at transform: forces every bit selected by `mask` to the corresponding bit of `val`. -/
def applyStuck (orig mask val : ByteArray) : ByteArray :=
  if mask.size == 0 || val.size == 0 then
    orig
  else
    mkBytes orig.size fun i =>
      let o := byteAtOrZero orig i
      let m := byteAtOrZero mask (i % mask.size)
      let v := byteAtOrZero val (i % val.size)
      (o &&& (~~~m)) ||| (v &&& m)

/-- `applyBitFlip` preserves byte length. -/
theorem applyBitFlip_size (orig mask : ByteArray) : (applyBitFlip orig mask).size = orig.size := by
  unfold applyBitFlip
  split
  · rfl
  · exact mkBytes_size _ _

/-- `applyReplace` preserves byte length. -/
theorem applyReplace_size (orig mask vals : ByteArray) :
    (applyReplace orig mask vals).size = orig.size := by
  unfold applyReplace
  split
  · rfl
  · exact mkBytes_size _ _

/-- `applyStuck` preserves byte length. -/
theorem applyStuck_size (orig mask val : ByteArray) :
    (applyStuck orig mask val).size = orig.size := by
  unfold applyStuck
  split
  · rfl
  · exact mkBytes_size _ _

/-! ### Association-list and unique-set helpers -/

/-- Looks up the first entry matching key `k` in an association list. -/
def assocLookup {α β : Type} [BEq α] (k : α) : List (α × β) → Option β
  | [] => none
  | (k', v) :: rest => if k == k' then some v else assocLookup k rest

/-- Updates key `k` to `v` in place if present, or appends `(k, v)` if absent. -/
def assocSet {α β : Type} [BEq α] (k : α) (v : β) : List (α × β) → List (α × β)
  | [] => [(k, v)]
  | (k', v') :: rest => if k == k' then (k, v) :: rest else (k', v') :: assocSet k v rest

/-- Inserts `x` into `xs` only if it is not already present. -/
def insertUnique {α : Type} [BEq α] (x : α) : List α → List α
  | [] => [x]
  | y :: rest => if x == y then y :: rest else y :: insertUnique x rest

theorem assocLookup_assocSet_same {β : Type} (k : Nat) (v : β) (m : List (Nat × β)) :
    assocLookup k (assocSet k v m) = some v := by
  induction m with
  | nil => simp [assocSet, assocLookup]
  | cons hd tl ih =>
    rcases hd with ⟨k', v'⟩
    simp only [assocSet]
    by_cases h : (k == k') = true
    · simp [h, assocLookup]
    · simp [h, assocLookup, ih]

theorem assocLookup_assocSet_ne {β : Type} {k₁ k₂ : Nat} (hne : k₂ ≠ k₁) (v : β)
    (m : List (Nat × β)) :
    assocLookup k₂ (assocSet k₁ v m) = assocLookup k₂ m := by
  induction m with
  | nil =>
    have hbeq : (k₂ == k₁) = false := beq_false_of_ne hne
    simp [assocSet, assocLookup, hbeq]
  | cons hd tl ih =>
    rcases hd with ⟨k', v'⟩
    simp only [assocSet]
    by_cases h1 : (k₁ == k') = true
    · have hk1 : k₁ = k' := eq_of_beq h1
      subst hk1
      have h2 : (k₂ == k₁) = false := beq_false_of_ne hne
      simp [assocLookup, h2]
    · simp only [h1, Bool.false_eq_true, ↓reduceIte, assocLookup]
      by_cases h2 : (k₂ == k') = true
      · simp [h2]
      · simp [h2, ih]

theorem mem_assocSet_cases {β : Type} {k : Nat} {v : β} {m : List (Nat × β)}
    {entry : Nat × β} (h : entry ∈ assocSet k v m) :
    entry = (k, v) ∨ entry ∈ m := by
  induction m with
  | nil =>
    simp only [assocSet, List.mem_singleton] at h
    exact .inl h
  | cons hd tl ih =>
    rcases hd with ⟨k', v'⟩
    simp only [assocSet] at h
    by_cases hk : (k == k') = true
    · simp only [hk, ↓reduceIte, List.mem_cons] at h
      rcases h with rfl | htl
      · exact .inl rfl
      · exact .inr (List.mem_cons_of_mem _ htl)
    · simp only [hk, Bool.false_eq_true, ↓reduceIte, List.mem_cons] at h
      rcases h with rfl | htl
      · exact .inr (List.mem_cons_self ..)
      · rcases ih htl with rfl | hm
        · exact .inl rfl
        · exact .inr (List.mem_cons_of_mem _ hm)

theorem mem_insertUnique_self (x : Nat) (xs : List Nat) : x ∈ insertUnique x xs := by
  induction xs with
  | nil => simp [insertUnique]
  | cons y tl ih =>
    simp only [insertUnique]
    by_cases h : (x == y) = true
    · have hxy : x = y := eq_of_beq h
      subst hxy
      simp
    · simp [h, ih]

theorem mem_insertUnique_of_mem {x y : Nat} {xs : List Nat} (h : y ∈ xs) :
    y ∈ insertUnique x xs := by
  induction xs with
  | nil => cases h
  | cons z tl ih =>
    simp only [insertUnique]
    by_cases hxz : (x == z) = true
    · simpa [hxz] using h
    · simp only [hxz, Bool.false_eq_true, ↓reduceIte, List.mem_cons]
      simp only [List.mem_cons] at h
      rcases h with rfl | htl
      · exact .inl rfl
      · exact .inr (ih htl)

/-! ### Sparse 4 KiB `PagedGuestRam` -/

/-- Sparse 4 KiB page-granular guest RAM with canonical zero-page fallback and dirty tracking. -/
structure PagedGuestRam where
  /-- Total logical 4 KiB pages (`sizeBytes = totalPages * PAGE_BYTES`). -/
  totalPages : Nat
  /-- Sparse backing map from 4 KiB page index to normalized 4096-byte page image. -/
  pages : List (Nat × ByteArray) := []
  /-- Deduplicated list of 4 KiB page indices written since initialization. -/
  dirtyPages : List Nat := []
  deriving BEq, DecidableEq

namespace PagedGuestRam

/-- Constructs an empty sparse guest RAM with `totalPages` zero-initialized 4 KiB pages. -/
def init (totalPages : Nat) : PagedGuestRam where
  totalPages := totalPages
  pages := []
  dirtyPages := []

/-- Total addressable guest RAM size in bytes (`totalPages * 4096`). -/
def sizeBytes (ram : PagedGuestRam) : Nat :=
  ram.totalPages * PAGE_BYTES

/-- Reads one canonical 4096-byte page, falling back to `zeroPage` when unallocated. -/
def readPage (ram : PagedGuestRam) (pageIdx : Nat) : ByteArray :=
  match assocLookup pageIdx ram.pages with
  | some page => normalizePage page
  | none => zeroPage

/-- `readPage` always returns an exact 4096-byte page. -/
theorem readPage_size (ram : PagedGuestRam) (pageIdx : Nat) :
    (ram.readPage pageIdx).size = PAGE_BYTES := by
  unfold readPage
  cases assocLookup pageIdx ram.pages with
  | none => exact zeroPage_size
  | some p => exact normalizePage_size p

/-- Writes one canonical 4096-byte page and marks `pageIdx` dirty. -/
def writePage (ram : PagedGuestRam) (pageIdx : Nat) (data : ByteArray) : PagedGuestRam :=
  { ram with
    pages := assocSet pageIdx (normalizePage data) ram.pages
    dirtyPages := insertUnique pageIdx ram.dirtyPages }

/-- Reads a single byte at guest physical byte address `addr`. -/
def readByte (ram : PagedGuestRam) (addr : Nat) : UInt8 :=
  byteAtOrZero (ram.readPage (addr / PAGE_BYTES)) (addr % PAGE_BYTES)

/-- Reads `len` contiguous bytes starting at guest physical byte address `addr`. -/
def readBytes (ram : PagedGuestRam) (addr len : Nat) : ByteArray :=
  mkBytes len fun i => ram.readByte (addr + i)

/-- `readBytes` always returns a `ByteArray` of exact length `len`. -/
theorem readBytes_size (ram : PagedGuestRam) (addr len : Nat) :
    (ram.readBytes addr len).size = len :=
  mkBytes_size len _

/-- Computes the exact ordered list of 4 KiB page indices touched by `[addr, addr + len)`. -/
def touchedPages (addr len : Nat) : List Nat :=
  if len == 0 then
    []
  else
    let firstPage := addr / PAGE_BYTES
    let lastPage := (addr + len - 1) / PAGE_BYTES
    (List.range (lastPage - firstPage + 1)).map (fun d => firstPage + d)

/-- Overlays `[addr, addr + data.size)` onto page `pageIdx` whose prior image is `origPage`. -/
def overlayPage (origPage : ByteArray) (pageIdx addr : Nat) (data : ByteArray) : ByteArray :=
  let pageBase := pageIdx * PAGE_BYTES
  mkBytes PAGE_BYTES fun off =>
    let phys := pageBase + off
    if addr ≤ phys && phys < addr + data.size then
      byteAtOrZero data (phys - addr)
    else
      byteAtOrZero origPage off

/-- Writes `data` starting at guest physical byte address `addr`, updating each touched
4 KiB page and marking every touched page dirty. -/
def writeBytes (ram : PagedGuestRam) (addr : Nat) (data : ByteArray) : PagedGuestRam :=
  (touchedPages addr data.size).foldl
    (fun acc p => acc.writePage p (overlayPage (acc.readPage p) p addr data))
    ram

/-- Computes the canonical BLAKE3 `PageDigest` of one 4 KiB guest RAM page via
`Crucible.Ram.MerkleExec.PageDigest.hash`. -/
def pageDigest (ram : PagedGuestRam) (pageIdx : Nat) : Except RamExecError PageDigest :=
  Crucible.Ram.MerkleExec.PageDigest.hash (ram.readPage pageIdx)

/-- Projects every logical 4 KiB page `[0 .. ram.totalPages - 1]` to its canonical
`Crucible.Ram.MerkleExec.PageDigest`. -/
def toMerklePageDigests (ram : PagedGuestRam) : List (Except RamExecError PageDigest) :=
  (List.range ram.totalPages).map ram.pageDigest

/-- Collects all `PageDigest`s into a checked `Crucible.Ram.MerkleExec.RegionTree`. -/
def toMerkleRegionTree (ram : PagedGuestRam) : Except RamExecError RegionTree := do
  let mut arr : Array PageDigest := Array.mkEmpty ram.totalPages
  for p in List.range ram.totalPages do
    let d ← ram.pageDigest p
    arr := arr.push d
  RegionTree.fromPageDigests (UInt64.ofNat ram.sizeBytes) arr

/-- Every page in `PagedGuestRam` hashes cleanly to a 32-byte `PageDigest`. -/
theorem pageDigest_isOk (ram : PagedGuestRam) (pageIdx : Nat) :
    ∃ d, ram.pageDigest pageIdx = .ok d ∧ d.digest.bytes.size = 32 := by
  unfold pageDigest Crucible.Ram.MerkleExec.PageDigest.hash
  have hsz : (ram.readPage pageIdx).size = 4096 := ram.readPage_size pageIdx
  have hcond : ((ram.readPage pageIdx).size = 0 ||
      (ram.readPage pageIdx).size > Crucible.Ram.MerkleExec.LOGICAL_PAGE_SIZE.toNat) = false := by
    simp [hsz, Crucible.Ram.MerkleExec.LOGICAL_PAGE_SIZE]
  simp only [hcond, Bool.false_eq_true, ↓reduceIte]
  exact ⟨_, rfl, Crucible.Crypto.Blake3.hash_size _⟩

/-- `toMerklePageDigests` produces exactly `ram.totalPages` entries. -/
theorem toMerklePageDigests_length (ram : PagedGuestRam) :
    ram.toMerklePageDigests.length = ram.totalPages := by
  simp [toMerklePageDigests]

end PagedGuestRam

/-! ### Structural lemmas for `PagedGuestRam` -/

/-- Writing page `p₁` preserves `totalPages`. -/
theorem writePage_totalPages (ram : PagedGuestRam) (p : Nat) (data : ByteArray) :
    (ram.writePage p data).totalPages = ram.totalPages := rfl

/-- Reading the page just written returns the normalized page bytes. -/
theorem readPage_writePage_same (ram : PagedGuestRam) (p : Nat) (data : ByteArray) :
    (ram.writePage p data).readPage p = normalizePage (normalizePage data) := by
  simp [PagedGuestRam.readPage, PagedGuestRam.writePage, assocLookup_assocSet_same]

/-- Reading a byte from the page just written returns the written byte at `off < PAGE_BYTES`. -/
theorem readByte_writePage_same (ram : PagedGuestRam) (p : Nat) (data : ByteArray)
    {off : Nat} (hoff : off < PAGE_BYTES) :
    (ram.writePage p data).readByte (p * PAGE_BYTES + off) = byteAtOrZero data off := by
  have hdiv : (p * PAGE_BYTES + off) / PAGE_BYTES = p := by
    rw [Nat.mul_comm, Nat.mul_add_div (by decide : 0 < PAGE_BYTES), Nat.div_eq_of_lt hoff,
      Nat.add_zero]
  have hmod : (p * PAGE_BYTES + off) % PAGE_BYTES = off := by
    rw [Nat.mul_comm, Nat.mul_add_mod, Nat.mod_eq_of_lt hoff]
  simp only [PagedGuestRam.readByte, hdiv, hmod, readPage_writePage_same]
  rw [byteAtOrZero_normalizePage hoff, byteAtOrZero_normalizePage hoff]

/-- Writing page `p₁` never alters `readPage` on any other page `p₂ ≠ p₁`. -/
theorem untargeted_page_unchanged (ram : PagedGuestRam) {p₁ p₂ : Nat} (hne : p₂ ≠ p₁)
    (data : ByteArray) :
    (ram.writePage p₁ data).readPage p₂ = ram.readPage p₂ := by
  simp [PagedGuestRam.readPage, PagedGuestRam.writePage, assocLookup_assocSet_ne hne]

/-- Writing page `p` records `p` in `dirtyPages`. -/
theorem dirty_mem_writePage_self (ram : PagedGuestRam) (p : Nat) (data : ByteArray) :
    p ∈ (ram.writePage p data).dirtyPages :=
  mem_insertUnique_self p ram.dirtyPages

/-- Writing any page preserves every previously recorded dirty page. -/
theorem dirty_mem_writePage_of_mem (ram : PagedGuestRam) {p q : Nat} (data : ByteArray)
    (hq : q ∈ ram.dirtyPages) :
    q ∈ (ram.writePage p data).dirtyPages :=
  mem_insertUnique_of_mem hq

private theorem foldl_writePage_totalPages (ps : List Nat) (ram : PagedGuestRam)
    (addr : Nat) (data : ByteArray) :
    (ps.foldl (fun acc p => acc.writePage p (PagedGuestRam.overlayPage (acc.readPage p) p addr data))
      ram).totalPages = ram.totalPages := by
  induction ps generalizing ram with
  | nil => rfl
  | cons p rest ih => exact ih _

/-- `writeBytes` preserves `totalPages`. -/
theorem writeBytes_totalPages (ram : PagedGuestRam) (addr : Nat) (data : ByteArray) :
    (ram.writeBytes addr data).totalPages = ram.totalPages :=
  foldl_writePage_totalPages _ ram addr data

/-- `writeBytes` preserves `sizeBytes`. -/
theorem writeBytes_sizeBytes (ram : PagedGuestRam) (addr : Nat) (data : ByteArray) :
    (ram.writeBytes addr data).sizeBytes = ram.sizeBytes := by
  simp [PagedGuestRam.sizeBytes, writeBytes_totalPages]

private theorem foldl_writePage_readPage_not_mem (ps : List Nat) (ram : PagedGuestRam)
    (addr : Nat) (data : ByteArray) {p₂ : Nat} (hnt : p₂ ∉ ps) :
    (ps.foldl (fun acc p => acc.writePage p (PagedGuestRam.overlayPage (acc.readPage p) p addr data))
      ram).readPage p₂ = ram.readPage p₂ := by
  induction ps generalizing ram with
  | nil => rfl
  | cons p rest ih =>
    simp only [List.mem_cons, not_or] at hnt
    rw [List.foldl_cons, ih _ hnt.2, untargeted_page_unchanged ram hnt.1]

/-- Writing a byte range `[addr, addr + data.size)` never alters `readPage` on any
page `p₂ ∉ PagedGuestRam.touchedPages addr data.size`. -/
theorem untargeted_page_unchanged_writeBytes (ram : PagedGuestRam) (addr : Nat) (data : ByteArray)
    {p₂ : Nat} (hnt : p₂ ∉ PagedGuestRam.touchedPages addr data.size) :
    (ram.writeBytes addr data).readPage p₂ = ram.readPage p₂ :=
  foldl_writePage_readPage_not_mem _ ram addr data hnt

private theorem foldl_writePage_dirty_of_mem (ps : List Nat) (ram : PagedGuestRam)
    (addr : Nat) (data : ByteArray) {q : Nat} (hq : q ∈ ram.dirtyPages) :
    q ∈ (ps.foldl
      (fun acc p => acc.writePage p (PagedGuestRam.overlayPage (acc.readPage p) p addr data))
      ram).dirtyPages := by
  induction ps generalizing ram with
  | nil => exact hq
  | cons p rest ih =>
    exact ih _ (dirty_mem_writePage_of_mem ram _ hq)

private theorem foldl_writePage_dirty_touched (ps : List Nat) (ram : PagedGuestRam)
    (addr : Nat) (data : ByteArray) {p : Nat} (hp : p ∈ ps) :
    p ∈ (ps.foldl
      (fun acc q => acc.writePage q (PagedGuestRam.overlayPage (acc.readPage q) q addr data))
      ram).dirtyPages := by
  induction ps generalizing ram with
  | nil => cases hp
  | cons q rest ih =>
    simp only [List.mem_cons] at hp
    rcases hp with rfl | hrest
    · exact foldl_writePage_dirty_of_mem rest _ addr data (dirty_mem_writePage_self ram _ _)
    · exact ih _ hrest

/-- `writeBytes` preserves all previously recorded dirty pages. -/
theorem dirty_mem_writeBytes_of_mem (ram : PagedGuestRam) (addr : Nat) (data : ByteArray)
    {q : Nat} (hq : q ∈ ram.dirtyPages) :
    q ∈ (ram.writeBytes addr data).dirtyPages :=
  foldl_writePage_dirty_of_mem _ ram addr data hq

/-- Every page touched by `writeBytes` is recorded in `dirtyPages`. -/
theorem dirty_mem_writeBytes_touched (ram : PagedGuestRam) (addr : Nat) (data : ByteArray)
    {p : Nat} (hp : p ∈ PagedGuestRam.touchedPages addr data.size) :
    p ∈ (ram.writeBytes addr data).dirtyPages :=
  foldl_writePage_dirty_touched _ ram addr data hp

private theorem foldl_writePage_pagesCanonical (ps : List Nat) (ram : PagedGuestRam)
    (addr : Nat) (data : ByteArray)
    (hcan : ∀ e ∈ ram.pages, e.2.size = PAGE_BYTES) :
    ∀ e ∈ (ps.foldl
      (fun acc p => acc.writePage p (PagedGuestRam.overlayPage (acc.readPage p) p addr data))
      ram).pages, e.2.size = PAGE_BYTES := by
  induction ps generalizing ram with
  | nil => exact hcan
  | cons p rest ih =>
    apply ih
    intro e he
    rcases mem_assocSet_cases he with rfl | hold
    · exact normalizePage_size _
    · exact hcan e hold

/-- `writeBytes` preserves the canonical 4096-byte page size invariant. -/
theorem writeBytes_pagesCanonical (ram : PagedGuestRam) (addr : Nat) (data : ByteArray)
    (hcan : ∀ e ∈ ram.pages, e.2.size = PAGE_BYTES) :
    ∀ e ∈ (ram.writeBytes addr data).pages, e.2.size = PAGE_BYTES :=
  foldl_writePage_pagesCanonical _ ram addr data hcan

private theorem foldl_writePage_backedPagesDirty (ps : List Nat) (ram : PagedGuestRam)
    (addr : Nat) (data : ByteArray)
    (hbd : ∀ e ∈ ram.pages, e.1 ∈ ram.dirtyPages) :
    ∀ e ∈ (ps.foldl
      (fun acc p => acc.writePage p (PagedGuestRam.overlayPage (acc.readPage p) p addr data))
      ram).pages,
      e.1 ∈ (ps.foldl
        (fun acc p => acc.writePage p (PagedGuestRam.overlayPage (acc.readPage p) p addr data))
        ram).dirtyPages := by
  induction ps generalizing ram with
  | nil => exact hbd
  | cons p rest ih =>
    apply ih
    intro e he
    rcases mem_assocSet_cases he with rfl | hold
    · exact dirty_mem_writePage_self ram p _
    · exact dirty_mem_writePage_of_mem ram _ (hbd e hold)

/-- `writeBytes` preserves the invariant that every sparse-backed page is marked dirty. -/
theorem writeBytes_backedPagesDirty (ram : PagedGuestRam) (addr : Nat) (data : ByteArray)
    (hbd : ∀ e ∈ ram.pages, e.1 ∈ ram.dirtyPages) :
    ∀ e ∈ (ram.writeBytes addr data).pages, e.1 ∈ (ram.writeBytes addr data).dirtyPages :=
  foldl_writePage_backedPagesDirty _ ram addr data hbd

/-- Equal `PagedGuestRam` values always yield identical `toMerklePageDigests`. -/
theorem merkle_digest_deterministic (r₁ r₂ : PagedGuestRam) (h : r₁ = r₂) :
    r₁.toMerklePageDigests = r₂.toMerklePageDigests := by
  subst h
  rfl

/-- Any two `PagedGuestRam` states with the same page count and identical logical page images
yield identical `toMerklePageDigests`, regardless of sparse list ordering or dirty metadata. -/
theorem merkle_digest_extensional (r₁ r₂ : PagedGuestRam)
    (htot : r₁.totalPages = r₂.totalPages)
    (hpages : ∀ p, p < r₁.totalPages → r₁.readPage p = r₂.readPage p) :
    r₁.toMerklePageDigests = r₂.toMerklePageDigests := by
  unfold PagedGuestRam.toMerklePageDigests
  rw [htot]
  apply List.map_congr_left
  intro p hp
  have hlt : p < r₁.totalPages := by
    rw [htot]
    exact List.mem_range.mp hp
  unfold PagedGuestRam.pageDigest
  rw [hpages p hlt]

/-! ## Section 2: Atomic `memory.mutation` Batch Engine (`AllOrNothing`) -/

/-- Maximum actions allowed in one `CRUMBAT1` atomic memory-mutation batch. -/
def MAX_BATCH_ACTIONS : Nat := 64

/-- Byte transform kind for one `memory.mutation` action (`CRUCMEM1`). -/
inductive MemoryMutationTransform where
  /-- XORs the target byte range with `mask`. -/
  | bitFlip (mask : ByteArray)
  /-- Replaces masked bits in the target byte range with `values`. -/
  | replace (mask values : ByteArray)
  deriving BEq, DecidableEq

/-- Specification of one action inside an atomic `memory.mutation` batch. -/
structure MemoryActionSpec where
  /-- Resolved guest address (GPA when `isGva = false`, GVA when `isGva = true`). -/
  address : Nat
  /-- Positive byte length of the mutated range. -/
  length : Nat
  /-- `true` for guest virtual address translation, `false` for guest physical address. -/
  isGva : Bool := false
  /-- `true` when the target mapping carries execute permission. -/
  isExecutable : Bool := false
  /-- Pure byte-level transform applied to the range. -/
  transform : MemoryMutationTransform
  /-- `true` iff the target region/mapping permits writes. -/
  writable : Bool := true
  deriving BEq, DecidableEq

namespace MemoryActionSpec

/-- Translation-block invalidation is required for all GPA writes and executable GVA writes
(matching `CRUCMER1::validate_tb_invalidation`). -/
def requiresTbInvalidation (a : MemoryActionSpec) : Bool :=
  !a.isGva || a.isExecutable

end MemoryActionSpec

/-- Validation errors returned before any byte of RAM is mutated. -/
inductive BatchValidationError where
  | emptyBatch
  | tooManyActions
  | zeroLength (actionIdx : Nat)
  | outOfBounds (actionIdx : Nat)
  | readOnlyTarget (actionIdx : Nat)
  | maskLengthMismatch (actionIdx : Nat)
  | valuesLengthMismatch (actionIdx : Nat)
  deriving BEq, DecidableEq, Repr

/-- Validates one `MemoryActionSpec` against `ramSizeBytes`. -/
def validateAction (ramSizeBytes : Nat) (idx : Nat) (a : MemoryActionSpec) :
    Except BatchValidationError Unit :=
  if a.length == 0 then
    .error (.zeroLength idx)
  else if a.address + a.length > ramSizeBytes then
    .error (.outOfBounds idx)
  else if !a.writable then
    .error (.readOnlyTarget idx)
  else
    match a.transform with
    | .bitFlip mask =>
      if mask.size != a.length then .error (.maskLengthMismatch idx) else .ok ()
    | .replace mask values =>
      if mask.size != a.length then .error (.maskLengthMismatch idx)
      else if values.size != a.length then .error (.valuesLengthMismatch idx)
      else .ok ()

/-- Validates an action list left-to-right, stopping at the first invalid action. -/
def validateBatchAux (ramSizeBytes : Nat) (idx : Nat) :
    List MemoryActionSpec → Except BatchValidationError Unit
  | [] => .ok ()
  | a :: rest => do
    validateAction ramSizeBytes idx a
    validateBatchAux ramSizeBytes (idx + 1) rest

/-- Validates all structural, bounds, permission, and mask invariants for a batch. -/
def validateBatch (ramSizeBytes : Nat) (actions : List MemoryActionSpec) :
    Except BatchValidationError Unit :=
  if actions.isEmpty then .error .emptyBatch
  else if actions.length > MAX_BATCH_ACTIONS then .error .tooManyActions
  else validateBatchAux ramSizeBytes 0 actions

/-- Applies one action's pure byte transform to `orig`. -/
def applyActionTransform (orig : ByteArray) : MemoryMutationTransform → ByteArray
  | .bitFlip mask => applyBitFlip orig mask
  | .replace mask values => applyReplace orig mask values

/-- `applyActionTransform` always preserves the length of `orig`. -/
theorem applyActionTransform_size (orig : ByteArray) (t : MemoryMutationTransform) :
    (applyActionTransform orig t).size = orig.size := by
  cases t with
  | bitFlip mask => exact applyBitFlip_size orig mask
  | replace mask vals => exact applyReplace_size orig mask vals

/-- Evidence outcome of one committed `memory.mutation` action (`CRUCMER1`). -/
structure MemoryActionOutcome where
  address : Nat
  length : Nat
  beforeBytes : ByteArray
  afterBytes : ByteArray
  beforeSha256 : Sha256Digest
  afterSha256 : Sha256Digest
  dirtyPages : List Nat
  tbInvalidationRequired : Bool
  deriving BEq, DecidableEq

/-- Aggregate evidence outcome of a committed atomic batch (`CRUMBAV1`). -/
structure MemoryBatchOutcome where
  ram : PagedGuestRam
  actionOutcomes : List MemoryActionOutcome
  beforeSha256 : Sha256Digest
  afterSha256 : Sha256Digest
  dirtyPages : List Nat
  tbInvalidationRequired : Bool
  deriving BEq, DecidableEq

/-- Executes one validated action on `ram`, computing SHA-256 digests, touched dirty pages,
and TB-invalidation requirement. -/
def applySingleAction (ram : PagedGuestRam) (a : MemoryActionSpec) :
    PagedGuestRam × MemoryActionOutcome :=
  let beforeBytes := ram.readBytes a.address a.length
  let afterBytes := applyActionTransform beforeBytes a.transform
  let beforeSha := Crucible.Crypto.Sha256.hash beforeBytes
  let afterSha := Crucible.Crypto.Sha256.hash afterBytes
  let dirty := PagedGuestRam.touchedPages a.address a.length
  let nextRam := ram.writeBytes a.address afterBytes
  (nextRam, {
    address := a.address
    length := a.length
    beforeBytes := beforeBytes
    afterBytes := afterBytes
    beforeSha256 := beforeSha
    afterSha256 := afterSha
    dirtyPages := dirty
    tbInvalidationRequired := a.requiresTbInvalidation
  })

/-- Folds `applySingleAction` sequentially over `actions`, returning final RAM and ordered outcomes. -/
def applyActionsList (ram : PagedGuestRam) :
    List MemoryActionSpec → PagedGuestRam × List MemoryActionOutcome
  | [] => (ram, [])
  | a :: rest =>
    let (ram₁, out₁) := applySingleAction ram a
    let (ramFinal, outsRest) := applyActionsList ram₁ rest
    (ramFinal, out₁ :: outsRest)

/-- Merges a list of page indices into a deduplicated accumulator. -/
def mergeDirtyPages (acc pages : List Nat) : List Nat :=
  pages.foldl (fun ds p => insertUnique p ds) acc

/-- Computes the aggregate `CRUMBAV1` batch outcome from final RAM and per-action outcomes. -/
def buildBatchOutcome (finalRam : PagedGuestRam) (outcomes : List MemoryActionOutcome) :
    MemoryBatchOutcome :=
  let beforePayload :=
    outcomes.foldl (fun acc o => acc ++ o.beforeSha256.bytes) ByteArray.empty
  let afterPayload :=
    outcomes.foldl (fun acc o => acc ++ o.afterSha256.bytes) ByteArray.empty
  let dirty :=
    outcomes.foldl (fun acc o => mergeDirtyPages acc o.dirtyPages) []
  let tbInv := outcomes.any (·.tbInvalidationRequired)
  { ram := finalRam
    actionOutcomes := outcomes
    beforeSha256 :=
      Crucible.Crypto.Sha256.hashDomain Crucible.Crypto.Sha256.MEMORY_BATCH_BEFORE_DOMAIN
        beforePayload
    afterSha256 :=
      Crucible.Crypto.Sha256.hashDomain Crucible.Crypto.Sha256.MEMORY_BATCH_AFTER_DOMAIN
        afterPayload
    dirtyPages := dirty
    tbInvalidationRequired := tbInv }

/-- Strict `AllOrNothing` atomic batch engine: validates every action against `ram.sizeBytes`
BEFORE mutating a single byte of `ram`. -/
def applyMutationBatch (ram : PagedGuestRam) (actions : List MemoryActionSpec) :
    Except BatchValidationError MemoryBatchOutcome := do
  validateBatch ram.sizeBytes actions
  let (finalRam, outcomes) := applyActionsList ram actions
  return buildBatchOutcome finalRam outcomes

/-- Non-atomic prefix-commit execution used ONLY when `allowPartialBatchCommit = true`:
applies actions one-by-one until the first invalid action, leaving earlier mutations
committed in RAM alongside the error. -/
def applyMutationBatchPartial (ram : PagedGuestRam) (idx : Nat) :
    List MemoryActionSpec → PagedGuestRam × Option BatchValidationError × List MemoryActionOutcome
  | [] => (ram, none, [])
  | a :: rest =>
    match validateAction ram.sizeBytes idx a with
    | .error err => (ram, some err, [])
    | .ok () =>
      let (ram₁, out₁) := applySingleAction ram a
      let (ramFinal, maybeErr, outsRest) := applyMutationBatchPartial ram₁ (idx + 1) rest
      (ramFinal, maybeErr, out₁ :: outsRest)

/-! ### Batch engine structural lemmas -/

private theorem mem_mergeDirtyPages_left (acc pages : List Nat) {x : Nat} (hx : x ∈ acc) :
    x ∈ mergeDirtyPages acc pages := by
  unfold mergeDirtyPages
  induction pages generalizing acc with
  | nil => exact hx
  | cons p rest ih => exact ih _ (mem_insertUnique_of_mem hx)

private theorem mem_mergeDirtyPages_right (acc pages : List Nat) {x : Nat} (hx : x ∈ pages) :
    x ∈ mergeDirtyPages acc pages := by
  unfold mergeDirtyPages
  induction pages generalizing acc with
  | nil => cases hx
  | cons p rest ih =>
    simp only [List.mem_cons] at hx
    rcases hx with rfl | hrest
    · exact mem_mergeDirtyPages_left _ rest (mem_insertUnique_self x acc)
    · exact ih _ hrest

private theorem foldl_mergeDirtyPages_left (acc : List Nat) (outs : List MemoryActionOutcome)
    {x : Nat} (hx : x ∈ acc) :
    x ∈ outs.foldl (fun d o => mergeDirtyPages d o.dirtyPages) acc := by
  induction outs generalizing acc with
  | nil => exact hx
  | cons o rest ih => exact ih _ (mem_mergeDirtyPages_left acc o.dirtyPages hx)

private theorem foldl_mergeDirtyPages_mem (acc : List Nat) (outs : List MemoryActionOutcome)
    {o : MemoryActionOutcome} (ho : o ∈ outs) {x : Nat} (hx : x ∈ o.dirtyPages) :
    x ∈ outs.foldl (fun d o' => mergeDirtyPages d o'.dirtyPages) acc := by
  induction outs generalizing acc with
  | nil => cases ho
  | cons hd rest ih =>
    simp only [List.mem_cons] at ho
    rcases ho with rfl | hrest
    · exact foldl_mergeDirtyPages_left _ rest (mem_mergeDirtyPages_right acc o.dirtyPages hx)
    · exact ih _ hrest

private theorem applyActionsList_totalPages (ram : PagedGuestRam)
    (actions : List MemoryActionSpec) :
    (applyActionsList ram actions).1.totalPages = ram.totalPages := by
  induction actions generalizing ram with
  | nil => rfl
  | cons a rest ih =>
    simp only [applyActionsList, applySingleAction]
    rw [ih, writeBytes_totalPages]

private theorem applyActionsList_pagesCanonical (ram : PagedGuestRam)
    (actions : List MemoryActionSpec)
    (hcan : ∀ e ∈ ram.pages, e.2.size = PAGE_BYTES) :
    ∀ e ∈ (applyActionsList ram actions).1.pages, e.2.size = PAGE_BYTES := by
  induction actions generalizing ram with
  | nil => exact hcan
  | cons a rest ih =>
    simp only [applyActionsList, applySingleAction]
    exact ih _ (writeBytes_pagesCanonical ram a.address _ hcan)

private theorem applyActionsList_backedPagesDirty (ram : PagedGuestRam)
    (actions : List MemoryActionSpec)
    (hbd : ∀ e ∈ ram.pages, e.1 ∈ ram.dirtyPages) :
    ∀ e ∈ (applyActionsList ram actions).1.pages,
      e.1 ∈ (applyActionsList ram actions).1.dirtyPages := by
  induction actions generalizing ram with
  | nil => exact hbd
  | cons a rest ih =>
    simp only [applyActionsList, applySingleAction]
    exact ih _ (writeBytes_backedPagesDirty ram a.address _ hbd)

private theorem applyActionsList_dirty_of_mem (ram : PagedGuestRam)
    (actions : List MemoryActionSpec) {q : Nat} (hq : q ∈ ram.dirtyPages) :
    q ∈ (applyActionsList ram actions).1.dirtyPages := by
  induction actions generalizing ram with
  | nil => exact hq
  | cons a rest ih =>
    simp only [applyActionsList, applySingleAction]
    exact ih _ (dirty_mem_writeBytes_of_mem ram a.address _ hq)

private theorem applyActionsList_covers_touched (ram : PagedGuestRam)
    (actions : List MemoryActionSpec) :
    ∀ a ∈ actions, ∀ p ∈ PagedGuestRam.touchedPages a.address a.length,
      (∃ o ∈ (applyActionsList ram actions).2, p ∈ o.dirtyPages) ∧
      p ∈ (applyActionsList ram actions).1.dirtyPages := by
  induction actions generalizing ram with
  | nil =>
    intro a ha
    cases ha
  | cons a rest ih =>
    intro a' ha' p hp
    simp only [applyActionsList]
    simp only [List.mem_cons] at ha'
    rcases ha' with rfl | hrest
    · constructor
      · refine ⟨(applySingleAction ram a').2, List.mem_cons_self .., ?_⟩
        simpa [applySingleAction] using hp
      · have hsz : (applyActionTransform (ram.readBytes a'.address a'.length) a'.transform).size =
            a'.length := by
          rw [applyActionTransform_size, PagedGuestRam.readBytes_size]
        have hp' : p ∈ PagedGuestRam.touchedPages a'.address
            (applyActionTransform (ram.readBytes a'.address a'.length) a'.transform).size := by
          rw [hsz]
          exact hp
        exact applyActionsList_dirty_of_mem _ rest
          (dirty_mem_writeBytes_touched ram a'.address _ hp')
    · obtain ⟨⟨o, ho, hpo⟩, hram⟩ := ih (applySingleAction ram a).1 a' hrest p hp
      exact ⟨⟨o, List.mem_cons_of_mem _ ho, hpo⟩, hram⟩

private theorem applyActionsList_outcomes_dirty_in_ram (ram : PagedGuestRam)
    (actions : List MemoryActionSpec) :
    ∀ o ∈ (applyActionsList ram actions).2, ∀ p ∈ o.dirtyPages,
      p ∈ (applyActionsList ram actions).1.dirtyPages := by
  induction actions generalizing ram with
  | nil =>
    intro o ho
    cases ho
  | cons a rest ih =>
    intro o ho p hp
    simp only [applyActionsList] at ho ⊢
    simp only [List.mem_cons] at ho
    rcases ho with rfl | hrest
    · simp only [applySingleAction] at hp ⊢
      have hsz : (applyActionTransform (ram.readBytes a.address a.length) a.transform).size =
          a.length := by
        rw [applyActionTransform_size, PagedGuestRam.readBytes_size]
      have hp' : p ∈ PagedGuestRam.touchedPages a.address
          (applyActionTransform (ram.readBytes a.address a.length) a.transform).size := by
        rw [hsz]
        exact hp
      exact applyActionsList_dirty_of_mem _ rest
        (dirty_mem_writeBytes_touched ram a.address _ hp')
    · exact ih (applySingleAction ram a).1 o hrest p hp

private theorem mem_foldl_mergeDirtyPages_elim (acc : List Nat)
    (outs : List MemoryActionOutcome) {p : Nat}
    (hp : p ∈ outs.foldl (fun d o => mergeDirtyPages d o.dirtyPages) acc) :
    p ∈ acc ∨ ∃ o ∈ outs, p ∈ o.dirtyPages := by
  induction outs generalizing acc with
  | nil => exact .inl hp
  | cons o rest ih =>
    rcases ih _ hp with hacc | ⟨o', ho', hpo'⟩
    · have hmerge : ∀ (ds ps : List Nat), p ∈ mergeDirtyPages ds ps → p ∈ ds ∨ p ∈ ps := by
        intro ds ps hm
        unfold mergeDirtyPages at hm
        induction ps generalizing ds with
        | nil => exact .inl hm
        | cons x xs ihx =>
          rcases ihx _ hm with hdx | hxs
          · have hins : ∀ (y : Nat) (ys : List Nat), p ∈ insertUnique y ys → p = y ∨ p ∈ ys := by
              intro y ys hy
              induction ys with
              | nil =>
                simp only [insertUnique, List.mem_singleton] at hy
                exact .inl hy
              | cons z zs ihz =>
                simp only [insertUnique] at hy
                by_cases hyz : (y == z) = true
                · simp only [hyz, ↓reduceIte] at hy
                  exact .inr hy
                · simp only [hyz, Bool.false_eq_true, ↓reduceIte, List.mem_cons] at hy
                  rcases hy with rfl | hrest
                  · exact .inr (List.mem_cons_self ..)
                  · rcases ihz hrest with rfl | hzs
                    · exact .inl rfl
                    · exact .inr (List.mem_cons_of_mem _ hzs)
            rcases hins x ds hdx with rfl | hds
            · exact .inr (List.mem_cons_self ..)
            · exact .inl hds
          · exact .inr (List.mem_cons_of_mem _ hxs)
      rcases hmerge acc o.dirtyPages hacc with hds | ho
      · exact .inl hds
      · exact .inr ⟨o, List.mem_cons_self .., ho⟩
    · exact .inr ⟨o', List.mem_cons_of_mem _ ho', hpo'⟩

/-- Every 4 KiB page written by any action in a committed `memory.mutation` batch is
recorded in both `outcome.dirtyPages` and `outcome.ram.dirtyPages`. -/
theorem dirty_pages_cover_mutated (ram : PagedGuestRam) (actions : List MemoryActionSpec)
    (outcome : MemoryBatchOutcome)
    (hok : applyMutationBatch ram actions = .ok outcome) :
    ∀ a ∈ actions, ∀ p ∈ PagedGuestRam.touchedPages a.address a.length,
      p ∈ outcome.dirtyPages ∧ p ∈ outcome.ram.dirtyPages := by
  unfold applyMutationBatch at hok
  simp only [bind, Except.bind] at hok
  cases hval : validateBatch ram.sizeBytes actions with
  | error e =>
    rw [hval] at hok
    cases hok
  | ok u =>
    rw [hval] at hok
    simp only [pure, Except.pure, Except.ok.injEq] at hok
    subst hok
    intro a ha p hp
    obtain ⟨⟨o, ho, hpo⟩, hram⟩ := applyActionsList_covers_touched ram actions a ha p hp
    exact ⟨foldl_mergeDirtyPages_mem [] _ ho hpo, hram⟩

/-! ## Section 3: Fault-Aware Memory Access Bus -/

/-- Closed 6-phase guest memory access classification (`MemoryAccessClasses`). -/
inductive MemoryAccessPhase where
  | fetch
  | cpuLoad
  | cpuStore
  | dmaRead
  | dmaWrite
  | pageTableWalk
  deriving BEq, DecidableEq, Repr

namespace MemoryAccessPhase

/-- Returns `true` for the four read phases (`fetch`, `cpuLoad`, `dmaRead`, `pageTableWalk`). -/
def isRead : MemoryAccessPhase → Bool
  | .fetch | .cpuLoad | .dmaRead | .pageTableWalk => true
  | .cpuStore | .dmaWrite => false

/-- Returns `true` for the two write phases (`cpuStore`, `dmaWrite`). -/
def isWrite : MemoryAccessPhase → Bool
  | .cpuStore | .dmaWrite => true
  | .fetch | .cpuLoad | .dmaRead | .pageTableWalk => false

/-- Returns `true` for direct CPU access phases eligible for synchronous exceptions. -/
def isCpuDirect : MemoryAccessPhase → Bool
  | .fetch | .cpuLoad | .cpuStore => true
  | .dmaRead | .dmaWrite | .pageTableWalk => false

end MemoryAccessPhase

/-- Closed guest-visible poison outcome (`MemoryPoisonPolicy`). -/
inductive MemoryPoisonPolicy where
  /-- Returns a memory transaction error without exposing bytes. -/
  | accessError
  /-- Returns read bytes after applying a repeated correction/corruption XOR mask. -/
  | corrected (mask : ByteArray)
  /-- Raises an architecture exception with vector `exceptionVec`. -/
  | exception (exceptionVec : Nat)
  deriving BEq, DecidableEq

/-- Per-access memory mutation (`memory.access_transform`). -/
inductive MemoryAccessMutation where
  /-- Forces masked bits to `value` on both reads and writes. -/
  | stuck (mask value : ByteArray)
  /-- XORs returned bytes with `mask` (read phases only). -/
  | readCorrupt (mask : ByteArray)
  /-- Silently drops stores (write phases only). -/
  | lostWrite
  /-- Commits only the first `keptPrefixBytes` bytes of a store (write phases only). -/
  | tornWrite (keptPrefixBytes : Nat)
  /-- Produces a closed guest-visible poison outcome. -/
  | poison (policy : MemoryPoisonPolicy)
  deriving BEq, DecidableEq

/-- Enforces strict compatibility between `MemoryAccessPhase` and `MemoryAccessMutation`,
matching `NodeEffectSpecification::validate` for `MemoryAccessTransform`. -/
def accessMutationCompatible (phase : MemoryAccessPhase) : MemoryAccessMutation → Bool
  | .stuck _ _ => true
  | .readCorrupt _ => phase.isRead
  | .lostWrite => phase.isWrite
  | .tornWrite _ => phase.isWrite
  | .poison .accessError => true
  | .poison (.corrected _) => phase.isRead
  | .poison (.exception _) => phase.isCpuDirect

/-- Validates parameter well-formedness of a `MemoryAccessMutation`. -/
def accessMutationParamsValid : MemoryAccessMutation → Bool
  | .stuck mask value =>
    mask.size > 0 && mask.size == value.size && hasNonzeroByte mask
  | .readCorrupt mask =>
    mask.size > 0 && hasNonzeroByte mask
  | .lostWrite => true
  | .tornWrite _ => true
  | .poison .accessError => true
  | .poison (.corrected mask) => mask.size > 0 && hasNonzeroByte mask
  | .poison (.exception _) => true

/-- Active `memory.access_transform` rule bound to a guest physical range and access phase. -/
structure MemoryAccessRule where
  ruleId : Nat
  startAddr : Nat
  length : Nat
  phase : MemoryAccessPhase
  mutation : MemoryAccessMutation
  deriving BEq, DecidableEq

/-- Returns `true` when two half-open byte intervals `[a₁, a₁ + l₁)` and `[a₂, a₂ + l₂)` overlap. -/
def rangesOverlap (a₁ l₁ a₂ l₂ : Nat) : Bool :=
  l₁ > 0 && l₂ > 0 && a₁ < a₂ + l₂ && a₂ < a₁ + l₁

/-- Stateful memory-region fault process (`memory.region_state`). -/
inductive MemoryRegionStateKind where
  /-- Every access to the region fails with `policy` (cannot be `.corrected`). -/
  | failed (policy : MemoryPoisonPolicy := .accessError)
  /-- Bits decay via XOR with `decayMask` each time `intervalNanos` elapses. -/
  | retention (intervalNanos : Nat) (decayMask : ByteArray)
  /-- Deterministic DRAM rowhammer: every `threshold` accesses to an aggressor row of size
  `rowBytes` flips victim rows at distance `± victimDistance` with `flipMask`. -/
  | rowhammer (rowBytes threshold victimDistance : Nat) (flipMask : ByteArray)
  deriving BEq, DecidableEq

/-- Validates cross-field parameters for a `MemoryRegionStateKind`. -/
def regionRuleParamsValid : MemoryRegionStateKind → Bool
  | .failed (.corrected _) => false
  | .failed .accessError => true
  | .failed (.exception _) => true
  | .retention intervalNanos decayMask =>
    intervalNanos > 0 && decayMask.size > 0 && hasNonzeroByte decayMask
  | .rowhammer rowBytes threshold victimDistance flipMask =>
    rowBytes > 0 && threshold > 0 && victimDistance > 0 &&
    flipMask.size > 0 && hasNonzeroByte flipMask

/-- Installed stateful region rule bound to `[startAddr, startAddr + length)`. -/
structure MemoryRegionStateRule where
  regionId : Nat
  startAddr : Nat
  length : Nat
  kind : MemoryRegionStateKind
  lastRetentionTickNanos : Nat := 0
  deriving BEq, DecidableEq

/-- Sharing domain for a `memory.service` curve. -/
inductive MemoryServiceScope where
  | node
  | range (startAddr length : Nat)
  | controller (controllerId : Nat)
  deriving BEq, DecidableEq, Repr

/-- Memory latency, bandwidth, and operation-rate service contract (`memory.service`). -/
structure MemoryServiceConfig where
  /-- Added access latency in exact virtual picoseconds. -/
  latencyPs : Nat
  /-- Optional positive bandwidth ceiling in bytes per second. -/
  bandwidthBps : Option Nat := none
  /-- Optional positive operation ceiling in operations per second. -/
  opsPerSec : Option Nat := none
  /-- Sharing domain for queueing delay accounting. -/
  scope : MemoryServiceScope := .node
  deriving BEq, DecidableEq, Repr

/-- Validates that at least one service constraint is active and all optional rates are positive. -/
def serviceConfigValid (cfg : MemoryServiceConfig) : Bool :=
  let hasConstraint :=
    cfg.latencyPs > 0 || cfg.bandwidthBps.isSome || cfg.opsPerSec.isSome
  let bwOk := match cfg.bandwidthBps with | none => true | some bw => bw > 0
  let opsOk := match cfg.opsPerSec with | none => true | some ops => ops > 0
  hasConstraint && bwOk && opsOk

/-- Picoseconds per virtual second (`10^12`). -/
def PICOSECONDS_PER_SECOND : Nat := 1_000_000_000_000

/-- Computes exact virtual picoseconds charged to an access of `bytes` under `cfg`. -/
def computeServiceDelayPs (cfg : MemoryServiceConfig) (bytes : Nat) : Nat :=
  let bwDelay := match cfg.bandwidthBps with
    | none => 0
    | some bw =>
      if bw == 0 then 0 else (bytes * PICOSECONDS_PER_SECOND + bw - 1) / bw
  let opDelay := match cfg.opsPerSec with
    | none => 0
    | some ops =>
      if ops == 0 then 0 else (PICOSECONDS_PER_SECOND + ops - 1) / ops
  cfg.latencyPs + max bwDelay opDelay

/-- One settled entry in the deterministic memory service ticket ledger. -/
structure MemoryServiceTicket where
  ticketId : Nat
  phase : MemoryAccessPhase
  bytes : Nat
  latencyPs : Nat
  queuedDelayPs : Nat
  deriving BEq, DecidableEq, Repr

/-- Deterministic memory service ticket ledger tracking cumulative `queuedDelayPs`. -/
structure MemoryServiceLedger where
  nextTicketId : Nat := 0
  queuedDelayPs : Nat := 0
  tickets : List MemoryServiceTicket := []
  deriving BEq, DecidableEq, Repr

/-- Charges one access to the service ticket ledger under `cfg`. -/
def MemoryServiceLedger.charge (ledger : MemoryServiceLedger) (cfg : MemoryServiceConfig)
    (phase : MemoryAccessPhase) (bytes : Nat) : MemoryServiceLedger :=
  let delay := computeServiceDelayPs cfg bytes
  let newQueued := ledger.queuedDelayPs + delay
  let ticket : MemoryServiceTicket := {
    ticketId := ledger.nextTicketId
    phase := phase
    bytes := bytes
    latencyPs := cfg.latencyPs
    queuedDelayPs := newQueued
  }
  { nextTicketId := ledger.nextTicketId + 1
    queuedDelayPs := newQueued
    tickets := ticket :: ledger.tickets }

/-- ECC result severity class (`MemoryEccKind`). -/
inductive MemoryEccKind where
  | corrected
  | uncorrectable
  deriving BEq, DecidableEq, Repr

/-- Guest-visible platform reporting for one ECC event (`MemoryEccVisibility`). -/
inductive MemoryEccVisibility where
  | telemetryOnly
  | correctedInterrupt (vec : Nat)
  | exception (vec : Nat)
  deriving BEq, DecidableEq, Repr

/-- Recorded `memory.ecc_event` entry. -/
structure MemoryEccRecord where
  kind : MemoryEccKind
  address : Nat
  syndrome : Nat
  visibility : MemoryEccVisibility
  deriving BEq, DecidableEq, Repr

/-- Validates that an ECC event targets an in-bounds address and uses consistent visibility. -/
def eccRecordValid (ramSizeBytes : Nat) (rec : MemoryEccRecord) : Bool :=
  let addrOk := rec.address < ramSizeBytes
  let visOk := match rec.kind, rec.visibility with
    | .uncorrectable, .correctedInterrupt _ => false
    | _, _ => true
  addrOk && visOk

/-- Guest-visible outcome of one bus memory access. -/
inductive MemoryAccessOutcome where
  | readData (bytes : ByteArray)
  | writeAck (committedBytes : Nat)
  | accessError
  | exception (vec : Nat)
  deriving BEq, DecidableEq

/-- Applies a deterministic bit-flip to a victim DRAM row within `[regionStart, regionEnd)`. -/
def flipVictimRow (ram : PagedGuestRam) (regionStart regionEnd rowAddr rowBytes : Nat)
    (flipMask : ByteArray) : PagedGuestRam :=
  if rowAddr < regionStart || rowAddr >= regionEnd then
    ram
  else
    let len := min rowBytes (regionEnd - rowAddr)
    let orig := ram.readBytes rowAddr len
    let flipped := applyBitFlip orig flipMask
    ram.writeBytes rowAddr flipped

/-- Processes one aggressor access against a single `MemoryRegionStateRule`, updating
`rowAccessCounts` and applying victim-row bit-flips whenever `threshold` is reached. -/
def applyRowhammerRule (ram : PagedGuestRam) (counts : List (Nat × Nat)) (flips : Nat)
    (addr len : Nat) (rule : MemoryRegionStateRule) :
    PagedGuestRam × List (Nat × Nat) × Nat :=
  match rule.kind with
  | .rowhammer rowBytes threshold victimDistance flipMask =>
    if rowBytes > 0 && threshold > 0 &&
        rangesOverlap addr len rule.startAddr rule.length then
      let clampedAddr := max addr rule.startAddr
      let rowIdx := (clampedAddr - rule.startAddr) / rowBytes
      let prev := (assocLookup rowIdx counts).getD 0
      let next := prev + 1
      if next >= threshold then
        let regionEnd := rule.startAddr + rule.length
        let ram1 :=
          if rowIdx >= victimDistance then
            let vLoAddr := rule.startAddr + (rowIdx - victimDistance) * rowBytes
            flipVictimRow ram rule.startAddr regionEnd vLoAddr rowBytes flipMask
          else
            ram
        let vHiAddr := rule.startAddr + (rowIdx + victimDistance) * rowBytes
        let ram2 := flipVictimRow ram1 rule.startAddr regionEnd vHiAddr rowBytes flipMask
        (ram2, assocSet rowIdx 0 counts, flips + 1)
      else
        (ram, assocSet rowIdx next counts, flips)
    else
      (ram, counts, flips)
  | _ => (ram, counts, flips)

/-- Applies rowhammer accounting across all installed region rules. -/
def applyRowhammerRules (ram : PagedGuestRam) (counts : List (Nat × Nat)) (flips : Nat)
    (addr len : Nat) :
    List MemoryRegionStateRule → PagedGuestRam × List (Nat × Nat) × Nat
  | [] => (ram, counts, flips)
  | r :: rest =>
    let (ram₁, counts₁, flips₁) := applyRowhammerRule ram counts flips addr len r
    applyRowhammerRules ram₁ counts₁ flips₁ addr len rest

/-- Returns the first active `.failed` poison policy overlapping `[addr, addr + len)`, if any. -/
def findFailedRegionPolicy (addr len : Nat) :
    List MemoryRegionStateRule → Option MemoryPoisonPolicy
  | [] => none
  | r :: rest =>
    match r.kind with
    | .failed policy =>
      if rangesOverlap addr len r.startAddr r.length then some policy
      else findFailedRegionPolicy addr len rest
    | _ => findFailedRegionPolicy addr len rest

/-- Finds the first active `MemoryAccessRule` matching `(phase, addr, len)`. -/
def findMatchingAccessRule (phase : MemoryAccessPhase) (addr len : Nat) :
    List MemoryAccessRule → Option MemoryAccessRule
  | [] => none
  | r :: rest =>
    if r.phase == phase && rangesOverlap addr len r.startAddr r.length then
      some r
    else
      findMatchingAccessRule phase addr len rest

/-- Applies due retention-decay ticks across all `.retention` region rules at `nowNanos`. -/
def applyRetentionDecay (ram : PagedGuestRam) (nowNanos : Nat) :
    List MemoryRegionStateRule → PagedGuestRam × List MemoryRegionStateRule
  | [] => (ram, [])
  | r :: rest =>
    match r.kind with
    | .retention intervalNanos decayMask =>
      let (ram₁, r₁) :=
        if intervalNanos > 0 && nowNanos >= r.lastRetentionTickNanos + intervalNanos then
          let orig := ram.readBytes r.startAddr r.length
          let decayed := applyBitFlip orig decayMask
          (ram.writeBytes r.startAddr decayed, { r with lastRetentionTickNanos := nowNanos })
        else
          (ram, r)
      let (ramFinal, rest') := applyRetentionDecay ram₁ nowNanos rest
      (ramFinal, r₁ :: rest')
    | _ =>
      let (ramFinal, rest') := applyRetentionDecay ram nowNanos rest
      (ramFinal, r :: rest')

/-- Executes one bus memory access on `ram` with optional active `MemoryAccessMutation`. -/
def applyAccessMutation (ram : PagedGuestRam) (phase : MemoryAccessPhase)
    (addr len : Nat) (writeData : ByteArray) (mut? : Option MemoryAccessMutation) :
    PagedGuestRam × MemoryAccessOutcome × Bool :=
  if phase.isRead then
    let orig := ram.readBytes addr len
    match mut? with
    | none => (ram, .readData orig, false)
    | some (.stuck mask val) => (ram, .readData (applyStuck orig mask val), false)
    | some (.readCorrupt mask) => (ram, .readData (applyBitFlip orig mask), false)
    | some (.poison .accessError) => (ram, .accessError, false)
    | some (.poison (.corrected mask)) => (ram, .readData (applyBitFlip orig mask), false)
    | some (.poison (.exception vec)) => (ram, .exception vec, false)
    | some .lostWrite | some (.tornWrite _) => (ram, .readData orig, false)
  else
    match mut? with
    | none =>
      (ram.writeBytes addr writeData, .writeAck writeData.size, true)
    | some (.stuck mask val) =>
      let forced := applyStuck writeData mask val
      (ram.writeBytes addr forced, .writeAck forced.size, true)
    | some .lostWrite =>
      (ram, .writeAck 0, false)
    | some (.tornWrite keptPrefixBytes) =>
      let kept := min keptPrefixBytes writeData.size
      let prefixBytes := mkBytes kept (byteAtOrZero writeData)
      (ram.writeBytes addr prefixBytes, .writeAck kept, kept > 0)
    | some (.poison .accessError) =>
      (ram, .accessError, false)
    | some (.poison (.exception vec)) =>
      (ram, .exception vec, false)
    | some (.readCorrupt _) | some (.poison (.corrected _)) =>
      (ram.writeBytes addr writeData, .writeAck writeData.size, true)

/-! ### Preservation lemmas for bus helpers -/

private theorem flipVictimRow_totalPages (ram : PagedGuestRam)
    (regionStart regionEnd rowAddr rowBytes : Nat) (flipMask : ByteArray) :
    (flipVictimRow ram regionStart regionEnd rowAddr rowBytes flipMask).totalPages =
      ram.totalPages := by
  unfold flipVictimRow
  split
  · rfl
  · exact writeBytes_totalPages _ _ _

private theorem flipVictimRow_pagesCanonical (ram : PagedGuestRam)
    (regionStart regionEnd rowAddr rowBytes : Nat) (flipMask : ByteArray)
    (hcan : ∀ e ∈ ram.pages, e.2.size = PAGE_BYTES) :
    ∀ e ∈ (flipVictimRow ram regionStart regionEnd rowAddr rowBytes flipMask).pages,
      e.2.size = PAGE_BYTES := by
  unfold flipVictimRow
  split
  · exact hcan
  · exact writeBytes_pagesCanonical _ _ _ hcan

private theorem flipVictimRow_backedPagesDirty (ram : PagedGuestRam)
    (regionStart regionEnd rowAddr rowBytes : Nat) (flipMask : ByteArray)
    (hbd : ∀ e ∈ ram.pages, e.1 ∈ ram.dirtyPages) :
    ∀ e ∈ (flipVictimRow ram regionStart regionEnd rowAddr rowBytes flipMask).pages,
      e.1 ∈ (flipVictimRow ram regionStart regionEnd rowAddr rowBytes flipMask).dirtyPages := by
  unfold flipVictimRow
  split
  · exact hbd
  · exact writeBytes_backedPagesDirty _ _ _ hbd

private theorem flipVictimRow_dirty_of_mem (ram : PagedGuestRam)
    (regionStart regionEnd rowAddr rowBytes : Nat) (flipMask : ByteArray)
    {q : Nat} (hq : q ∈ ram.dirtyPages) :
    q ∈ (flipVictimRow ram regionStart regionEnd rowAddr rowBytes flipMask).dirtyPages := by
  unfold flipVictimRow
  split
  · exact hq
  · exact dirty_mem_writeBytes_of_mem _ _ _ hq

private theorem applyRowhammerRule_ram_props (ram : PagedGuestRam) (counts : List (Nat × Nat))
    (flips addr len : Nat) (rule : MemoryRegionStateRule)
    (hcan : ∀ e ∈ ram.pages, e.2.size = PAGE_BYTES)
    (hbd : ∀ e ∈ ram.pages, e.1 ∈ ram.dirtyPages) :
    let res := applyRowhammerRule ram counts flips addr len rule
    res.1.totalPages = ram.totalPages ∧
    (∀ e ∈ res.1.pages, e.2.size = PAGE_BYTES) ∧
    (∀ e ∈ res.1.pages, e.1 ∈ res.1.dirtyPages) ∧
    (∀ q ∈ ram.dirtyPages, q ∈ res.1.dirtyPages) := by
  unfold applyRowhammerRule
  cases rule.kind with
  | failed _ => exact ⟨rfl, hcan, hbd, fun _ h => h⟩
  | retention _ _ => exact ⟨rfl, hcan, hbd, fun _ h => h⟩
  | rowhammer rowBytes threshold victimDistance flipMask =>
    simp only
    split
    · split
      · refine ⟨?_, ?_, ?_, ?_⟩
        · rw [flipVictimRow_totalPages]
          split
          · exact flipVictimRow_totalPages _ _ _ _ _ _
          · rfl
        · apply flipVictimRow_pagesCanonical
          split
          · exact flipVictimRow_pagesCanonical _ _ _ _ _ _ hcan
          · exact hcan
        · apply flipVictimRow_backedPagesDirty
          split
          · exact flipVictimRow_backedPagesDirty _ _ _ _ _ _ hbd
          · exact hbd
        · intro q hq
          apply flipVictimRow_dirty_of_mem
          split
          · exact flipVictimRow_dirty_of_mem _ _ _ _ _ _ hq
          · exact hq
      · exact ⟨rfl, hcan, hbd, fun _ h => h⟩
    · exact ⟨rfl, hcan, hbd, fun _ h => h⟩

private theorem applyRowhammerRules_ram_props (ram : PagedGuestRam) (counts : List (Nat × Nat))
    (flips addr len : Nat) (rules : List MemoryRegionStateRule)
    (hcan : ∀ e ∈ ram.pages, e.2.size = PAGE_BYTES)
    (hbd : ∀ e ∈ ram.pages, e.1 ∈ ram.dirtyPages) :
    let res := applyRowhammerRules ram counts flips addr len rules
    res.1.totalPages = ram.totalPages ∧
    (∀ e ∈ res.1.pages, e.2.size = PAGE_BYTES) ∧
    (∀ e ∈ res.1.pages, e.1 ∈ res.1.dirtyPages) ∧
    (∀ q ∈ ram.dirtyPages, q ∈ res.1.dirtyPages) := by
  induction rules generalizing ram counts flips with
  | nil => exact ⟨rfl, hcan, hbd, fun _ h => h⟩
  | cons r rest ih =>
    simp only [applyRowhammerRules]
    have h1 := applyRowhammerRule_ram_props ram counts flips addr len r hcan hbd
    rcases h1 with ⟨htot1, hcan1, hbd1, hdir1⟩
    let r1 := applyRowhammerRule ram counts flips addr len r
    have h2 := ih r1.1 r1.2.1 r1.2.2 hcan1 hbd1
    rcases h2 with ⟨htot2, hcan2, hbd2, hdir2⟩
    exact ⟨htot2.trans htot1, hcan2, hbd2, fun q hq => hdir2 q (hdir1 q hq)⟩

private theorem applyAccessMutation_ram_props (ram : PagedGuestRam)
    (phase : MemoryAccessPhase) (addr len : Nat) (writeData : ByteArray)
    (mut? : Option MemoryAccessMutation)
    (hcan : ∀ e ∈ ram.pages, e.2.size = PAGE_BYTES)
    (hbd : ∀ e ∈ ram.pages, e.1 ∈ ram.dirtyPages) :
    let res := applyAccessMutation ram phase addr len writeData mut?
    res.1.totalPages = ram.totalPages ∧
    (∀ e ∈ res.1.pages, e.2.size = PAGE_BYTES) ∧
    (∀ e ∈ res.1.pages, e.1 ∈ res.1.dirtyPages) ∧
    (∀ q ∈ ram.dirtyPages, q ∈ res.1.dirtyPages) := by
  unfold applyAccessMutation
  split
  · cases mut? with
    | none => exact ⟨rfl, hcan, hbd, fun _ h => h⟩
    | some m =>
      cases m with
      | stuck _ _ | readCorrupt _ | lostWrite | tornWrite _ =>
        exact ⟨rfl, hcan, hbd, fun _ h => h⟩
      | poison p =>
        cases p <;> exact ⟨rfl, hcan, hbd, fun _ h => h⟩
  · cases mut? with
    | none =>
      exact ⟨writeBytes_totalPages _ _ _, writeBytes_pagesCanonical _ _ _ hcan,
        writeBytes_backedPagesDirty _ _ _ hbd, fun _ h => dirty_mem_writeBytes_of_mem _ _ _ h⟩
    | some m =>
      cases m with
      | stuck _ _ | tornWrite _ | readCorrupt _ =>
        exact ⟨writeBytes_totalPages _ _ _, writeBytes_pagesCanonical _ _ _ hcan,
          writeBytes_backedPagesDirty _ _ _ hbd, fun _ h => dirty_mem_writeBytes_of_mem _ _ _ h⟩
      | lostWrite => exact ⟨rfl, hcan, hbd, fun _ h => h⟩
      | poison p =>
        cases p with
        | accessError | exception _ => exact ⟨rfl, hcan, hbd, fun _ h => h⟩
        | corrected _ =>
          exact ⟨writeBytes_totalPages _ _ _, writeBytes_pagesCanonical _ _ _ hcan,
            writeBytes_backedPagesDirty _ _ _ hbd, fun _ h => dirty_mem_writeBytes_of_mem _ _ _ h⟩

private theorem applyRetentionDecay_props (ram : PagedGuestRam) (nowNanos : Nat)
    (rules : List MemoryRegionStateRule)
    (hcan : ∀ e ∈ ram.pages, e.2.size = PAGE_BYTES)
    (hbd : ∀ e ∈ ram.pages, e.1 ∈ ram.dirtyPages)
    (hreg : ∀ r ∈ rules,
      regionRuleParamsValid r.kind = true ∧ r.length > 0 ∧
      r.startAddr + r.length ≤ ram.sizeBytes) :
    let res := applyRetentionDecay ram nowNanos rules
    res.1.totalPages = ram.totalPages ∧
    (∀ e ∈ res.1.pages, e.2.size = PAGE_BYTES) ∧
    (∀ e ∈ res.1.pages, e.1 ∈ res.1.dirtyPages) ∧
    (∀ q ∈ ram.dirtyPages, q ∈ res.1.dirtyPages) ∧
    (∀ r ∈ res.2,
      regionRuleParamsValid r.kind = true ∧ r.length > 0 ∧
      r.startAddr + r.length ≤ res.1.sizeBytes) := by
  induction rules generalizing ram with
  | nil =>
    refine ⟨rfl, hcan, hbd, fun _ h => h, ?_⟩
    intro r hr
    cases hr
  | cons r rest ih =>
    have hrValid := hreg r (List.mem_cons_self ..)
    have hrestValid : ∀ r' ∈ rest,
        regionRuleParamsValid r'.kind = true ∧ r'.length > 0 ∧
        r'.startAddr + r'.length ≤ ram.sizeBytes :=
      fun r' hr' => hreg r' (List.mem_cons_of_mem _ hr')
    simp only [applyRetentionDecay]
    cases hk : r.kind with
    | failed _ =>
      obtain ⟨htot, hcan', hbd', hdir', hreg'⟩ := ih ram hcan hbd hrestValid
      refine ⟨htot, hcan', hbd', hdir', ?_⟩
      intro r' hr'
      simp only [List.mem_cons] at hr'
      rcases hr' with rfl | hmem
      · refine ⟨hrValid.1, hrValid.2.1, ?_⟩
        simpa [PagedGuestRam.sizeBytes, htot] using hrValid.2.2
      · exact hreg' r' hmem
    | rowhammer _ _ _ _ =>
      obtain ⟨htot, hcan', hbd', hdir', hreg'⟩ := ih ram hcan hbd hrestValid
      refine ⟨htot, hcan', hbd', hdir', ?_⟩
      intro r' hr'
      simp only [List.mem_cons] at hr'
      rcases hr' with rfl | hmem
      · refine ⟨hrValid.1, hrValid.2.1, ?_⟩
        simpa [PagedGuestRam.sizeBytes, htot] using hrValid.2.2
      · exact hreg' r' hmem
    | retention intervalNanos decayMask =>
      simp only
      by_cases hdue : (intervalNanos > 0 && nowNanos >= r.lastRetentionTickNanos + intervalNanos) = true
      · simp only [hdue, ↓reduceIte]
        have htot1 : (ram.writeBytes r.startAddr
            (applyBitFlip (ram.readBytes r.startAddr r.length) decayMask)).totalPages =
            ram.totalPages := writeBytes_totalPages _ _ _
        have hsz1 : (ram.writeBytes r.startAddr
            (applyBitFlip (ram.readBytes r.startAddr r.length) decayMask)).sizeBytes =
            ram.sizeBytes := writeBytes_sizeBytes _ _ _
        have hrest1 : ∀ r' ∈ rest,
            regionRuleParamsValid r'.kind = true ∧ r'.length > 0 ∧
            r'.startAddr + r'.length ≤ (ram.writeBytes r.startAddr
              (applyBitFlip (ram.readBytes r.startAddr r.length) decayMask)).sizeBytes := by
          intro r' hr'
          rw [hsz1]
          exact hrestValid r' hr'
        obtain ⟨htot2, hcan2, hbd2, hdir2, hreg2⟩ := ih _
          (writeBytes_pagesCanonical _ _ _ hcan)
          (writeBytes_backedPagesDirty _ _ _ hbd)
          hrest1
        refine ⟨htot2.trans htot1, hcan2, hbd2,
          fun q hq => hdir2 q (dirty_mem_writeBytes_of_mem _ _ _ hq), ?_⟩
        intro r' hr'
        simp only [List.mem_cons] at hr'
        rcases hr' with rfl | hmem
        · refine ⟨by simpa [hk] using hrValid.1, hrValid.2.1, ?_⟩
          simpa [PagedGuestRam.sizeBytes, htot2, htot1] using hrValid.2.2
        · exact hreg2 r' hmem
      · simp only [hdue, Bool.false_eq_true, ↓reduceIte]
        obtain ⟨htot, hcan', hbd', hdir', hreg'⟩ := ih ram hcan hbd hrestValid
        refine ⟨htot, hcan', hbd', hdir', ?_⟩
        intro r' hr'
        simp only [List.mem_cons] at hr'
        rcases hr' with rfl | hmem
        · refine ⟨hrValid.1, hrValid.2.1, ?_⟩
          simpa [PagedGuestRam.sizeBytes, htot] using hrValid.2.2
        · exact hreg' r' hmem

/-! ## Section 4: 6-part `StepMachine` -/

/-! ### Part 1: Rules and State -/

/-- Policy knobs governing atomic batch execution. -/
structure Rules where
  /-- Weakened knob: when `true`, permits non-atomic prefix commits when a later
  action in a batch fails validation (violating `AllOrNothing` atomicity). -/
  allowPartialBatchCommit : Bool := false
  deriving DecidableEq, Repr

/-- Weakened rule set permitting partial batch commits before full batch validation. -/
def partialBatchCommitRules : Rules := { allowPartialBatchCommit := true }

/-- Complete state of the fault-aware 4 KiB page-granular memory bus. -/
structure State where
  /-- Sparse 4 KiB page-granular guest RAM. -/
  ram : PagedGuestRam
  /-- Installed `memory.access_transform` rules. -/
  accessRules : List MemoryAccessRule := []
  /-- Installed `memory.region_state` fault processes. -/
  regionRules : List MemoryRegionStateRule := []
  /-- Deterministic DRAM rowhammer activation counters (`rowIdx ↦ count`). -/
  rowAccessCounts : List (Nat × Nat) := []
  /-- Active `memory.service` curve, if configured. -/
  serviceConfig : Option MemoryServiceConfig := none
  /-- Deterministic memory service ticket ledger. -/
  serviceLedger : MemoryServiceLedger := {}
  /-- Recorded `memory.ecc_event` log. -/
  eccLog : List MemoryEccRecord := []
  /-- Current virtual timestamp in nanoseconds. -/
  nowNanos : Nat := 0
  /-- Total strict atomic `memory.mutation` batches committed. -/
  committedBatches : Nat := 0
  /-- Total rowhammer victim-row disturbance events triggered. -/
  rowhammerFlips : Nat := 0
  /-- Most recently committed atomic batch outcome, if any. -/
  lastBatch : Option MemoryBatchOutcome := none
  /-- Most recent bus access outcome, if any. -/
  lastAccessOutcome : Option MemoryAccessOutcome := none
  /-- Number of Merkle digest synchronization epochs completed. -/
  merkleEpoch : Nat := 0
  /-- `true` when Merkle page digests are synchronized with the latest RAM mutations. -/
  merkleSynced : Bool := true
  /-- Count of non-atomic partial batch commits (must remain `0` under strict rules). -/
  partialCommitViolations : Nat := 0
  deriving BEq, DecidableEq

/-- Constructs an initial clean zeroed memory bus with `totalPages` 4 KiB pages. -/
def State.init (totalPages : Nat) : State where
  ram := PagedGuestRam.init totalPages
  merkleSynced := true
  partialCommitViolations := 0

/-- Default 4-page (16 KiB) guest RAM bus configuration. -/
def State.defaultInit : State := State.init 4

/-! ### Part 2: Events and Refusals -/

/-- Transitions of the fault-aware guest memory bus. -/
inductive Event where
  /-- Atomically validate and commit a `memory.mutation` batch. -/
  | commitBatch (actions : List MemoryActionSpec)
  /-- Install a persistent `memory.access_transform` rule. -/
  | installAccessRule (rule : MemoryAccessRule)
  /-- Install a stateful `memory.region_state` rule (`failed`, `retention`, `rowhammer`). -/
  | installRegionRule (rule : MemoryRegionStateRule)
  /-- Configure a `memory.service` latency/bandwidth/ops service curve. -/
  | configureService (cfg : MemoryServiceConfig)
  /-- Record a `memory.ecc_event`. -/
  | recordEcc (record : MemoryEccRecord)
  /-- Execute one bus memory access in one of the 6 closed phases. -/
  | memoryAccess (phase : MemoryAccessPhase) (addr : Nat) (len : Nat) (writeData : ByteArray)
  /-- Advance virtual time in nanoseconds (triggers due retention decay). -/
  | advanceTime (deltaNanos : Nat)
  /-- Synchronize Merkle page digests against current `ram`. -/
  | syncMerkle
  deriving BEq, DecidableEq

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Atomic `memory.mutation` batch failed pre-commit validation. -/
  | invalidBatch (err : BatchValidationError)
  /-- Rule range is empty or exceeds guest RAM bounds. -/
  | emptyRegionOrOutOfBounds
  /-- `MemoryAccessMutation` is incompatible with the selected `MemoryAccessPhase`. -/
  | incompatibleAccessClass
  /-- `MemoryAccessMutation` parameters are malformed (e.g., empty or zero mask). -/
  | invalidAccessMutationParams
  /-- `MemoryRegionStateKind` parameters are malformed. -/
  | invalidRegionRuleParams
  /-- `MemoryServiceConfig` has no active constraint or a non-positive rate. -/
  | invalidServiceConfig
  /-- `MemoryEccRecord` targets an out-of-bounds address or invalid visibility. -/
  | invalidEccRecord
  /-- Bus access range is empty or exceeds guest RAM bounds. -/
  | invalidAccessBounds
  /-- Write payload length does not match declared access length. -/
  | writeDataLengthMismatch
  deriving BEq, DecidableEq, Repr

/-! ### Part 3: Guards, Transition Function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .commitBatch actions =>
    if rules.allowPartialBatchCommit then
      actions.isEmpty = false ∧ actions.length ≤ MAX_BATCH_ACTIONS
    else
      validateBatch s.ram.sizeBytes actions = .ok ()
  | .installAccessRule rule =>
    accessMutationCompatible rule.phase rule.mutation = true ∧
    accessMutationParamsValid rule.mutation = true ∧
    rule.length > 0 ∧ rule.startAddr + rule.length ≤ s.ram.sizeBytes
  | .installRegionRule rule =>
    regionRuleParamsValid rule.kind = true ∧
    rule.length > 0 ∧ rule.startAddr + rule.length ≤ s.ram.sizeBytes
  | .configureService cfg =>
    serviceConfigValid cfg = true
  | .recordEcc rec =>
    eccRecordValid s.ram.sizeBytes rec = true
  | .memoryAccess phase addr len writeData =>
    len > 0 ∧ addr + len ≤ s.ram.sizeBytes ∧
    (phase.isWrite = false ∨ writeData.size = len)
  | .advanceTime _ => True
  | .syncMerkle => True

/-- Production guard predicate (`allowPartialBatchCommit = false`). -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard checker parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .commitBatch actions =>
    if rules.allowPartialBatchCommit then
      if actions.isEmpty then .error (.invalidBatch .emptyBatch)
      else if actions.length > MAX_BATCH_ACTIONS then .error (.invalidBatch .tooManyActions)
      else .ok ()
    else
      match validateBatch s.ram.sizeBytes actions with
      | .ok () => .ok ()
      | .error err => .error (.invalidBatch err)
  | .installAccessRule rule =>
    if !accessMutationCompatible rule.phase rule.mutation then
      .error .incompatibleAccessClass
    else if !accessMutationParamsValid rule.mutation then
      .error .invalidAccessMutationParams
    else if rule.length == 0 || rule.startAddr + rule.length > s.ram.sizeBytes then
      .error .emptyRegionOrOutOfBounds
    else
      .ok ()
  | .installRegionRule rule =>
    if !regionRuleParamsValid rule.kind then
      .error .invalidRegionRuleParams
    else if rule.length == 0 || rule.startAddr + rule.length > s.ram.sizeBytes then
      .error .emptyRegionOrOutOfBounds
    else
      .ok ()
  | .configureService cfg =>
    if serviceConfigValid cfg then .ok () else .error .invalidServiceConfig
  | .recordEcc rec =>
    if eccRecordValid s.ram.sizeBytes rec then .ok () else .error .invalidEccRecord
  | .memoryAccess phase addr len writeData =>
    if len == 0 || addr + len > s.ram.sizeBytes then
      .error .invalidAccessBounds
    else if phase.isWrite && writeData.size != len then
      .error .writeDataLengthMismatch
    else
      .ok ()
  | .advanceTime _ => .ok ()
  | .syncMerkle => .ok ()

/-- Production executable guard checker. -/
abbrev check : State → Event → Except Refusal Unit := checkWith {}

/-- Soundness of `checkWith`: every accepted event satisfies `AllowedWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | commitBatch actions =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : rules.allowPartialBatchCommit with
    | true =>
      simp only [hp, ↓reduceIte] at h ⊢
      by_cases hemp : actions.isEmpty = true
      · simp [hemp] at h
      · have hempF : actions.isEmpty = false := by cases h' : actions.isEmpty <;> simp_all
        simp only [hempF, Bool.false_eq_true, ↓reduceIte] at h
        by_cases hlen : actions.length > MAX_BATCH_ACTIONS
        · simp [hlen] at h
        · exact ⟨hempF, Nat.le_of_not_lt hlen⟩
    | false =>
      simp only [hp, Bool.false_eq_true, ↓reduceIte] at h ⊢
      cases hval : validateBatch s.ram.sizeBytes actions with
      | ok u => cases u; rfl
      | error err => simp [hval] at h
  | installAccessRule rule =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hc : accessMutationCompatible rule.phase rule.mutation = true
    · simp only [hc, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hp : accessMutationParamsValid rule.mutation = true
      · simp only [hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        by_cases hb : (rule.length == 0 || rule.startAddr + rule.length > s.ram.sizeBytes) = true
        · simp [hb] at h
        · simp only [Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq, not_or] at hb
          exact ⟨hc, hp, Nat.pos_of_ne_zero hb.1, Nat.le_of_not_lt hb.2⟩
      · have hpF : accessMutationParamsValid rule.mutation = false := by
          cases h' : accessMutationParamsValid rule.mutation <;> simp_all
        simp [hpF] at h
    · have hcF : accessMutationCompatible rule.phase rule.mutation = false := by
        cases h' : accessMutationCompatible rule.phase rule.mutation <;> simp_all
      simp [hcF] at h
  | installRegionRule rule =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hp : regionRuleParamsValid rule.kind = true
    · simp only [hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hb : (rule.length == 0 || rule.startAddr + rule.length > s.ram.sizeBytes) = true
      · simp [hb] at h
      · simp only [Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq, not_or] at hb
        exact ⟨hp, Nat.pos_of_ne_zero hb.1, Nat.le_of_not_lt hb.2⟩
    · have hpF : regionRuleParamsValid rule.kind = false := by
        cases h' : regionRuleParamsValid rule.kind <;> simp_all
      simp [hpF] at h
  | configureService cfg =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hcfg : serviceConfigValid cfg with
    | true => rfl
    | false => simp [hcfg] at h
  | recordEcc rec =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hecc : eccRecordValid s.ram.sizeBytes rec with
    | true => rfl
    | false => simp [hecc] at h
  | memoryAccess phase addr len writeData =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hb : (len == 0 || addr + len > s.ram.sizeBytes) = true
    · simp [hb] at h
    · simp only [hb, Bool.false_eq_true, ↓reduceIte] at h
      simp only [Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq, not_or] at hb
      refine ⟨Nat.pos_of_ne_zero hb.1, Nat.le_of_not_lt hb.2, ?_⟩
      cases hw : phase.isWrite with
      | false => exact .inl rfl
      | true =>
        simp only [hw, Bool.true_and] at h
        by_cases hne : (writeData.size != len) = true
        · simp [hne] at h
        · have heq : writeData.size = len := by
            simp only [bne_iff_ne, ne_eq] at hne
            exact Decidable.of_not_not hne
          exact .inr heq
  | advanceTime _ => trivial
  | syncMerkle => trivial

/-- Production soundness of `check`. -/
theorem check_sound (s : State) (e : Event) (h : check s e = .ok ()) : Allowed s e :=
  checkWith_sound {} s e h

/-- Total transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .commitBatch actions =>
    if rules.allowPartialBatchCommit then
      match applyMutationBatch s.ram actions with
      | .ok outcome =>
        { s with
          ram := outcome.ram
          committedBatches := s.committedBatches + 1
          lastBatch := some outcome
          merkleSynced := false }
      | .error _ =>
        let (ram', maybeErr, outs) := applyMutationBatchPartial s.ram 0 actions
        let violated := maybeErr.isSome && !outs.isEmpty
        { s with
          ram := ram'
          merkleSynced := if outs.isEmpty then s.merkleSynced else false
          partialCommitViolations :=
            s.partialCommitViolations + (if violated then 1 else 0) }
    else
      match applyMutationBatch s.ram actions with
      | .ok outcome =>
        { s with
          ram := outcome.ram
          committedBatches := s.committedBatches + 1
          lastBatch := some outcome
          merkleSynced := false }
      | .error _ => s
  | .installAccessRule rule =>
    { s with accessRules := rule :: s.accessRules }
  | .installRegionRule rule =>
    { s with regionRules := { rule with lastRetentionTickNanos := s.nowNanos } :: s.regionRules }
  | .configureService cfg =>
    { s with serviceConfig := some cfg }
  | .recordEcc rec =>
    { s with eccLog := rec :: s.eccLog }
  | .memoryAccess phase addr len writeData =>
    let ledger' := match s.serviceConfig with
      | none => s.serviceLedger
      | some cfg => s.serviceLedger.charge cfg phase len
    let (ramRh, counts', flips') :=
      applyRowhammerRules s.ram s.rowAccessCounts s.rowhammerFlips addr len s.regionRules
    let rhMutated := flips' != s.rowhammerFlips
    match findFailedRegionPolicy addr len s.regionRules with
    | some .accessError =>
      { s with
        ram := ramRh
        rowAccessCounts := counts'
        rowhammerFlips := flips'
        serviceLedger := ledger'
        lastAccessOutcome := some .accessError
        merkleSynced := if rhMutated then false else s.merkleSynced }
    | some (.exception vec) =>
      { s with
        ram := ramRh
        rowAccessCounts := counts'
        rowhammerFlips := flips'
        serviceLedger := ledger'
        lastAccessOutcome := some (.exception vec)
        merkleSynced := if rhMutated then false else s.merkleSynced }
    | _ =>
      let matchedMut := (findMatchingAccessRule phase addr len s.accessRules).map (·.mutation)
      let (ramFinal, outcome, mutated) :=
        applyAccessMutation ramRh phase addr len writeData matchedMut
      { s with
        ram := ramFinal
        rowAccessCounts := counts'
        rowhammerFlips := flips'
        serviceLedger := ledger'
        lastAccessOutcome := some outcome
        merkleSynced := if mutated || rhMutated then false else s.merkleSynced }
  | .advanceTime deltaNanos =>
    let nextNow := s.nowNanos + deltaNanos
    let (ram', rules') := applyRetentionDecay s.ram nextNow s.regionRules
    { s with
      ram := ram'
      regionRules := rules'
      nowNanos := nextNow
      merkleSynced := if ram' == s.ram then s.merkleSynced else false }
  | .syncMerkle =>
    { s with
      merkleEpoch := s.merkleEpoch + 1
      merkleSynced := true }

/-- Production transition function (`allowPartialBatchCommit = false`). -/
abbrev apply : State → Event → State := applyWith {}

/-- Parameterized `StepMachine` instance. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `StepMachine` instance. -/
abbrev machine : StepMachine State Event Refusal := machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop := (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop := machine.step

/-! ### Part 4: Inductive Invariant (`Inv`) -/

/-- Inductive safety invariant for the strict fault-aware memory bus. -/
structure Inv (s : State) : Prop where
  /-- Zero non-atomic partial batch commits have ever occurred (`AllOrNothing`). -/
  noPartialCommits : s.partialCommitViolations = 0
  /-- Every installed `memory.access_transform` rule respects strict access-class
  compatibility, parameter well-formedness, and guest RAM bounds. -/
  accessRulesValid : ∀ r ∈ s.accessRules,
    accessMutationCompatible r.phase r.mutation = true ∧
    accessMutationParamsValid r.mutation = true ∧
    r.length > 0 ∧ r.startAddr + r.length ≤ s.ram.sizeBytes
  /-- Every installed `memory.region_state` rule has valid parameters and lies in bounds. -/
  regionRulesValid : ∀ r ∈ s.regionRules,
    regionRuleParamsValid r.kind = true ∧
    r.length > 0 ∧ r.startAddr + r.length ≤ s.ram.sizeBytes
  /-- Any configured `memory.service` curve satisfies `serviceConfigValid`. -/
  serviceValid : ∀ cfg, s.serviceConfig = some cfg → serviceConfigValid cfg = true
  /-- Every recorded `memory.ecc_event` targets an in-bounds address with valid visibility. -/
  eccLogValid : ∀ rec ∈ s.eccLog, eccRecordValid s.ram.sizeBytes rec = true
  /-- Every sparse-backed page has canonical 4096-byte length. -/
  pagesCanonical : ∀ entry ∈ s.ram.pages, entry.2.size = PAGE_BYTES
  /-- Every sparse-backed page index is recorded in `ram.dirtyPages`. -/
  backedPagesDirty : ∀ entry ∈ s.ram.pages, entry.1 ∈ s.ram.dirtyPages
  /-- Every page reported in `lastBatch.dirtyPages` is recorded in `ram.dirtyPages`. -/
  lastBatchDirtyCovered : ∀ b, s.lastBatch = some b →
    ∀ p ∈ b.dirtyPages, p ∈ s.ram.dirtyPages

/-- The initial state `State.init n` satisfies `Inv`. -/
theorem Inv.init (n : Nat) : Inv (State.init n) where
  noPartialCommits := rfl
  accessRulesValid := fun _ h => nomatch h
  regionRulesValid := fun _ h => nomatch h
  serviceValid := fun _ h => nomatch h
  eccLogValid := fun _ h => nomatch h
  pagesCanonical := fun _ h => nomatch h
  backedPagesDirty := fun _ h => nomatch h
  lastBatchDirtyCovered := fun _ h => nomatch h

/-- Every strict step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  simp only [machine, machineWith] at hallow ⊢
  cases e with
  | commitBatch actions =>
    simp only [AllowedWith, applyWith, Bool.false_eq_true, ↓reduceIte] at hallow ⊢
    unfold applyMutationBatch
    simp only [bind, Except.bind, hallow, pure, Except.pure]
    have htot : (applyActionsList s.ram actions).1.totalPages = s.ram.totalPages :=
      applyActionsList_totalPages s.ram actions
    have hsz : (applyActionsList s.ram actions).1.sizeBytes = s.ram.sizeBytes := by
      simp [PagedGuestRam.sizeBytes, htot]
    refine
      { noPartialCommits := hinv.noPartialCommits
        accessRulesValid := fun r hr => by
          simpa [buildBatchOutcome, hsz] using hinv.accessRulesValid r hr
        regionRulesValid := fun r hr => by
          simpa [buildBatchOutcome, hsz] using hinv.regionRulesValid r hr
        serviceValid := hinv.serviceValid
        eccLogValid := fun rec hrec => by
          simpa [buildBatchOutcome, hsz] using hinv.eccLogValid rec hrec
        pagesCanonical := applyActionsList_pagesCanonical s.ram actions hinv.pagesCanonical
        backedPagesDirty := applyActionsList_backedPagesDirty s.ram actions hinv.backedPagesDirty
        lastBatchDirtyCovered := fun b hb p hp => by
          simp only [Option.some.injEq] at hb
          subst hb
          simp only [buildBatchOutcome] at hp ⊢
          rcases mem_foldl_mergeDirtyPages_elim [] _ hp with hnil | ⟨o, ho, hpo⟩
          · cases hnil
          · exact applyActionsList_outcomes_dirty_in_ram s.ram actions o ho p hpo }
  | installAccessRule rule =>
    simp only [AllowedWith, applyWith] at hallow ⊢
    refine
      { noPartialCommits := hinv.noPartialCommits
        accessRulesValid := fun r hr => by
          simp only [List.mem_cons] at hr
          rcases hr with rfl | hold
          · exact hallow
          · exact hinv.accessRulesValid r hold
        regionRulesValid := hinv.regionRulesValid
        serviceValid := hinv.serviceValid
        eccLogValid := hinv.eccLogValid
        pagesCanonical := hinv.pagesCanonical
        backedPagesDirty := hinv.backedPagesDirty
        lastBatchDirtyCovered := hinv.lastBatchDirtyCovered }
  | installRegionRule rule =>
    simp only [AllowedWith, applyWith] at hallow ⊢
    refine
      { noPartialCommits := hinv.noPartialCommits
        accessRulesValid := hinv.accessRulesValid
        regionRulesValid := fun r hr => by
          simp only [List.mem_cons] at hr
          rcases hr with rfl | hold
          · exact hallow
          · exact hinv.regionRulesValid r hold
        serviceValid := hinv.serviceValid
        eccLogValid := hinv.eccLogValid
        pagesCanonical := hinv.pagesCanonical
        backedPagesDirty := hinv.backedPagesDirty
        lastBatchDirtyCovered := hinv.lastBatchDirtyCovered }
  | configureService cfg =>
    simp only [AllowedWith, applyWith] at hallow ⊢
    refine
      { noPartialCommits := hinv.noPartialCommits
        accessRulesValid := hinv.accessRulesValid
        regionRulesValid := hinv.regionRulesValid
        serviceValid := fun cfg' hcfg' => by
          simp only [Option.some.injEq] at hcfg'
          subst hcfg'
          exact hallow
        eccLogValid := hinv.eccLogValid
        pagesCanonical := hinv.pagesCanonical
        backedPagesDirty := hinv.backedPagesDirty
        lastBatchDirtyCovered := hinv.lastBatchDirtyCovered }
  | recordEcc rec =>
    simp only [AllowedWith, applyWith] at hallow ⊢
    refine
      { noPartialCommits := hinv.noPartialCommits
        accessRulesValid := hinv.accessRulesValid
        regionRulesValid := hinv.regionRulesValid
        serviceValid := hinv.serviceValid
        eccLogValid := fun rec' hrec' => by
          simp only [List.mem_cons] at hrec'
          rcases hrec' with rfl | hold
          · exact hallow
          · exact hinv.eccLogValid rec' hold
        pagesCanonical := hinv.pagesCanonical
        backedPagesDirty := hinv.backedPagesDirty
        lastBatchDirtyCovered := hinv.lastBatchDirtyCovered }
  | memoryAccess phase addr len writeData =>
    simp only [applyWith]
    have hrh := applyRowhammerRules_ram_props s.ram s.rowAccessCounts s.rowhammerFlips
      addr len s.regionRules hinv.pagesCanonical hinv.backedPagesDirty
    rcases hrh with ⟨htotRh, hcanRh, hbdRh, hdirRh⟩
    have hszRh :
        (applyRowhammerRules s.ram s.rowAccessCounts s.rowhammerFlips addr len s.regionRules).1.sizeBytes =
        s.ram.sizeBytes := by
      simp [PagedGuestRam.sizeBytes, htotRh]
    cases findFailedRegionPolicy addr len s.regionRules with
    | some policy =>
      cases policy with
      | accessError =>
        exact
          { noPartialCommits := hinv.noPartialCommits
            accessRulesValid := fun r hr => by rw [hszRh]; exact hinv.accessRulesValid r hr
            regionRulesValid := fun r hr => by rw [hszRh]; exact hinv.regionRulesValid r hr
            serviceValid := hinv.serviceValid
            eccLogValid := fun rec hrec => by rw [hszRh]; exact hinv.eccLogValid rec hrec
            pagesCanonical := hcanRh
            backedPagesDirty := hbdRh
            lastBatchDirtyCovered := fun b hb p hp =>
              hdirRh p (hinv.lastBatchDirtyCovered b hb p hp) }
      | exception _ =>
        exact
          { noPartialCommits := hinv.noPartialCommits
            accessRulesValid := fun r hr => by rw [hszRh]; exact hinv.accessRulesValid r hr
            regionRulesValid := fun r hr => by rw [hszRh]; exact hinv.regionRulesValid r hr
            serviceValid := hinv.serviceValid
            eccLogValid := fun rec hrec => by rw [hszRh]; exact hinv.eccLogValid rec hrec
            pagesCanonical := hcanRh
            backedPagesDirty := hbdRh
            lastBatchDirtyCovered := fun b hb p hp =>
              hdirRh p (hinv.lastBatchDirtyCovered b hb p hp) }
      | corrected _ =>
        have hacc := applyAccessMutation_ram_props
          (applyRowhammerRules s.ram s.rowAccessCounts s.rowhammerFlips addr len s.regionRules).1
          phase addr len writeData
          ((findMatchingAccessRule phase addr len s.accessRules).map (·.mutation)) hcanRh hbdRh
        rcases hacc with ⟨htotAcc, hcanAcc, hbdAcc, hdirAcc⟩
        have hszAcc : (applyAccessMutation
            (applyRowhammerRules s.ram s.rowAccessCounts s.rowhammerFlips addr len s.regionRules).1
            phase addr len writeData
            ((findMatchingAccessRule phase addr len s.accessRules).map (·.mutation))).1.sizeBytes =
            s.ram.sizeBytes := by
          simp [PagedGuestRam.sizeBytes, htotAcc, htotRh]
        exact
          { noPartialCommits := hinv.noPartialCommits
            accessRulesValid := fun r hr => by rw [hszAcc]; exact hinv.accessRulesValid r hr
            regionRulesValid := fun r hr => by rw [hszAcc]; exact hinv.regionRulesValid r hr
            serviceValid := hinv.serviceValid
            eccLogValid := fun rec hrec => by rw [hszAcc]; exact hinv.eccLogValid rec hrec
            pagesCanonical := hcanAcc
            backedPagesDirty := hbdAcc
            lastBatchDirtyCovered := fun b hb p hp =>
              hdirAcc p (hdirRh p (hinv.lastBatchDirtyCovered b hb p hp)) }
    | none =>
      have hacc := applyAccessMutation_ram_props
        (applyRowhammerRules s.ram s.rowAccessCounts s.rowhammerFlips addr len s.regionRules).1
        phase addr len writeData
        ((findMatchingAccessRule phase addr len s.accessRules).map (·.mutation)) hcanRh hbdRh
      rcases hacc with ⟨htotAcc, hcanAcc, hbdAcc, hdirAcc⟩
      have hszAcc : (applyAccessMutation
          (applyRowhammerRules s.ram s.rowAccessCounts s.rowhammerFlips addr len s.regionRules).1
          phase addr len writeData
          ((findMatchingAccessRule phase addr len s.accessRules).map (·.mutation))).1.sizeBytes =
          s.ram.sizeBytes := by
        simp [PagedGuestRam.sizeBytes, htotAcc, htotRh]
      exact
        { noPartialCommits := hinv.noPartialCommits
          accessRulesValid := fun r hr => by rw [hszAcc]; exact hinv.accessRulesValid r hr
          regionRulesValid := fun r hr => by rw [hszAcc]; exact hinv.regionRulesValid r hr
          serviceValid := hinv.serviceValid
          eccLogValid := fun rec hrec => by rw [hszAcc]; exact hinv.eccLogValid rec hrec
          pagesCanonical := hcanAcc
          backedPagesDirty := hbdAcc
          lastBatchDirtyCovered := fun b hb p hp =>
            hdirAcc p (hdirRh p (hinv.lastBatchDirtyCovered b hb p hp)) }
  | advanceTime deltaNanos =>
    simp only [applyWith]
    have hret := applyRetentionDecay_props s.ram (s.nowNanos + deltaNanos) s.regionRules
      hinv.pagesCanonical hinv.backedPagesDirty hinv.regionRulesValid
    rcases hret with ⟨htot, hcan', hbd', hdir', hreg'⟩
    have hsz : (applyRetentionDecay s.ram (s.nowNanos + deltaNanos) s.regionRules).1.sizeBytes =
        s.ram.sizeBytes := by
      simp [PagedGuestRam.sizeBytes, htot]
    exact
      { noPartialCommits := hinv.noPartialCommits
        accessRulesValid := fun r hr => by rw [hsz]; exact hinv.accessRulesValid r hr
        regionRulesValid := hreg'
        serviceValid := hinv.serviceValid
        eccLogValid := fun rec hrec => by rw [hsz]; exact hinv.eccLogValid rec hrec
        pagesCanonical := hcan'
        backedPagesDirty := hbd'
        lastBatchDirtyCovered := fun b hb p hp =>
          hdir' p (hinv.lastBatchDirtyCovered b hb p hp) }
  | syncMerkle =>
    simp only [applyWith]
    exact
      { noPartialCommits := hinv.noPartialCommits
        accessRulesValid := hinv.accessRulesValid
        regionRulesValid := hinv.regionRulesValid
        serviceValid := hinv.serviceValid
        eccLogValid := hinv.eccLogValid
        pagesCanonical := hinv.pagesCanonical
        backedPagesDirty := hinv.backedPagesDirty
        lastBatchDirtyCovered := hinv.lastBatchDirtyCovered }

/-! ### Part 5: Safety and Reachability Theorems -/

/-- Every state reachable from `State.init n` under the strict bus machine satisfies `Inv`. -/
theorem Inv.reach {n : Nat} {s : State} (r : Star MemoryFaultBus.step (State.init n) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init n)

/-- Any strict `memory.mutation` batch that fails validation returns `.error` and leaves
guest RAM completely untouched across `applyMutationBatch`, `StepMachine.attempt`, and `apply`. -/
theorem allOrNothing_rollback_preserves_ram (s : State) (actions : List MemoryActionSpec)
    (err : BatchValidationError)
    (hfail : validateBatch s.ram.sizeBytes actions = .error err) :
    applyMutationBatch s.ram actions = .error err ∧
    (machine.attempt s (.commitBatch actions)).2.ram = s.ram ∧
    (apply s (.commitBatch actions)).ram = s.ram := by
  have happ : applyMutationBatch s.ram actions = .error err := by
    unfold applyMutationBatch
    simp [bind, Except.bind, hfail]
  refine ⟨happ, ?_, ?_⟩
  · simp [StepMachine.attempt, machine, machineWith, checkWith, hfail]
  · simp [apply, applyWith, happ]

/-- Write-only access mutations (`lostWrite` and `tornWrite`) are always rejected
on every read phase (`fetch`, `cpuLoad`, `dmaRead`, `pageTableWalk`). -/
theorem access_class_compatibility_enforced (s : State) (rule : MemoryAccessRule)
    (hread : rule.phase.isRead = true)
    (hwriteOnly : rule.mutation = .lostWrite ∨ ∃ k, rule.mutation = .tornWrite k) :
    checkWith {} s (.installAccessRule rule) = .error .incompatibleAccessClass := by
  have hnotWrite : rule.phase.isWrite = false := by
    cases hp : rule.phase <;>
      simp [hp, MemoryAccessPhase.isRead, MemoryAccessPhase.isWrite] at hread ⊢
  have hincompat : accessMutationCompatible rule.phase rule.mutation = false := by
    rcases hwriteOnly with hlw | ⟨k, htw⟩
    · rw [hlw]
      exact hnotWrite
    · rw [htw]
      exact hnotWrite
  simp [checkWith, hincompat]

/-- Read-only corruption (`readCorrupt`) is always rejected on write phases (`cpuStore`,
`dmaWrite`). -/
theorem readCorrupt_rejected_on_write_phases (s : State) (rule : MemoryAccessRule)
    (hwrite : rule.phase.isWrite = true) (mask : ByteArray)
    (hmut : rule.mutation = .readCorrupt mask) :
    checkWith {} s (.installAccessRule rule) = .error .incompatibleAccessClass := by
  have hnotRead : rule.phase.isRead = false := by
    cases hp : rule.phase <;>
      simp [hp, MemoryAccessPhase.isRead, MemoryAccessPhase.isWrite] at hwrite ⊢
  simp [checkWith, hmut, accessMutationCompatible, hnotRead]

/-! #### Symbolic byte-read helper for fast kernel-checked witnesses -/

private theorem readBytes_single_byte (ram : PagedGuestRam) (b : UInt8)
    (hbyte : ram.readByte 0 = b) :
    ram.readBytes 0 1 = ByteArray.mk #[b] := by
  unfold PagedGuestRam.readBytes mkBytes
  congr 1
  apply Array.ext
  · simp
  · intro i hi1 hi2
    have hi0 : i = 0 := by simp at hi2; omega
    subst hi0
    simp [hbyte]

private theorem defaultInit_readByte_zero : State.defaultInit.ram.readByte 0 = 0 := by
  simp [State.defaultInit, State.init, PagedGuestRam.init, PagedGuestRam.readByte,
    PagedGuestRam.readPage, assocLookup, byteAtOrZero_zeroPage]

private theorem flip_byte0_ram_readByte_zero :
    let act : MemoryActionSpec := {
      address := 0
      length := 1
      isGva := false
      isExecutable := false
      transform := .bitFlip (ByteArray.mk #[0xFF])
      writable := true
    }
    (applySingleAction State.defaultInit.ram act).1.readByte 0 = 0xFF := by
  intro act
  have hbefore : State.defaultInit.ram.readBytes 0 1 = ByteArray.mk #[0] :=
    readBytes_single_byte State.defaultInit.ram 0 defaultInit_readByte_zero
  have hafter : applyActionTransform (ByteArray.mk #[0]) act.transform = ByteArray.mk #[0xFF] := by
    decide
  have htouch : PagedGuestRam.touchedPages 0 (ByteArray.mk #[0xFF]).size = [0] := rfl
  simp only [act, applySingleAction, hbefore, hafter, PagedGuestRam.writeBytes, htouch,
    List.foldl_cons, List.foldl_nil]
  change (State.defaultInit.ram.writePage 0
      (PagedGuestRam.overlayPage (State.defaultInit.ram.readPage 0) 0 0
        (ByteArray.mk #[0xFF]))).readByte (0 * PAGE_BYTES + 0) = 0xFF
  rw [readByte_writePage_same _ 0 _ (by decide : 0 < PAGE_BYTES)]
  unfold PagedGuestRam.overlayPage
  rw [byteAtOrZero_mkBytes (by decide : 0 < PAGE_BYTES)]
  decide

/-- Reachability of committing a valid atomic `memory.mutation` batch (mutating guest RAM,
marking page 0 dirty, requiring TB invalidation) and synchronizing Merkle page digests. -/
theorem can_reach_mutated_and_merkle_updated :
    CanReach step
      (fun s =>
        s.committedBatches = 1 ∧
        s.merkleEpoch = 1 ∧
        s.merkleSynced = true ∧
        0 ∈ s.ram.dirtyPages ∧
        s.ram.readBytes 0 1 = ByteArray.mk #[0xFF] ∧
        s.ram.readBytes 0 1 ≠ State.defaultInit.ram.readBytes 0 1 ∧
        s.ram.toMerklePageDigests.length = s.ram.totalPages ∧
        (∃ d, s.ram.pageDigest 0 = .ok d ∧ d.digest.bytes.size = 32))
      State.defaultInit := by
  let act : MemoryActionSpec := {
    address := 0
    length := 1
    isGva := false
    isExecutable := false
    transform := .bitFlip (ByteArray.mk #[0xFF])
    writable := true
  }
  let e1 : Event := .commitBatch [act]
  let e2 : Event := .syncMerkle
  have hchk1 : check State.defaultInit e1 = .ok () := rfl
  have hall1 : Allowed State.defaultInit e1 := check_sound State.defaultInit e1 hchk1
  let s1 := apply State.defaultInit e1
  have hstep1 : step State.defaultInit s1 := ⟨e1, hall1, rfl⟩
  let s2 := apply s1 e2
  have hstep2 : step s1 s2 := ⟨e2, trivial, rfl⟩
  have hreach : Star step State.defaultInit s2 := Star.tail (Star.single hstep1) hstep2
  have hval : validateBatch State.defaultInit.ram.sizeBytes [act] = .ok () := rfl
  have hbatchOk : applyMutationBatch State.defaultInit.ram [act] =
      .ok (buildBatchOutcome (applyActionsList State.defaultInit.ram [act]).1
        (applyActionsList State.defaultInit.ram [act]).2) := by
    unfold applyMutationBatch
    simp [bind, Except.bind, hval, pure, Except.pure]
  have hramEq : s2.ram = (applySingleAction State.defaultInit.ram act).1 := by
    simp only [s2, s1, e2, e1, applyWith, Bool.false_eq_true, ↓reduceIte, hbatchOk,
      buildBatchOutcome, applyActionsList]
  have hbyte0 : s2.ram.readBytes 0 1 = ByteArray.mk #[0xFF] := by
    rw [hramEq]
    exact readBytes_single_byte _ 0xFF flip_byte0_ram_readByte_zero
  have hdef0 : State.defaultInit.ram.readBytes 0 1 = ByteArray.mk #[0] :=
    readBytes_single_byte State.defaultInit.ram 0 defaultInit_readByte_zero
  have hdirty0 : 0 ∈ s2.ram.dirtyPages := by
    have hcov := dirty_pages_cover_mutated State.defaultInit.ram [act] _ hbatchOk act
      (List.mem_cons_self ..) 0 (by decide : 0 ∈ PagedGuestRam.touchedPages 0 1)
    rw [hramEq]
    simpa [buildBatchOutcome, applyActionsList] using hcov.2
  refine ⟨s2, hreach, ?_, ?_, ?_, hdirty0, hbyte0, ?_, s2.ram.toMerklePageDigests_length,
    s2.ram.pageDigest_isOk 0⟩
  · simp only [s2, s1, e2, e1, applyWith, Bool.false_eq_true, ↓reduceIte, hbatchOk]
    rfl
  · simp only [s2, s1, e2, e1, applyWith, Bool.false_eq_true, ↓reduceIte, hbatchOk]
    rfl
  · simp only [s2, e2, applyWith]
  · rw [hbyte0, hdef0]
    decide

/-! ### Part 6: Weakened-Rules Counterexample -/

/-- Under `partialBatchCommitRules` (`allowPartialBatchCommit = true`), a 2-action batch
whose 1st action flips byte 0 in writable RAM and whose 2nd action targets read-only memory
(`writable = false`) mutates RAM from action 1, leaves `partialCommitViolations = 1`, and
violates `Inv`. -/
theorem partialBatchCommit_corrupts_atomicity :
    ∃ s, Star (stepWith partialBatchCommitRules) State.defaultInit s ∧
      s.ram.readBytes 0 1 = ByteArray.mk #[0xFF] ∧
      s.ram.readBytes 0 1 ≠ State.defaultInit.ram.readBytes 0 1 ∧
      s.partialCommitViolations = 1 ∧
      ¬ Inv s := by
  let act1 : MemoryActionSpec := {
    address := 0
    length := 1
    isGva := false
    isExecutable := false
    transform := .bitFlip (ByteArray.mk #[0xFF])
    writable := true
  }
  let act2 : MemoryActionSpec := {
    address := 1
    length := 1
    isGva := false
    isExecutable := false
    transform := .bitFlip (ByteArray.mk #[0x01])
    writable := false
  }
  let e : Event := .commitBatch [act1, act2]
  have hchk : checkWith partialBatchCommitRules State.defaultInit e = .ok () := rfl
  have hall : AllowedWith partialBatchCommitRules State.defaultInit e :=
    checkWith_sound partialBatchCommitRules State.defaultInit e hchk
  let sf := applyWith partialBatchCommitRules State.defaultInit e
  have hreach : Star (stepWith partialBatchCommitRules) State.defaultInit sf :=
    Star.single ⟨e, hall, rfl⟩
  have hfail : validateBatch State.defaultInit.ram.sizeBytes [act1, act2] =
      .error (.readOnlyTarget 1) := by
    simp [validateBatch, validateBatchAux, validateAction, State.defaultInit, State.init,
      PagedGuestRam.init, PagedGuestRam.sizeBytes, PAGE_BYTES, MAX_BATCH_ACTIONS, act1, act2,
      bind, Except.bind, ByteArray.size]
  have hval1 : validateAction State.defaultInit.ram.sizeBytes 0 act1 = .ok () := by
    simp [validateAction, State.defaultInit, State.init, PagedGuestRam.init,
      PagedGuestRam.sizeBytes, PAGE_BYTES, act1, ByteArray.size]
  have hsz1 : (applySingleAction State.defaultInit.ram act1).1.sizeBytes =
      State.defaultInit.ram.sizeBytes := by
    simp [applySingleAction, writeBytes_sizeBytes]
  have hval2 : validateAction (applySingleAction State.defaultInit.ram act1).1.sizeBytes 1 act2 =
      .error (.readOnlyTarget 1) := by
    rw [hsz1]
    simp [validateAction, State.defaultInit, State.init, PagedGuestRam.init,
      PagedGuestRam.sizeBytes, PAGE_BYTES, act2]
  have hpartial : applyMutationBatchPartial State.defaultInit.ram 0 [act1, act2] =
      ((applySingleAction State.defaultInit.ram act1).1,
        some (.readOnlyTarget 1),
        [(applySingleAction State.defaultInit.ram act1).2]) := by
    simp [applyMutationBatchPartial, hval1, hval2]
  have hbatchErr : applyMutationBatch State.defaultInit.ram [act1, act2] =
      .error (.readOnlyTarget 1) := by
    unfold applyMutationBatch
    simp [bind, Except.bind, hfail]
  have hramEq : sf.ram = (applySingleAction State.defaultInit.ram act1).1 := by
    simp only [sf, e, applyWith, partialBatchCommitRules, ↓reduceIte, hbatchErr, hpartial]
  have hviol : sf.partialCommitViolations = 1 := by
    simp only [sf, e, applyWith, partialBatchCommitRules, ↓reduceIte, hbatchErr, hpartial]
    rfl
  have hbyte0 : sf.ram.readBytes 0 1 = ByteArray.mk #[0xFF] := by
    rw [hramEq]
    exact readBytes_single_byte _ 0xFF flip_byte0_ram_readByte_zero
  have hdef0 : State.defaultInit.ram.readBytes 0 1 = ByteArray.mk #[0] :=
    readBytes_single_byte State.defaultInit.ram 0 defaultInit_readByte_zero
  refine ⟨sf, hreach, hbyte0, ?_, hviol, ?_⟩
  · rw [hbyte0, hdef0]
    decide
  · intro hinv
    have hzero := hinv.noPartialCommits
    omega

end Crucible.Cpu.MemoryFaultBus
