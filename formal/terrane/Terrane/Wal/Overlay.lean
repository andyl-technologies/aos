import Terrane.Wal.Segment

/-!
# L0 + L1 Overlay, Per-Segment Provenance Attribution, and Silent WAL-Gap Freedom

Readers combine the compacted L1 manifest (which records each writer's last
compacted `(seq, walHash)` watermark) with the writer's validated L0 WAL
segments starting strictly after `watermark.seq`.

## Preserving Per-Segment Provenance (`AttributedEntry`)

`scanWriterChain` NEVER strips segment provenance: each emitted
`AttributedEntry` carries the enclosing verified segment's `(domain, writerId,
seq, segmentHash, serverCreatedAt, token, signer)` alongside the entry's
bounded `effectiveAttestedAt := min entry.attestedAt serverCreatedAt`, allowing
Layer 3 (`Terrane.Provenance`) to derive `origin.*` labels directly from each
segment's verified issuer-signed root token claims.

## Separating Transient Gaps from Adversarial Corruption (`OverlayResult`)

`OverlayResult` distinguishes three outcomes:

* `.ok entries tip`: contiguous, gap-free, hash-chained suffix `[wm.seq + 1 .. tip.seq]`.
* `.gapDetected writer expectedSeq`: a missing sequence number (`head.seq > expected`)
  — caller reloads the latest L1 manifest.
* `.corruptChain writer seq reason`:
  * `.equivocation`: duplicate `seq` with conflicting `segmentHash` (forking writer);
  * `.brokenPrevHash`: segment at `expectedSeq` carries wrong `prevWalHash`.
  Corrupt chains quarantine/isolate the offending writer instead of triggering
  an infinite L1 reload loop!

## Boundary Note: Empty-L0 Tail Trimming

If L1 advanced from `wm₀` to `wm₁` (`wm₀.seq < wm₁.seq`), GC trimmed all WAL
segments `≤ wm₁.seq`, AND the writer has appended **zero** new segments after
`wm₁.seq`, then L0 listing returns `[]` and `scanWriterChain` alone observes
an empty pending list (`.ok [] wm₀`). That empty-L0 tail-trimming case is NOT
detected by L0 chain continuity alone; it is closed orthogonally by:
1. L1 snapshot freshness (`Provenance.checkFreshness` with short-TTL Timestamp
   or monotonic floor), AND
2. GC grace horizon (`Collect.Catalog.catalog_gc_no_silent_wal_gap`: WALs
   compacted within `grace > reader_ttl + list_lag` are never deleted!).

## Theorems

* `scanWriterChain_contiguous`: `.ok` implies a contiguous `HashChained` suffix
  where every `AttributedEntry` comes from a verified segment in the chain.
* `silent_wal_gap_freedom`: any observed pending segment above a missing `gap`
  deterministically prevents `.ok` (returning `.gapDetected` or `.corruptChain`).
* `equivocation_detected_not_gap`: two conflicting segments at the same `seq`
  deterministically return `.corruptChain _ _ .equivocation` (never `.ok` and
  never misclassified as a transient reloadable gap!).
* `stale_l1_trimmed_wal_detected`: stale `wm₀` + trimmed WAL + live next segment
  `wm₁.seq + 1` deterministically returns `.gapDetected`, and reloading to `wm₁`
  restores gap-free `.ok` scanning with full provenance attribution.
-/

namespace Terrane.Wal

open Terrane.Domains (Domain)

/-- Per-writer compacted watermark stored inside an L1 manifest.
`(0, genesisHash)` represents a writer with no compacted segments yet. -/
structure Watermark where
  /-- Highest WAL segment sequence number folded into L1 (`0` if none). -/
  seq : Nat
  /-- `segmentHash` of segment `seq` (`genesisHash` if `seq = 0`). -/
  walHash : Digest
  deriving DecidableEq, Repr

/-- Initial watermark before any segment has been compacted. -/
def Watermark.empty : Watermark := ⟨0, genesisHash⟩

/-- A WAL entry carrying the full verified provenance of its enclosing segment. -/
structure AttributedEntry where
  domain : Domain
  writerId : Bytes
  seq : Nat
  segmentHash : Digest
  serverCreatedAt : Nat
  token : Authz.Token
  signer : Bytes
  entry : WalEntry
  /-- Bounded attestation timestamp `min entry.attestedAt serverCreatedAt`. -/
  effectiveAttestedAt : Nat
  deriving DecidableEq, Repr

/-- Attaches a pulled segment's verified provenance to every entry it contains. -/
def attributeSegment (ps : PulledSegment) : List AttributedEntry :=
  let h := ps.segment.header
  let sh := segmentHash ps.segment
  ps.segment.entries.map fun e =>
    ⟨h.domain, h.writerId, h.seq, sh, ps.serverCreatedAt, h.token, h.signer, e,
      effectiveAttestedAt e ps.serverCreatedAt⟩

/-- Why a writer's WAL chain was quarantined rather than retried via L1 reload. -/
inductive CorruptReason where
  /-- Duplicate `seq` with conflicting `segmentHash` (equivocating/forking writer),
  including a segment at `wm.seq` whose hash conflicts with `wm.walHash`. -/
  | equivocation
  /-- Segment at `expectedSeq` has `prevWalHash ≠ prev.walHash`. -/
  | brokenPrevHash
  /-- Listed WAL object at `expectedSeq` failed decoding, writer-ID binding, or
  `validateSegment` (object was present, NOT missing!). -/
  | corruptSegment
  deriving DecidableEq, Repr

/-- Outcome of scanning one writer's L0 WAL segments on top of an L1 watermark. -/
inductive OverlayResult where
  /-- Contiguous hash-chained segments validated cleanly up to `tip`, with
  full per-segment provenance preserved on every entry. -/
  | ok (entries : List AttributedEntry) (tip : Watermark)
  /-- Missing sequence number detected: caller MUST reload the L1 manifest. -/
  | gapDetected (writer : Bytes) (expectedSeq : Nat)
  /-- Adversarial/corrupt WAL chain (equivocation or broken hash link): caller
  quarantines this writer without looping L1 reloads or stalling other writers. -/
  | corruptChain (writer : Bytes) (seq : Nat) (reason : CorruptReason)
  deriving DecidableEq, Repr

/-- Insertion sort ascending by `segment.header.seq`, deduplicating identical
segments (same `seq` and same `segmentHash`, keeping the earlier
`serverCreatedAt`). Conflicting segments with the same `seq` and different
`segmentHash` are preserved adjacent so equivocation is deterministically
detected. -/
def insertPulledBySeq (ps : PulledSegment) : List PulledSegment → List PulledSegment
  | [] => [ps]
  | hd :: tl =>
    if ps.segment.header.seq < hd.segment.header.seq then
      ps :: hd :: tl
    else if ps.segment.header.seq == hd.segment.header.seq &&
            segmentHash ps.segment == segmentHash hd.segment then
      if ps.serverCreatedAt ≤ hd.serverCreatedAt then ps :: tl else hd :: tl
    else if ps.segment.header.seq == hd.segment.header.seq then
      -- Same seq, distinct hash: keep adjacent so `scanSorted` flags `.equivocation`.
      ps :: hd :: tl
    else
      hd :: insertPulledBySeq ps tl

/-- Sorts pulled segments ascending by `seq` while deduplicating identical
copies and preserving equivocations adjacent. -/
def sortPulledBySeq : List PulledSegment → List PulledSegment
  | [] => []
  | hd :: tl => insertPulledBySeq hd (sortPulledBySeq tl)

/-- Walks sorted, writer-filtered segments strictly above `wm.seq`:
- If two adjacent segments share the same `seq` and the same `segmentHash`,
  drops the duplicate safely and continues.
- If two adjacent segments share the same `seq` and distinct `segmentHash`es,
  returns `.corruptChain writer seq .equivocation`.
- If `seg.header.seq ≠ prev.seq + 1` (gap), returns `.gapDetected writer (prev.seq + 1)`.
- If `seg.header.prevWalHash ≠ prev.walHash`, returns `.corruptChain writer expected .brokenPrevHash`.
- Otherwise attributes entries and advances watermark to `(expected, segmentHash seg)`. -/
def scanSorted (writer : Bytes) (prev : Watermark) (acc : List AttributedEntry) :
    List PulledSegment → OverlayResult
  | [] => .ok acc prev
  | [ps] =>
    let expected := prev.seq + 1
    let seg := ps.segment
    if seg.header.seq != expected then
      .gapDetected writer expected
    else if seg.header.prevWalHash != prev.walHash then
      .corruptChain writer expected .brokenPrevHash
    else
      .ok (acc ++ attributeSegment ps) ⟨expected, segmentHash seg⟩
  | ps :: nextPs :: tl =>
    let expected := prev.seq + 1
    let seg := ps.segment
    if seg.header.seq == nextPs.segment.header.seq then
      if segmentHash seg != segmentHash nextPs.segment then
        .corruptChain writer seg.header.seq .equivocation
      else
        scanSorted writer prev acc (ps :: tl)
    else if seg.header.seq != expected then
      .gapDetected writer expected
    else if seg.header.prevWalHash != prev.walHash then
      .corruptChain writer expected .brokenPrevHash
    else
      scanSorted writer ⟨expected, segmentHash seg⟩ (acc ++ attributeSegment ps) (nextPs :: tl)
termination_by segs => segs.length

/-- Whether `validated` contains a segment for `writer` at `wm.seq` (`0 < wm.seq`)
whose `segmentHash` conflicts with the compacted L1 watermark `wm.walHash`. -/
def hasWatermarkEquivocation (writer : Bytes) (wm : Watermark) (validated : List PulledSegment) : Bool :=
  decide (0 < wm.seq) &&
    validated.any fun ps =>
      ps.segment.header.writerId == writer &&
        ps.segment.header.seq == wm.seq &&
        segmentHash ps.segment != wm.walHash

/-- Scans one writer's validated L0 WAL segments against the L1 watermark `wm`.
First checks for equivocation at `wm.seq` itself (`0 < wm.seq` and
`segmentHash ≠ wm.walHash` → `.corruptChain writer wm.seq .equivocation`), then
filters strictly to `seg.header.writerId == writer` and `wm.seq < seg.header.seq`,
sorts & deduplicates identical copies, and verifies gap-free, equivocation-free
hash-chain continuity while preserving per-segment provenance. -/
def scanWriterChain (writer : Bytes) (wm : Watermark) (validated : List PulledSegment) :
    OverlayResult :=
  if hasWatermarkEquivocation writer wm validated then
    .corruptChain writer wm.seq .equivocation
  else
    let pending :=
      sortPulledBySeq (validated.filter fun ps =>
        ps.segment.header.writerId == writer && decide (wm.seq < ps.segment.header.seq))
    scanSorted writer wm [] pending

/-- Inductive specification of a contiguous, gap-free, hash-chained segment
list starting immediately after `prev` and ending at `tip`. -/
inductive HashChained (writer : Bytes) : Watermark → List PulledSegment → Watermark → Prop where
  | nil (wm : Watermark) : HashChained writer wm [] wm
  | cons {prev tip : Watermark} {ps : PulledSegment} {rest : List PulledSegment} :
      ps.segment.header.writerId = writer →
      ps.segment.header.seq = prev.seq + 1 →
      ps.segment.header.prevWalHash = prev.walHash →
      HashChained writer ⟨prev.seq + 1, segmentHash ps.segment⟩ rest tip →
      HashChained writer prev (ps :: rest) tip

/-- `scanSorted` returns `.ok` only when there is a `HashChained` deduplicated
chain `chain` from `prev` to `tip` whose entries equal `acc ++ chain.flatMap
attributeSegment`, and every segment in `segs` has its `(seq, segmentHash)`
represented in `chain`. -/
theorem scanSorted_ok_sound {writer : Bytes} :
    ∀ (segs : List PulledSegment) (prev tip : Watermark) (acc entries : List AttributedEntry),
      (∀ ps ∈ segs, ps.segment.header.writerId = writer) →
      scanSorted writer prev acc segs = .ok entries tip →
      ∃ chain, HashChained writer prev chain tip ∧
        entries = acc ++ chain.flatMap attributeSegment ∧
        (∀ ps ∈ chain, ps ∈ segs) ∧
        (∀ ps ∈ segs, ∃ ps' ∈ chain,
          ps'.segment.header.seq = ps.segment.header.seq ∧
          segmentHash ps'.segment = segmentHash ps.segment)
  | [], prev, tip, acc, entries, _, ok => by
    simp only [scanSorted, OverlayResult.ok.injEq] at ok
    obtain ⟨rfl, rfl⟩ := ok
    exact ⟨[], .nil prev, by simp, (fun _ h => by cases h), (fun _ h => by cases h)⟩
  | [ps], prev, tip, acc, entries, allWriter, ok => by
    have hW : ps.segment.header.writerId = writer := allWriter ps List.mem_cons_self
    unfold scanSorted at ok
    dsimp only at ok
    split at ok
    · cases ok
    · rename_i hSeqNotNe
      split at ok
      · cases ok
      · rename_i hPrevNotNe
        cases ok
        have hSeq : ps.segment.header.seq = prev.seq + 1 := by simpa using hSeqNotNe
        have hPrev : ps.segment.header.prevWalHash = prev.walHash := by simpa using hPrevNotNe
        exact ⟨[ps], .cons hW hSeq hPrev (.nil _), by simp, fun _ hm => hm,
          fun x hx => ⟨x, hx, rfl, rfl⟩⟩
  | ps :: nextPs :: tl, prev, tip, acc, entries, allWriter, ok => by
    have hW : ps.segment.header.writerId = writer := allWriter ps List.mem_cons_self
    unfold scanSorted at ok
    dsimp only at ok
    split at ok
    · rename_i hSameSeq
      simp only [beq_iff_eq] at hSameSeq
      split at ok
      · cases ok
      · rename_i hSameHash
        simp only [bne_iff_ne, Decidable.not_not] at hSameHash
        have hSub : ∀ x ∈ ps :: tl, x.segment.header.writerId = writer := fun x hx =>
          allWriter x (by
            rcases List.mem_cons.mp hx with rfl | hTl
            · exact List.mem_cons_self
            · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hTl))
        obtain ⟨chain, hChain, hEnt, hIn, hRep⟩ := scanSorted_ok_sound (ps :: tl) prev tip acc entries hSub ok
        refine ⟨chain, hChain, hEnt, ?_, ?_⟩
        · intro x hx
          rcases List.mem_cons.mp (hIn x hx) with rfl | hTl
          · exact List.mem_cons_self
          · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hTl)
        · intro x hx
          rcases List.mem_cons.mp hx with rfl | hRest
          · exact hRep x List.mem_cons_self
          · rcases List.mem_cons.mp hRest with rfl | hTl
            · obtain ⟨ps', hps', hS, hH⟩ := hRep ps List.mem_cons_self
              exact ⟨ps', hps', hS.trans hSameSeq, hH.trans hSameHash⟩
            · exact hRep x (List.mem_cons_of_mem _ hTl)
    · split at ok
      · cases ok
      · rename_i hSeqNotNe
        split at ok
        · cases ok
        · rename_i hPrevNotNe
          have hSeq : ps.segment.header.seq = prev.seq + 1 := by simpa using hSeqNotNe
          have hPrev : ps.segment.header.prevWalHash = prev.walHash := by simpa using hPrevNotNe
          have hSub : ∀ x ∈ nextPs :: tl, x.segment.header.writerId = writer := fun x hx =>
            allWriter x (List.mem_cons_of_mem _ hx)
          obtain ⟨chain, hChain, hEnt, hIn, hRep⟩ :=
            scanSorted_ok_sound (nextPs :: tl) ⟨prev.seq + 1, segmentHash ps.segment⟩ tip
              (acc ++ attributeSegment ps) entries hSub ok
          refine ⟨ps :: chain, .cons hW hSeq hPrev hChain, by simp [hEnt, List.append_assoc], ?_, ?_⟩
          · intro x hx
            rcases List.mem_cons.mp hx with rfl | hTl
            · exact List.mem_cons_self
            · exact List.mem_cons_of_mem _ (hIn x hTl)
          · intro x hx
            rcases List.mem_cons.mp hx with rfl | hRest
            · exact ⟨x, List.mem_cons_self, rfl, rfl⟩
            · obtain ⟨ps', hps', hS, hH⟩ := hRep x hRest
              exact ⟨ps', List.mem_cons_of_mem _ hps', hS, hH⟩
termination_by segs => segs.length

/-- In a `HashChained` sequence starting at `prev` and ending at `tip`, the
ending watermark equals `prev.seq + segs.length`, and every sequence number `k`
with `prev.seq < k ≤ tip.seq` is present in `segs`. -/
theorem HashChained.covers_all {writer : Bytes} {prev tip : Watermark} {segs : List PulledSegment}
    (hc : HashChained writer prev segs tip) :
    tip.seq = prev.seq + segs.length ∧
      ∀ k, prev.seq < k → k ≤ tip.seq → ∃ ps ∈ segs, ps.segment.header.seq = k := by
  induction hc with
  | nil _ => exact ⟨by simp, fun _ h1 h2 => by omega⟩
  | @cons prev tip ps rest _ hSeq _ _ ih =>
    obtain ⟨hLen, hCov⟩ := ih
    simp only at hLen hCov
    refine ⟨by simp [hLen]; omega, fun k hlt hle => ?_⟩
    by_cases hFirst : k = prev.seq + 1
    · exact ⟨ps, List.mem_cons_self, by omega⟩
    · obtain ⟨s, hMem, hs⟩ := hCov k (by omega) hle
      exact ⟨s, List.mem_cons_of_mem _ hMem, hs⟩

/-- Every segment in a `HashChained` sequence has `prev.seq < seq ≤ tip.seq`. -/
theorem HashChained.seq_bounds {writer : Bytes} {prev tip : Watermark} {segs : List PulledSegment}
    (hc : HashChained writer prev segs tip) :
    ∀ ps ∈ segs, prev.seq < ps.segment.header.seq ∧ ps.segment.header.seq ≤ tip.seq := by
  induction hc with
  | nil _ => intro _ h; cases h
  | @cons prev tip ps rest _ hSeq _ hcRest ih =>
    obtain ⟨hLen, _⟩ := hcRest.covers_all
    simp only at hLen ih
    intro s hs
    rcases List.mem_cons.mp hs with rfl | hMem
    · exact ⟨by omega, by omega⟩
    · have ⟨h1, h2⟩ := ih s hMem
      exact ⟨by omega, h2⟩

private theorem mem_insertPulledBySeq_exists_same_seq_hash {x : PulledSegment}
    {xs : List PulledSegment} (ps : PulledSegment) :
    (∃ y ∈ insertPulledBySeq ps xs,
        y.segment.header.seq = x.segment.header.seq ∧
        segmentHash y.segment = segmentHash x.segment) ↔
      (ps.segment.header.seq = x.segment.header.seq ∧
        segmentHash ps.segment = segmentHash x.segment) ∨
      (∃ y ∈ xs, y.segment.header.seq = x.segment.header.seq ∧
        segmentHash y.segment = segmentHash x.segment) := by
  induction xs with
  | nil => simp [insertPulledBySeq]
  | cons hd tl ih =>
    unfold insertPulledBySeq
    split
    · simp only [List.mem_cons, exists_eq_or_imp]
    · split
      · rename_i hSame
        simp only [Bool.and_eq_true, beq_iff_eq] at hSame
        split
        · simp only [List.mem_cons, exists_eq_or_imp, hSame.1, hSame.2]
          constructor
          · rintro (h | h)
            · exact .inl h
            · exact .inr (.inr h)
          · rintro (h | h | h)
            · exact .inl h
            · exact .inl h
            · exact .inr h
        · simp only [List.mem_cons, exists_eq_or_imp, hSame.1, hSame.2]
          constructor
          · rintro (h | h)
            · exact .inl h
            · exact .inr (.inr h)
          · rintro (h | h | h)
            · exact .inl h
            · exact .inl h
            · exact .inr h
      · split
        · simp only [List.mem_cons, exists_eq_or_imp]
        · simp only [List.mem_cons, exists_eq_or_imp, ih]
          constructor
          · rintro (h | h | h)
            · exact .inr (.inl h)
            · exact .inl h
            · exact .inr (.inr h)
          · rintro (h | h | h)
            · exact .inr (.inl h)
            · exact .inl h
            · exact .inr (.inr h)

private theorem mem_insertPulledBySeq_subset {y ps : PulledSegment} {xs : List PulledSegment}
    (mem : y ∈ insertPulledBySeq ps xs) : y = ps ∨ y ∈ xs := by
  induction xs with
  | nil => simp [insertPulledBySeq] at mem; exact .inl mem
  | cons hd tl ih =>
    unfold insertPulledBySeq at mem
    split at mem
    · rcases List.mem_cons.mp mem with rfl | h
      · exact .inl rfl
      · exact .inr h
    · split at mem
      · split at mem
        · rcases List.mem_cons.mp mem with rfl | h
          · exact .inl rfl
          · exact .inr (List.mem_cons_of_mem _ h)
        · exact .inr mem
      · split at mem
        · rcases List.mem_cons.mp mem with rfl | h
          · exact .inl rfl
          · exact .inr h
        · rcases List.mem_cons.mp mem with rfl | h
          · exact .inr List.mem_cons_self
          · rcases ih h with rfl | hTl
            · exact .inl rfl
            · exact .inr (List.mem_cons_of_mem _ hTl)

private theorem mem_sortPulledBySeq_subset {y : PulledSegment} {xs : List PulledSegment}
    (mem : y ∈ sortPulledBySeq xs) : y ∈ xs := by
  induction xs with
  | nil => cases mem
  | cons hd tl ih =>
    rcases mem_insertPulledBySeq_subset mem with rfl | h
    · exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ (ih h)

private theorem mem_sortPulledBySeq_seq_hash {x : PulledSegment} {xs : List PulledSegment}
    (mem : x ∈ xs) :
    ∃ y ∈ sortPulledBySeq xs,
      y.segment.header.seq = x.segment.header.seq ∧
      segmentHash y.segment = segmentHash x.segment := by
  induction xs with
  | nil => cases mem
  | cons hd tl ih =>
    unfold sortPulledBySeq
    rw [mem_insertPulledBySeq_exists_same_seq_hash]
    rcases List.mem_cons.mp mem with rfl | hTl
    · exact .inl ⟨rfl, rfl⟩
    · exact .inr (ih hTl)

private theorem insertPulledBySeq_sorted (ps : PulledSegment) :
    ∀ {xs : List PulledSegment},
      List.Pairwise (fun a b => a.segment.header.seq ≤ b.segment.header.seq) xs →
      List.Pairwise (fun a b => a.segment.header.seq ≤ b.segment.header.seq) (insertPulledBySeq ps xs)
  | [], _ => List.pairwise_singleton _ _
  | hd :: tl, hPair => by
    unfold insertPulledBySeq
    have ⟨hHdAll, hTl⟩ := List.pairwise_cons.mp hPair
    split
    · rename_i hLt
      refine List.pairwise_cons.mpr ⟨?_, hPair⟩
      intro y hy
      rcases List.mem_cons.mp hy with rfl | hyTl
      · omega
      · have := hHdAll y hyTl; omega
    · split
      · rename_i hSame
        simp only [Bool.and_eq_true, beq_iff_eq] at hSame
        split
        · refine List.pairwise_cons.mpr ⟨?_, hTl⟩
          intro y hy
          have := hHdAll y hy; omega
        · exact hPair
      · split
        · rename_i hEq
          simp only [beq_iff_eq] at hEq
          refine List.pairwise_cons.mpr ⟨?_, hPair⟩
          intro y hy
          rcases List.mem_cons.mp hy with rfl | hyTl
          · omega
          · have := hHdAll y hyTl; omega
        · rename_i hNotLt _ hNotEq
          simp only [beq_iff_eq] at hNotEq
          refine List.pairwise_cons.mpr ⟨?_, insertPulledBySeq_sorted ps hTl⟩
          intro y hy
          rcases mem_insertPulledBySeq_subset hy with rfl | hyTl
          · omega
          · exact hHdAll y hyTl

/-- `sortPulledBySeq` always returns segments sorted ascending by `seq`. -/
theorem sortPulledBySeq_sorted (xs : List PulledSegment) :
    List.Pairwise (fun a b => a.segment.header.seq ≤ b.segment.header.seq) (sortPulledBySeq xs) := by
  induction xs with
  | nil => exact List.Pairwise.nil
  | cons hd tl ih => exact insertPulledBySeq_sorted hd ih

/-- In a `HashChained` sequence, two segments at the same `seq` are identical
(so equivocating hashes can never coexist in a `HashChained` suffix). -/
theorem HashChained.unique_seq {writer : Bytes} {prev tip : Watermark} {segs : List PulledSegment}
    (hc : HashChained writer prev segs tip) :
    ∀ a ∈ segs, ∀ b ∈ segs, a.segment.header.seq = b.segment.header.seq → a = b := by
  induction hc with
  | nil _ => intro _ h; cases h
  | @cons prev tip ps rest _ hSeq _ hRest ih =>
    intro a ha b hb hEq
    rcases List.mem_cons.mp ha with rfl | haRest <;> rcases List.mem_cons.mp hb with rfl | hbRest
    · rfl
    · have hB := hRest.seq_bounds b hbRest
      dsimp only at hB; omega
    · have hA := hRest.seq_bounds a haRest
      dsimp only at hA; omega
    · exact ih a haRest b hbRest hEq

/-- Whenever `scanWriterChain` returns `.ok entries tip`, there is a contiguous,
gap-free `HashChained` suffix `[wm.seq + 1 .. tip.seq]`, every sequence number
in `(wm.seq, tip.seq]` is present in `validated`, every pending segment's
`(seq, segmentHash)` is represented in the chain, and every emitted
`AttributedEntry` retains its segment's provenance. -/
theorem scanWriterChain_contiguous {writer : Bytes} {wm tip : Watermark}
    {validated : List PulledSegment} {entries : List AttributedEntry}
    (ok : scanWriterChain writer wm validated = .ok entries tip) :
    ∃ chain, HashChained writer wm chain tip ∧
      (∀ ps ∈ validated, ps.segment.header.writerId = writer → wm.seq < ps.segment.header.seq →
        ∃ ps' ∈ chain,
          ps'.segment.header.seq = ps.segment.header.seq ∧
          segmentHash ps'.segment = segmentHash ps.segment) ∧
      (∀ k, wm.seq < k → k ≤ tip.seq →
        ∃ ps ∈ validated, ps.segment.header.writerId = writer ∧ ps.segment.header.seq = k) ∧
      (∀ ae ∈ entries, ae.writerId = writer ∧ wm.seq < ae.seq ∧ ae.seq ≤ tip.seq) := by
  unfold scanWriterChain at ok
  split at ok
  · cases ok
  · have hAllW : ∀ ps ∈ sortPulledBySeq (validated.filter fun ps =>
        ps.segment.header.writerId == writer && decide (wm.seq < ps.segment.header.seq)),
        ps.segment.header.writerId = writer := by
      intro ps hps
      have hF := mem_sortPulledBySeq_subset hps
      exact ((Bool.and_eq_true _ _).mp (List.mem_filter.mp hF).2 |> fun h => beq_iff_eq.mp h.1)
    obtain ⟨chain, hc, hEnt, hChainSub, hRep⟩ := scanSorted_ok_sound _ wm tip [] entries hAllW ok
    refine ⟨chain, hc, ?_, ?_, ?_⟩
    · intro ps hps hW hGt
      have hFilt : ps ∈ validated.filter fun x =>
          x.segment.header.writerId == writer && decide (wm.seq < x.segment.header.seq) :=
        List.mem_filter.mpr ⟨hps, by simp [hW, hGt]⟩
      obtain ⟨y, hy, hSeq, hHash⟩ := mem_sortPulledBySeq_seq_hash hFilt
      obtain ⟨z, hz, hSeqZ, hHashZ⟩ := hRep y hy
      exact ⟨z, hz, hSeqZ.trans hSeq, hHashZ.trans hHash⟩
    · intro k hlt hle
      obtain ⟨ps, hMem, hSeq⟩ := hc.covers_all.2 k hlt hle
      have hF := List.mem_filter.mp (mem_sortPulledBySeq_subset (hChainSub ps hMem))
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hF
      exact ⟨ps, hF.1, hF.2.1, hSeq⟩
    · intro ae hae
      rw [hEnt, List.nil_append, List.mem_flatMap] at hae
      obtain ⟨ps, hps, hAe⟩ := hae
      unfold attributeSegment at hAe
      obtain ⟨e, _, rfl⟩ := List.mem_map.mp hAe
      have hBounds := hc.seq_bounds ps hps
      exact ⟨hAllW ps (hChainSub ps hps), hBounds.1, hBounds.2⟩

/-- **Silent WAL-Gap Freedom:** If `validated` contains some segment `hi` for
`writer` with `wm.seq < hi.segment.header.seq`, yet omits ANY intermediate
sequence number `gap` with `wm.seq < gap < hi.segment.header.seq`, then
`scanWriterChain` NEVER returns `.ok`! (It deterministically returns either
`.gapDetected` or `.corruptChain` if the writer also equivocated.) -/
theorem silent_wal_gap_freedom {writer : Bytes} {wm : Watermark}
    {validated : List PulledSegment} {hi : PulledSegment}
    (hiMem : hi ∈ validated) (hiWriter : hi.segment.header.writerId = writer)
    (hiAbove : wm.seq < hi.segment.header.seq)
    {gap : Nat} (gapAbove : wm.seq < gap) (gapBelow : gap < hi.segment.header.seq)
    (missing : ∀ ps ∈ validated, ps.segment.header.writerId = writer → ps.segment.header.seq ≠ gap) :
    ∀ entries tip, scanWriterChain writer wm validated ≠ .ok entries tip := by
  intro entries tip hOk
  obtain ⟨chain, hc, hRep, hCov, _⟩ := scanWriterChain_contiguous hOk
  obtain ⟨hi', hHi'Mem, hHi'Seq, _⟩ := hRep hi hiMem hiWriter hiAbove
  have hHiLeTip : hi.segment.header.seq ≤ tip.seq := by
    rw [← hHi'Seq]; exact (hc.seq_bounds hi' hHi'Mem).2
  obtain ⟨s, sMem, sW, sSeq⟩ := hCov gap gapAbove (by omega)
  exact absurd sSeq (missing s sMem sW)

/-- **General Equivocation Rejection (Arbitrary `validated` List):** Whenever
ANY `validated` list contains two segments for `writer` above `wm.seq` sharing
the same `seq` with conflicting `segmentHash`es, `scanWriterChain` NEVER
returns `.ok`! -/
theorem equivocation_never_ok {writer : Bytes} {wm : Watermark}
    {validated : List PulledSegment} {ps₁ ps₂ : PulledSegment}
    (m₁ : ps₁ ∈ validated) (m₂ : ps₂ ∈ validated)
    (w₁ : ps₁.segment.header.writerId = writer) (w₂ : ps₂.segment.header.writerId = writer)
    (gt₁ : wm.seq < ps₁.segment.header.seq)
    (sameSeq : ps₁.segment.header.seq = ps₂.segment.header.seq)
    (diffHash : segmentHash ps₁.segment ≠ segmentHash ps₂.segment) :
    ∀ entries tip, scanWriterChain writer wm validated ≠ .ok entries tip := by
  intro entries tip hOk
  obtain ⟨chain, hc, hRep, _, _⟩ := scanWriterChain_contiguous hOk
  obtain ⟨c₁, hc₁, hS₁, hH₁⟩ := hRep ps₁ m₁ w₁ gt₁
  obtain ⟨c₂, hc₂, hS₂, hH₂⟩ := hRep ps₂ m₂ w₂ (by omega)
  have hEq : c₁ = c₂ := hc.unique_seq c₁ hc₁ c₂ hc₂ (by omega)
  rw [hEq] at hH₁
  exact diffHash (hH₁.symm.trans hH₂)

/-- **Equivocation Quarantine (Not a Reloadable Gap):** If two pulled segments
for `writer` share the same `seq = wm.seq + 1` with conflicting `segmentHash`es,
`scanWriterChain` deterministically returns `.corruptChain writer (wm.seq + 1)
.equivocation` (quarantining the writer instead of looping L1 reloads!). -/
theorem equivocation_detected_not_gap {writer : Bytes} {wm : Watermark}
    {ps₁ ps₂ : PulledSegment}
    (w₁ : ps₁.segment.header.writerId = writer) (w₂ : ps₂.segment.header.writerId = writer)
    (s₁ : ps₁.segment.header.seq = wm.seq + 1) (s₂ : ps₂.segment.header.seq = wm.seq + 1)
    (diffHash : segmentHash ps₁.segment ≠ segmentHash ps₂.segment) :
    scanWriterChain writer wm [ps₁, ps₂] = .corruptChain writer (wm.seq + 1) .equivocation := by
  simp [scanWriterChain, hasWatermarkEquivocation,
    w₁, w₂, s₁, s₂, sortPulledBySeq, insertPulledBySeq, scanSorted, diffHash]

/-- **Stale-L1 + Trimmed-WAL Reload Theorem:** Suppose L1 compacted up to `wm₁`
(`wm₀.seq < wm₁.seq`) and GC trimmed segments `≤ wm₁.seq`, leaving `nextPs` at
`seq = wm₁.seq + 1` with `prevWalHash = wm₁.walHash`.
1. A reader holding stale watermark `wm₀` deterministically gets
   `.gapDetected writer (wm₀.seq + 1)` (triggering L1 reload).
2. Reloading L1 to `wm₁` immediately succeeds with `.ok (attributeSegment nextPs) ...`
   preserving full per-segment provenance! -/
theorem stale_l1_trimmed_wal_detected {writer : Bytes} {wm₀ wm₁ : Watermark}
    (advanced : wm₀.seq < wm₁.seq) {nextPs : PulledSegment}
    (hWriter : nextPs.segment.header.writerId = writer)
    (hSeq : nextPs.segment.header.seq = wm₁.seq + 1)
    (hPrev : nextPs.segment.header.prevWalHash = wm₁.walHash) :
    scanWriterChain writer wm₀ [nextPs] = .gapDetected writer (wm₀.seq + 1) ∧
      scanWriterChain writer wm₁ [nextPs] =
        .ok (attributeSegment nextPs) ⟨wm₁.seq + 1, segmentHash nextPs.segment⟩ := by
  have hGt₀ : wm₀.seq < nextPs.segment.header.seq := by omega
  have hNe₀ : nextPs.segment.header.seq ≠ wm₀.seq + 1 := by omega
  have hBne₀ : (nextPs.segment.header.seq != wm₀.seq + 1) = true := by simp [hNe₀]
  have hNeWm₀ : (nextPs.segment.header.seq == wm₀.seq) = false := beq_false_of_ne (by omega)
  constructor
  · simp [scanWriterChain, hasWatermarkEquivocation, hNeWm₀, hWriter, hGt₀,
      sortPulledBySeq, insertPulledBySeq, scanSorted, hBne₀]
  · simp [scanWriterChain, hasWatermarkEquivocation, hWriter, hSeq, hPrev,
      sortPulledBySeq, insertPulledBySeq, scanSorted]

/-- **Equivocation at `wm.seq` Detected:** If `0 < wm.seq` and `validated`
contains a segment for `writer` at `seq = wm.seq` whose `segmentHash ≠
wm.walHash`, `scanWriterChain` immediately returns
`.corruptChain writer wm.seq .equivocation`. -/
theorem watermark_equivocation_detected {writer : Bytes} {wm : Watermark}
    (hPos : 0 < wm.seq) {validated : List PulledSegment} {ps : PulledSegment}
    (mem : ps ∈ validated) (hW : ps.segment.header.writerId = writer)
    (hSeq : ps.segment.header.seq = wm.seq) (hDiff : segmentHash ps.segment ≠ wm.walHash) :
    scanWriterChain writer wm validated = .corruptChain writer wm.seq .equivocation := by
  have hEqv : hasWatermarkEquivocation writer wm validated = true := by
    simp only [hasWatermarkEquivocation, Bool.and_eq_true, decide_eq_true_eq, List.any_eq_true,
      beq_iff_eq, bne_iff_ne]
    exact ⟨hPos, ps, mem, ⟨hW, hSeq⟩, hDiff⟩
  simp [scanWriterChain, hEqv]

/-! ## Corrupt-Slot-Preserving Scanning (`scanWriterSlots`) -/

/-- Sequence number carried by a `PulledSlot`. -/
def PulledSlot.seq : PulledSlot → Nat
  | .valid ps => ps.segment.header.seq
  | .corrupt k => k

/-- Inserts a `PulledSlot` ascending by `seq`, placing `.corrupt k` BEFORE any
`.valid` slot at the same `seq` so corrupt bytes at `k` are never masked. -/
def insertSlotBySeq (slot : PulledSlot) : List PulledSlot → List PulledSlot
  | [] => [slot]
  | hd :: tl =>
    if slot.seq < hd.seq then
      slot :: hd :: tl
    else if slot.seq == hd.seq then
      match slot, hd with
      | .corrupt _, _ => slot :: hd :: tl
      | .valid _, .corrupt _ => hd :: slot :: tl
      | .valid ps, .valid ph =>
        if segmentHash ps.segment == segmentHash ph.segment then
          if ps.serverCreatedAt ≤ ph.serverCreatedAt then slot :: tl else hd :: tl
        else
          slot :: hd :: tl
    else
      hd :: insertSlotBySeq slot tl

/-- Sorts `PulledSlot`s ascending by `seq`. -/
def sortSlotsBySeq : List PulledSlot → List PulledSlot
  | [] => []
  | hd :: tl => insertSlotBySeq hd (sortSlotsBySeq tl)

/-- Walks sorted `PulledSlot`s strictly above `wm.seq`, returning
`.corruptChain writer expected .corruptSegment` whenever a corrupt object sits
at `expected` (instead of misclassifying it as `.gapDetected`!). -/
def scanSortedSlots (writer : Bytes) (prev : Watermark) (acc : List AttributedEntry) :
    List PulledSlot → OverlayResult
  | [] => .ok acc prev
  | [.corrupt k] =>
    let expected := prev.seq + 1
    if k == expected then .corruptChain writer expected .corruptSegment
    else .gapDetected writer expected
  | [.valid ps] =>
    let expected := prev.seq + 1
    let seg := ps.segment
    if seg.header.seq != expected then
      .gapDetected writer expected
    else if seg.header.prevWalHash != prev.walHash then
      .corruptChain writer expected .brokenPrevHash
    else
      .ok (acc ++ attributeSegment ps) ⟨expected, segmentHash seg⟩
  | .corrupt k :: _ :: _ =>
    let expected := prev.seq + 1
    if k == expected then .corruptChain writer expected .corruptSegment
    else .gapDetected writer expected
  | .valid ps :: .corrupt k :: tl =>
    let expected := prev.seq + 1
    let seg := ps.segment
    if seg.header.seq == k then
      .corruptChain writer k .corruptSegment
    else if seg.header.seq != expected then
      .gapDetected writer expected
    else if seg.header.prevWalHash != prev.walHash then
      .corruptChain writer expected .brokenPrevHash
    else
      scanSortedSlots writer ⟨expected, segmentHash seg⟩ (acc ++ attributeSegment ps) (.corrupt k :: tl)
  | .valid ps :: .valid nextPs :: tl =>
    let expected := prev.seq + 1
    let seg := ps.segment
    if seg.header.seq == nextPs.segment.header.seq then
      if segmentHash seg != segmentHash nextPs.segment then
        .corruptChain writer seg.header.seq .equivocation
      else
        scanSortedSlots writer prev acc (.valid ps :: tl)
    else if seg.header.seq != expected then
      .gapDetected writer expected
    else if seg.header.prevWalHash != prev.walHash then
      .corruptChain writer expected .brokenPrevHash
    else
      scanSortedSlots writer ⟨expected, segmentHash seg⟩ (acc ++ attributeSegment ps) (.valid nextPs :: tl)
termination_by slots => slots.length

/-- Returns `true` iff `0 < wm.seq` and `slots` contains a corrupt object at
`seq = wm.seq` (preventing a corrupt object at the watermark boundary from being
silently dropped). -/
def hasWatermarkCorrupt (wm : Watermark) (slots : List PulledSlot) : Bool :=
  decide (0 < wm.seq) && slots.any fun s =>
    match s with
    | .corrupt k => k == wm.seq
    | .valid _ => false

/-- Scans one writer's pulled WAL slots (`PulledSlot`, preserving corrupt-object
presence at `keySeq`) against L1 watermark `wm`:
1. Checks for equivocation at `wm.seq` (`0 < wm.seq`, `segmentHash ≠ wm.walHash`)
   → `.corruptChain writer wm.seq .equivocation`.
2. Checks for a corrupt object at `wm.seq` (`0 < wm.seq`, `.corrupt wm.seq ∈ slots`)
   → `.corruptChain writer wm.seq .corruptSegment`.
3. Filters pending slots strictly above `wm.seq` (keeping `.corrupt k` with
   `wm.seq < k` and `.valid ps` with `writerId == writer ∧ wm.seq < seq`).
4. Walks sorted slots via `scanSortedSlots`: corrupt bytes at `wm.seq + 1`
   immediately yield `.corruptChain writer (wm.seq + 1) .corruptSegment` rather
   than being misclassified as `.gapDetected`! -/
def scanWriterSlots (writer : Bytes) (wm : Watermark) (slots : List PulledSlot) : OverlayResult :=
  let validSegs := slots.filterMap fun s => match s with | .valid ps => some ps | .corrupt _ => none
  if hasWatermarkEquivocation writer wm validSegs then
    .corruptChain writer wm.seq .equivocation
  else if hasWatermarkCorrupt wm slots then
    .corruptChain writer wm.seq .corruptSegment
  else
    let pending :=
      sortSlotsBySeq (slots.filter fun s =>
        match s with
        | .valid ps => ps.segment.header.writerId == writer && decide (wm.seq < ps.segment.header.seq)
        | .corrupt k => decide (wm.seq < k))
    scanSortedSlots writer wm [] pending

/-- **Corrupt Slot Classified as `.corruptChain`, NEVER `.gapDetected`:**
When a corrupt object sits at `seq = wm.seq + 1` alongside a valid segment at
`seq = wm.seq + 2`, `scanWriterSlots` deterministically returns
`.corruptChain writer (wm.seq + 1) .corruptSegment` (quarantining ONLY that
writer immediately, without misclassifying it as a missing-sequence gap!). -/
theorem corrupt_slot_detected_not_gap {writer : Bytes} {wm : Watermark} {ps₂ : PulledSegment}
    (hW : ps₂.segment.header.writerId = writer)
    (hSeq₂ : ps₂.segment.header.seq = wm.seq + 2) :
    scanWriterSlots writer wm [.corrupt (wm.seq + 1), .valid ps₂] =
      .corruptChain writer (wm.seq + 1) .corruptSegment := by
  have hNeWm : (ps₂.segment.header.seq == wm.seq) = false := beq_false_of_ne (by omega)
  have hCorruptNeWm : (wm.seq + 1 == wm.seq) = false := beq_false_of_ne (by omega)
  have hGt1 : wm.seq < wm.seq + 1 := by omega
  have hGt2 : wm.seq < ps₂.segment.header.seq := by omega
  have hLt12 : wm.seq + 1 < ps₂.segment.header.seq := by omega
  simp [scanWriterSlots, hasWatermarkEquivocation, hasWatermarkCorrupt, hNeWm, hCorruptNeWm,
    hW, hGt1, hGt2, sortSlotsBySeq, insertSlotBySeq, PulledSlot.seq, hLt12, scanSortedSlots]

/-- **Equivocation at `wm.seq` Detected in `scanWriterSlots`:** -/
theorem scanWriterSlots_watermark_equivocation {writer : Bytes} {wm : Watermark}
    (hPos : 0 < wm.seq) {slots : List PulledSlot} {ps : PulledSegment}
    (mem : PulledSlot.valid ps ∈ slots) (hW : ps.segment.header.writerId = writer)
    (hSeq : ps.segment.header.seq = wm.seq) (hDiff : segmentHash ps.segment ≠ wm.walHash) :
    scanWriterSlots writer wm slots = .corruptChain writer wm.seq .equivocation := by
  have hInValid : ps ∈ slots.filterMap (fun s => match s with | .valid p => some p | .corrupt _ => none) :=
    List.mem_filterMap.mpr ⟨.valid ps, mem, rfl⟩
  have hEqv : hasWatermarkEquivocation writer wm
      (slots.filterMap fun s => match s with | .valid p => some p | .corrupt _ => none) = true := by
    simp only [hasWatermarkEquivocation, Bool.and_eq_true, decide_eq_true_eq, List.any_eq_true,
      beq_iff_eq, bne_iff_ne]
    exact ⟨hPos, ps, hInValid, ⟨hW, hSeq⟩, hDiff⟩
  simp [scanWriterSlots, hEqv]

/-- **Corrupt Slot at `wm.seq` Detected in `scanWriterSlots`:** When `0 < wm.seq`
and `.corrupt wm.seq ∈ slots` (with no watermark equivocation), `scanWriterSlots`
deterministically returns `.corruptChain writer wm.seq .corruptSegment`. -/
theorem scanWriterSlots_watermark_corrupt {writer : Bytes} {wm : Watermark}
    (hPos : 0 < wm.seq) {slots : List PulledSlot}
    (hNoEqv : hasWatermarkEquivocation writer wm
      (slots.filterMap fun s => match s with | .valid p => some p | .corrupt _ => none) = false)
    (mem : PulledSlot.corrupt wm.seq ∈ slots) :
    scanWriterSlots writer wm slots = .corruptChain writer wm.seq .corruptSegment := by
  have hCor : hasWatermarkCorrupt wm slots = true := by
    simp only [hasWatermarkCorrupt, Bool.and_eq_true, decide_eq_true_eq, List.any_eq_true]
    exact ⟨hPos, .corrupt wm.seq, mem, by simp⟩
  simp [scanWriterSlots, hNoEqv, hCor]

private theorem mem_insertSlotBySeq_subset {y slot : PulledSlot} {xs : List PulledSlot}
    (mem : y ∈ insertSlotBySeq slot xs) : y = slot ∨ y ∈ xs := by
  induction xs with
  | nil => simp [insertSlotBySeq] at mem; exact .inl mem
  | cons hd tl ih =>
    unfold insertSlotBySeq at mem
    split at mem
    · rcases List.mem_cons.mp mem with rfl | h
      · exact .inl rfl
      · exact .inr h
    · split at mem
      · cases slot with
        | valid ps =>
          cases hd with
          | valid ph =>
            dsimp only at mem
            split at mem
            · split at mem
              · rcases List.mem_cons.mp mem with rfl | h
                · exact .inl rfl
                · exact .inr (List.mem_cons_of_mem _ h)
              · exact .inr mem
            · rcases List.mem_cons.mp mem with rfl | h
              · exact .inl rfl
              · exact .inr h
          | corrupt k =>
            rcases List.mem_cons.mp mem with rfl | h
            · exact .inr List.mem_cons_self
            · rcases List.mem_cons.mp h with rfl | h'
              · exact .inl rfl
              · exact .inr (List.mem_cons_of_mem _ h')
        | corrupt k =>
          rcases List.mem_cons.mp mem with rfl | h
          · exact .inl rfl
          · exact .inr h
      · rcases List.mem_cons.mp mem with rfl | h
        · exact .inr List.mem_cons_self
        · rcases ih h with rfl | hTl
          · exact .inl rfl
          · exact .inr (List.mem_cons_of_mem _ hTl)

private theorem mem_sortSlotsBySeq_subset {y : PulledSlot} {xs : List PulledSlot}
    (mem : y ∈ sortSlotsBySeq xs) : y ∈ xs := by
  induction xs with
  | nil => cases mem
  | cons hd tl ih =>
    rcases mem_insertSlotBySeq_subset mem with rfl | h
    · exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ (ih h)

private theorem mem_insertSlotBySeq_valid_rep {x : PulledSegment} {slot : PulledSlot}
    {xs : List PulledSlot} :
    (∃ y, PulledSlot.valid y ∈ insertSlotBySeq slot xs ∧
        y.segment.header.seq = x.segment.header.seq ∧
        segmentHash y.segment = segmentHash x.segment) ↔
      (∃ s, slot = .valid s ∧ s.segment.header.seq = x.segment.header.seq ∧
        segmentHash s.segment = segmentHash x.segment) ∨
      (∃ y, PulledSlot.valid y ∈ xs ∧ y.segment.header.seq = x.segment.header.seq ∧
        segmentHash y.segment = segmentHash x.segment) := by
  induction xs with
  | nil =>
    cases slot with
    | corrupt k => simp [insertSlotBySeq]
    | valid ps => simp [insertSlotBySeq]
  | cons hd tl ih =>
    unfold insertSlotBySeq
    split
    · cases slot with
      | corrupt k => simp
      | valid ps => simp [exists_eq_or_imp]
    · split
      · rename_i hSameSeq
        simp only [beq_iff_eq] at hSameSeq
        cases slot with
        | corrupt k =>
          cases hd <;> simp
        | valid ps =>
          cases hd with
          | corrupt k =>
            simp only [List.mem_cons, PulledSlot.valid.injEq, reduceCtorEq, false_or,
              exists_eq_or_imp, exists_eq_left']
          | valid ph =>
            dsimp only
            simp only [PulledSlot.seq] at hSameSeq
            split
            · rename_i hSameHash
              simp only [beq_iff_eq] at hSameHash
              split
              · simp only [List.mem_cons, PulledSlot.valid.injEq, exists_eq_or_imp, exists_eq_left',
                  hSameSeq, hSameHash]
                constructor
                · rintro (h | ⟨y, hy, hS, hH⟩)
                  · exact .inl h
                  · exact .inr (.inr ⟨y, hy, hS, hH⟩)
                · rintro (h | h | ⟨y, hy, hS, hH⟩)
                  · exact .inl h
                  · exact .inl h
                  · exact .inr ⟨y, hy, hS, hH⟩
              · simp only [List.mem_cons, PulledSlot.valid.injEq, exists_eq_or_imp, exists_eq_left',
                  hSameSeq, hSameHash]
                constructor
                · rintro (h | ⟨y, hy, hS, hH⟩)
                  · exact .inl h
                  · exact .inr (.inr ⟨y, hy, hS, hH⟩)
                · rintro (h | h | ⟨y, hy, hS, hH⟩)
                  · exact .inl h
                  · exact .inl h
                  · exact .inr ⟨y, hy, hS, hH⟩
            · simp only [List.mem_cons, PulledSlot.valid.injEq, exists_eq_or_imp, exists_eq_left']
      · cases hd with
        | corrupt k =>
          simp only [List.mem_cons, reduceCtorEq, false_or, ih]
        | valid ph =>
          simp only [List.mem_cons, PulledSlot.valid.injEq, exists_eq_or_imp, ih]
          constructor
          · rintro (h | h | h)
            · exact .inr (.inl h)
            · exact .inl h
            · exact .inr (.inr h)
          · rintro (h | h | h)
            · exact .inr (.inl h)
            · exact .inl h
            · exact .inr (.inr h)

private theorem mem_sortSlotsBySeq_valid_rep {x : PulledSegment} {xs : List PulledSlot}
    (mem : PulledSlot.valid x ∈ xs) :
    ∃ y, PulledSlot.valid y ∈ sortSlotsBySeq xs ∧
      y.segment.header.seq = x.segment.header.seq ∧
      segmentHash y.segment = segmentHash x.segment := by
  induction xs with
  | nil => cases mem
  | cons hd tl ih =>
    unfold sortSlotsBySeq
    rw [mem_insertSlotBySeq_valid_rep]
    rcases List.mem_cons.mp mem with rfl | hTl
    · exact .inl ⟨x, rfl, rfl, rfl⟩
    · exact .inr (ih hTl)

private theorem mem_insertSlotBySeq_corrupt_preserved {k : Nat} {slot : PulledSlot}
    {xs : List PulledSlot} :
    PulledSlot.corrupt k ∈ insertSlotBySeq slot xs ↔
      slot = .corrupt k ∨ PulledSlot.corrupt k ∈ xs := by
  induction xs with
  | nil =>
    cases slot <;> simp [insertSlotBySeq, eq_comm]
  | cons hd tl ih =>
    unfold insertSlotBySeq
    split
    · simp [eq_comm]
    · split
      · cases slot with
        | valid ps =>
          cases hd with
          | valid ph =>
            dsimp only
            split
            · split <;> simp
            · simp
          | corrupt c =>
            simp [List.mem_cons, eq_comm]
        | corrupt c =>
          simp [eq_comm]
      · simp only [List.mem_cons, ih]
        constructor
        · rintro (h | h | h)
          · exact .inr (.inl h)
          · exact .inl h
          · exact .inr (.inr h)
        · rintro (h | h | h)
          · exact .inr (.inl h)
          · exact .inl h
          · exact .inr (.inr h)

private theorem mem_sortSlotsBySeq_corrupt_preserved {k : Nat} {xs : List PulledSlot}
    (mem : PulledSlot.corrupt k ∈ xs) : PulledSlot.corrupt k ∈ sortSlotsBySeq xs := by
  induction xs with
  | nil => cases mem
  | cons hd tl ih =>
    unfold sortSlotsBySeq
    rw [mem_insertSlotBySeq_corrupt_preserved]
    rcases List.mem_cons.mp mem with rfl | hTl
    · exact .inl rfl
    · exact .inr (ih hTl)

private theorem scanSortedSlots_ok_sound (writer : Bytes) :
    ∀ (slots : List PulledSlot) (prev tip : Watermark) (acc entries : List AttributedEntry),
      (∀ ps, PulledSlot.valid ps ∈ slots → ps.segment.header.writerId = writer) →
      scanSortedSlots writer prev acc slots = .ok entries tip →
      ∃ chain, HashChained writer prev chain tip ∧
        entries = acc ++ chain.flatMap attributeSegment ∧
        (∀ ps ∈ chain, PulledSlot.valid ps ∈ slots) ∧
        (∀ ps, PulledSlot.valid ps ∈ slots →
          ∃ ps' ∈ chain,
            ps'.segment.header.seq = ps.segment.header.seq ∧
            segmentHash ps'.segment = segmentHash ps.segment) ∧
        (∀ k, PulledSlot.corrupt k ∉ slots)
  | [], prev, tip, acc, entries, _, ok => by
    simp only [scanSortedSlots, OverlayResult.ok.injEq] at ok
    obtain ⟨rfl, rfl⟩ := ok
    exact ⟨[], .nil prev, by simp, (fun _ h => by cases h), (fun _ h => by cases h), (fun _ h => by cases h)⟩
  | [.corrupt k], prev, tip, acc, entries, _, ok => by
    simp only [scanSortedSlots] at ok
    split at ok <;> cases ok
  | [.valid ps], prev, tip, acc, entries, allW, ok => by
    have hW := allW ps List.mem_cons_self
    unfold scanSortedSlots at ok
    dsimp only at ok
    split at ok
    · cases ok
    · rename_i hSeqNotNe
      split at ok
      · cases ok
      · rename_i hPrevNotNe
        cases ok
        have hSeq : ps.segment.header.seq = prev.seq + 1 := by simpa using hSeqNotNe
        have hPrev : ps.segment.header.prevWalHash = prev.walHash := by simpa using hPrevNotNe
        refine ⟨[ps], .cons hW hSeq hPrev (.nil _), by simp, ?_, ?_, ?_⟩
        · intro x hx; rcases List.mem_cons.mp hx with rfl | h; exact List.mem_cons_self; cases h
        · intro x hx; rcases List.mem_cons.mp hx with hEq | h
          · cases hEq; exact ⟨ps, List.mem_cons_self, rfl, rfl⟩
          · cases h
        · intro k hk; rcases List.mem_cons.mp hk with hEq | h; cases hEq; cases h
  | .corrupt k :: _ :: _, prev, tip, acc, entries, _, ok => by
    simp only [scanSortedSlots] at ok
    split at ok <;> cases ok
  | .valid ps :: .corrupt k :: tl, prev, tip, acc, entries, allW, ok => by
    unfold scanSortedSlots at ok
    dsimp only at ok
    split at ok
    · cases ok
    · split at ok
      · cases ok
      · split at ok
        · cases ok
        · have hSub : ∀ x, PulledSlot.valid x ∈ PulledSlot.corrupt k :: tl →
              x.segment.header.writerId = writer := fun x hx => allW x (List.mem_cons_of_mem _ hx)
          obtain ⟨_, _, _, _, _, hNoCorrupt⟩ :=
            scanSortedSlots_ok_sound writer (.corrupt k :: tl) _ tip _ entries hSub ok
          exact absurd List.mem_cons_self (hNoCorrupt k)
  | .valid ps :: .valid nextPs :: tl, prev, tip, acc, entries, allW, ok => by
    have hW := allW ps List.mem_cons_self
    unfold scanSortedSlots at ok
    dsimp only at ok
    split at ok
    · rename_i hSameSeq
      simp only [beq_iff_eq] at hSameSeq
      split at ok
      · cases ok
      · rename_i hSameHash
        simp only [bne_iff_ne, Decidable.not_not] at hSameHash
        have hSub : ∀ x, PulledSlot.valid x ∈ PulledSlot.valid ps :: tl →
            x.segment.header.writerId = writer := fun x hx =>
          allW x (by
            rcases List.mem_cons.mp hx with hEq | hTl
            · cases hEq; exact List.mem_cons_self
            · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hTl))
        obtain ⟨chain, hChain, hEnt, hIn, hRep, hNoCor⟩ :=
          scanSortedSlots_ok_sound writer (.valid ps :: tl) prev tip acc entries hSub ok
        refine ⟨chain, hChain, hEnt, ?_, ?_, ?_⟩
        · intro x hx
          rcases List.mem_cons.mp (hIn x hx) with hEq | hTl
          · cases hEq; exact List.mem_cons_self
          · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hTl)
        · intro x hx
          rcases List.mem_cons.mp hx with hEq | hRest
          · cases hEq; exact hRep ps List.mem_cons_self
          · rcases List.mem_cons.mp hRest with hEq2 | hTl
            · cases hEq2
              obtain ⟨ps', hps', hS, hH⟩ := hRep ps List.mem_cons_self
              exact ⟨ps', hps', hS.trans hSameSeq, hH.trans hSameHash⟩
            · exact hRep x (List.mem_cons_of_mem _ hTl)
        · intro k hk
          rcases List.mem_cons.mp hk with hEq | hRest
          · cases hEq
          · rcases List.mem_cons.mp hRest with hEq2 | hTl
            · cases hEq2
            · exact hNoCor k (List.mem_cons_of_mem _ hTl)
    · split at ok
      · cases ok
      · rename_i hSeqNotNe
        split at ok
        · cases ok
        · rename_i hPrevNotNe
          have hSeq : ps.segment.header.seq = prev.seq + 1 := by simpa using hSeqNotNe
          have hPrev : ps.segment.header.prevWalHash = prev.walHash := by simpa using hPrevNotNe
          have hSub : ∀ x, PulledSlot.valid x ∈ PulledSlot.valid nextPs :: tl →
              x.segment.header.writerId = writer := fun x hx => allW x (List.mem_cons_of_mem _ hx)
          obtain ⟨chain, hChain, hEnt, hIn, hRep, hNoCor⟩ :=
            scanSortedSlots_ok_sound writer (.valid nextPs :: tl) ⟨prev.seq + 1, segmentHash ps.segment⟩
              tip (acc ++ attributeSegment ps) entries hSub ok
          refine ⟨ps :: chain, .cons hW hSeq hPrev hChain, by simp [hEnt, List.append_assoc], ?_, ?_, ?_⟩
          · intro x hx
            rcases List.mem_cons.mp hx with rfl | hTl
            · exact List.mem_cons_self
            · exact List.mem_cons_of_mem _ (hIn x hTl)
          · intro x hx
            rcases List.mem_cons.mp hx with hEq | hRest
            · cases hEq; exact ⟨ps, List.mem_cons_self, rfl, rfl⟩
            · obtain ⟨ps', hps', hS, hH⟩ := hRep x hRest
              exact ⟨ps', List.mem_cons_of_mem _ hps', hS, hH⟩
          · intro k hk
            rcases List.mem_cons.mp hk with hEq | hRest
            · cases hEq
            · exact hNoCor k hRest
termination_by slots => slots.length

/-- **Contiguity & Completeness of `scanWriterSlots`:** Whenever
`scanWriterSlots writer wm slots = .ok entries tip`:
1. There is a contiguous, gap-free `HashChained` suffix `[wm.seq + 1 .. tip.seq]`,
2. Every pending `.valid` slot for `writer` above `wm.seq` has a matching
   `(seq, segmentHash)` representative in `chain`,
3. Every `k ∈ (wm.seq, tip.seq]` is backed by a `.valid` slot in `slots`,
4. Every emitted `AttributedEntry` belongs to `writer` in `(wm.seq, tip.seq]`, AND
5. NO `.corrupt k ∈ slots` exists with `wm.seq < k` (nor with `0 < wm.seq ∧ k = wm.seq`)! -/
theorem scanWriterSlots_contiguous {writer : Bytes} {wm tip : Watermark}
    {slots : List PulledSlot} {entries : List AttributedEntry}
    (ok : scanWriterSlots writer wm slots = .ok entries tip) :
    ∃ chain, HashChained writer wm chain tip ∧
      (∀ ps, PulledSlot.valid ps ∈ slots → ps.segment.header.writerId = writer →
        wm.seq < ps.segment.header.seq →
        ∃ ps' ∈ chain,
          ps'.segment.header.seq = ps.segment.header.seq ∧
          segmentHash ps'.segment = segmentHash ps.segment) ∧
      (∀ k, wm.seq < k → k ≤ tip.seq →
        ∃ ps, PulledSlot.valid ps ∈ slots ∧ ps.segment.header.writerId = writer ∧
          ps.segment.header.seq = k) ∧
      (∀ ae ∈ entries, ae.writerId = writer ∧ wm.seq < ae.seq ∧ ae.seq ≤ tip.seq) ∧
      (∀ k, PulledSlot.corrupt k ∈ slots → ¬ (wm.seq < k) ∧ ¬ (0 < wm.seq ∧ k = wm.seq)) := by
  simp only [scanWriterSlots] at ok
  split at ok
  · cases ok
  · split at ok
    · cases ok
    · rename_i _ hNoCorWm
      have hAllW : ∀ ps, PulledSlot.valid ps ∈ sortSlotsBySeq (slots.filter fun s =>
          match s with
          | .valid ps => ps.segment.header.writerId == writer && decide (wm.seq < ps.segment.header.seq)
          | .corrupt k => decide (wm.seq < k)) →
          ps.segment.header.writerId = writer := by
        intro ps hps
        have hF := mem_sortSlotsBySeq_subset hps
        have hP := (List.mem_filter.mp hF).2
        simp only [Bool.and_eq_true, beq_iff_eq] at hP
        exact hP.1
      obtain ⟨chain, hc, hEnt, hChainSub, hRep, hNoCor⟩ :=
        scanSortedSlots_ok_sound writer _ wm tip [] entries hAllW ok
      refine ⟨chain, hc, ?_, ?_, ?_, ?_⟩
      · intro ps hps hW hGt
        have hFilt : PulledSlot.valid ps ∈ slots.filter fun s =>
            match s with
            | .valid x => x.segment.header.writerId == writer && decide (wm.seq < x.segment.header.seq)
            | .corrupt k => decide (wm.seq < k) :=
          List.mem_filter.mpr ⟨hps, by simp [hW, hGt]⟩
        obtain ⟨y, hy, hSeq, hHash⟩ := mem_sortSlotsBySeq_valid_rep hFilt
        obtain ⟨z, hz, hSeqZ, hHashZ⟩ := hRep y hy
        exact ⟨z, hz, hSeqZ.trans hSeq, hHashZ.trans hHash⟩
      · intro k hlt hle
        obtain ⟨ps, hMem, hSeq⟩ := hc.covers_all.2 k hlt hle
        have hF := List.mem_filter.mp (mem_sortSlotsBySeq_subset (hChainSub ps hMem))
        simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hF
        exact ⟨ps, hF.1, hF.2.1, hSeq⟩
      · intro ae hae
        rw [hEnt, List.nil_append, List.mem_flatMap] at hae
        obtain ⟨ps, hps, hAe⟩ := hae
        unfold attributeSegment at hAe
        obtain ⟨e, _, rfl⟩ := List.mem_map.mp hAe
        have hBounds := hc.seq_bounds ps hps
        exact ⟨hAllW ps (hChainSub ps hps), hBounds.1, hBounds.2⟩
      · intro k hk
        constructor
        · intro hGt
          have hFilt : PulledSlot.corrupt k ∈ slots.filter fun s =>
              match s with
              | .valid x => x.segment.header.writerId == writer && decide (wm.seq < x.segment.header.seq)
              | .corrupt c => decide (wm.seq < c) :=
            List.mem_filter.mpr ⟨hk, by simp [hGt]⟩
          exact hNoCor k (mem_sortSlotsBySeq_corrupt_preserved hFilt)
        · rintro ⟨hPos, rfl⟩
          have hTrue : hasWatermarkCorrupt wm slots = true := by
            simp only [hasWatermarkCorrupt, Bool.and_eq_true, decide_eq_true_eq, List.any_eq_true]
            exact ⟨hPos, .corrupt wm.seq, hk, by simp⟩
          exact hNoCorWm hTrue

/-- **Silent WAL-Gap Freedom for `scanWriterSlots`:** If `slots` contains a
`.valid hi` for `writer` with `wm.seq < hi.seq`, yet omits ANY intermediate
`gap` with `wm.seq < gap < hi.seq`, `scanWriterSlots` NEVER returns `.ok`! -/
theorem scanWriterSlots_silent_wal_gap_freedom {writer : Bytes} {wm : Watermark}
    {slots : List PulledSlot} {hi : PulledSegment}
    (hiMem : PulledSlot.valid hi ∈ slots) (hiWriter : hi.segment.header.writerId = writer)
    (hiAbove : wm.seq < hi.segment.header.seq)
    {gap : Nat} (gapAbove : wm.seq < gap) (gapBelow : gap < hi.segment.header.seq)
    (missing : ∀ ps, PulledSlot.valid ps ∈ slots →
      ps.segment.header.writerId = writer → ps.segment.header.seq ≠ gap) :
    ∀ entries tip, scanWriterSlots writer wm slots ≠ .ok entries tip := by
  intro entries tip hOk
  obtain ⟨chain, hc, hRep, hCov, _, _⟩ := scanWriterSlots_contiguous hOk
  obtain ⟨hi', hHi'Mem, hHi'Seq, _⟩ := hRep hi hiMem hiWriter hiAbove
  have hHiLeTip : hi.segment.header.seq ≤ tip.seq := by
    rw [← hHi'Seq]; exact (hc.seq_bounds hi' hHi'Mem).2
  obtain ⟨s, sMem, sW, sSeq⟩ := hCov gap gapAbove (by omega)
  exact absurd sSeq (missing s sMem sW)

/-- **General Equivocation Rejection for `scanWriterSlots`:** Whenever ANY
`slots` list contains two `.valid` segments for `writer` above `wm.seq` sharing
the same `seq` with conflicting `segmentHash`es, `scanWriterSlots` NEVER returns
`.ok`! -/
theorem scanWriterSlots_equivocation_never_ok {writer : Bytes} {wm : Watermark}
    {slots : List PulledSlot} {ps₁ ps₂ : PulledSegment}
    (m₁ : PulledSlot.valid ps₁ ∈ slots) (m₂ : PulledSlot.valid ps₂ ∈ slots)
    (w₁ : ps₁.segment.header.writerId = writer) (w₂ : ps₂.segment.header.writerId = writer)
    (gt₁ : wm.seq < ps₁.segment.header.seq)
    (sameSeq : ps₁.segment.header.seq = ps₂.segment.header.seq)
    (diffHash : segmentHash ps₁.segment ≠ segmentHash ps₂.segment) :
    ∀ entries tip, scanWriterSlots writer wm slots ≠ .ok entries tip := by
  intro entries tip hOk
  obtain ⟨chain, hc, hRep, _, _, _⟩ := scanWriterSlots_contiguous hOk
  obtain ⟨c₁, hc₁, hS₁, hH₁⟩ := hRep ps₁ m₁ w₁ gt₁
  obtain ⟨c₂, hc₂, hS₂, hH₂⟩ := hRep ps₂ m₂ w₂ (by omega)
  have hEq : c₁ = c₂ := hc.unique_seq c₁ hc₁ c₂ hc₂ (by omega)
  rw [hEq] at hH₁
  exact diffHash (hH₁.symm.trans hH₂)

/-- **General Corrupt-Slot Rejection for `scanWriterSlots`:** Whenever ANY
`slots` list contains a `.corrupt k` at `k > wm.seq` OR at `k = wm.seq` with
`0 < wm.seq`, `scanWriterSlots` NEVER returns `.ok`! -/
theorem scanWriterSlots_corrupt_never_ok {writer : Bytes} {wm : Watermark}
    {slots : List PulledSlot} {k : Nat}
    (mem : PulledSlot.corrupt k ∈ slots)
    (hActive : wm.seq < k ∨ (0 < wm.seq ∧ k = wm.seq)) :
    ∀ entries tip, scanWriterSlots writer wm slots ≠ .ok entries tip := by
  intro entries tip hOk
  obtain ⟨_, _, _, _, _, hNoCor⟩ := scanWriterSlots_contiguous hOk
  have ⟨hNotGt, hNotEq⟩ := hNoCor k mem
  rcases hActive with hGt | hEq
  · exact hNotGt hGt
  · exact hNotEq hEq

end Terrane.Wal
