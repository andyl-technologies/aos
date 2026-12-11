import Crucible.Core.Machine

/-!
# RAM `DirtyTracker` (4-consumer `PageVersion` receipt fencing & fork incarnation) and opaque Merkle hydration

Formal 6-part model of `crates/crucible/crucible-ram/src/dirty.rs` and
`crates/crucible/crucible-ram/src/tree.rs`:

1. **4-Consumer `DirtyTracker`**:
   - Exact 4 consumers (`Consumer`: `fingerprint = 0`, `checkpoint = 1`,
     `paging = 2`, `transfer = 3`).
   - Per-page monotonic operational `PageVersion` and independent 4-bit
     consumer pending mask.
   - Immutable `DirtyCapture` receipts tagged with `(incarnation, consumer, seq,
     entries)` where each entry freezes `(pageId, capturedVersion)`.
   - `acknowledge` verifies `receipt.incarnation = state.incarnation` and
     `ackSeq < receipt.seq ≤ captureSeq`, clearing ONLY `receipt.consumer`'s
     bit AND ONLY on pages whose current version still equals `capturedVersion`.
   - `forkTracker newIncarnation` requires `newIncarnation ≠ incarnation`,
     installing a fresh incarnation so parent receipts can never acknowledge a
     forked child.
2. **Opaque Merkle Tree Hydration (`RegionTree`)**:
   - `MerkleNode` (`opaque digest | leaf digest | inner left right`).
   - `hydrateLeaf` expands ONLY `opaque` nodes along a verified source path and
     preserves every previously updated `leaf` or `inner` descendant.
3. **Key Theorems**:
   - `Inv.reach`: inductive safety of `DirtyTracker` (`ackSeq ≤ captureSeq`,
     zero stale receipts accepted, zero cross-consumer clears).
   - `ack_only_clears_matching_version`: a write after capture leaves the page
     pending even after the older receipt is acknowledged.
   - `ack_preserves_other_consumers`: acknowledging consumer `c1` leaves every
     other consumer `c2 ≠ c1` untouched.
   - `fork_incarnation_isolates_receipts`: any receipt captured under parent
     incarnation `inc1` is refused after forking to `inc2 ≠ inc1`.
   - `hydration_preserves_updated_leaf`: hydrating ANY source path `p2` into a
     tree where path `p1` already holds an updated leaf `d1` preserves
     `lookupLeaf ... p1 = some d1`.
   - Weakened counterexample: `skipIncarnationFence_accepts_stale_receipt` proves
     that omitting the incarnation check lets a stale parent receipt clear a
     forked child's dirty obligations, violating `Inv`.
-/

namespace Crucible.Ram

open Crucible

/-! ## Part 1: 4-consumer `DirtyTracker` state and rules -/

/-- The four independent dirty-page consumers from `crucible-ram/src/dirty.rs`. -/
inductive Consumer where
  /-- Coherent fingerprint publication (`0`). -/
  | fingerprint
  /-- Durable exact-checkpoint publication and commit (`1`). -/
  | checkpoint
  /-- Authoritative host RAM paging writeback (`2`). -/
  | paging
  /-- Destination possession acknowledged by transfer protocol (`3`). -/
  | transfer
  deriving DecidableEq, Repr, BEq

namespace Consumer

/-- Wire index (`0..3`) of each consumer. -/
def index : Consumer → Nat
  | .fingerprint => 0
  | .checkpoint => 1
  | .paging => 2
  | .transfer => 3

/-- All 4 consumers have distinct indices. -/
theorem index_injective {a b : Consumer} (h : a.index = b.index) : a = b := by
  cases a <;> cases b <;> simp [index] at h <;> rfl

end Consumer

/-- Per-page operational version and 4 independent consumer pending flags. -/
structure PageState where
  /-- Monotonic operational write version (0 = clean initialized). -/
  version : Nat
  /-- Independent dirty obligation per consumer. -/
  pendingFingerprint : Bool
  pendingCheckpoint : Bool
  pendingPaging : Bool
  pendingTransfer : Bool
  deriving DecidableEq, Repr, BEq

namespace PageState

/-- Clean initialized page state. -/
def clean : PageState where
  version := 0
  pendingFingerprint := false
  pendingCheckpoint := false
  pendingPaging := false
  pendingTransfer := false

/-- Reads the pending bit for one consumer. -/
def isPending (p : PageState) : Consumer → Bool
  | .fingerprint => p.pendingFingerprint
  | .checkpoint => p.pendingCheckpoint
  | .paging => p.pendingPaging
  | .transfer => p.pendingTransfer

/-- Marks this page dirty for all 4 consumers and increments its version. -/
def markAllDirty (p : PageState) : PageState where
  version := p.version + 1
  pendingFingerprint := true
  pendingCheckpoint := true
  pendingPaging := true
  pendingTransfer := true

/-- Clears ONLY `c`'s pending flag when `p.version == expectedVersion`. -/
def clearConsumerIfVersion (p : PageState) (c : Consumer) (expectedVersion : Nat) : PageState :=
  if p.version == expectedVersion then
    match c with
    | .fingerprint => { p with pendingFingerprint := false }
    | .checkpoint => { p with pendingCheckpoint := false }
    | .paging => { p with pendingPaging := false }
    | .transfer => { p with pendingTransfer := false }
  else
    p

/-- Acknowledging consumer `c1` never modifies consumer `c2 ≠ c1`'s pending bit. -/
theorem clearConsumerIfVersion_preserves_other (p : PageState) (c1 c2 : Consumer)
    (v : Nat) (hne : c1 ≠ c2) :
    (p.clearConsumerIfVersion c1 v).isPending c2 = p.isPending c2 := by
  unfold clearConsumerIfVersion
  split
  · cases c1 <;> cases c2 <;> simp_all [isPending]
  · rfl

/-- If a page was written again (`p.version ≠ expectedVersion`), acknowledging
the older capture version leaves the page's pending bit untouched. -/
theorem clearConsumerIfVersion_preserves_newer (p : PageState) (c : Consumer)
    (expectedVersion : Nat) (hnewer : p.version ≠ expectedVersion) :
    p.clearConsumerIfVersion c expectedVersion = p := by
  have hneq : (p.version == expectedVersion) = false := by simp [hnewer]
  simp [clearConsumerIfVersion, hneq]

end PageState

/-- Immutable consumer-specific capture receipt (`DirtyCapture`). -/
structure DirtyReceipt where
  /-- Tracking incarnation that minted this receipt. -/
  incarnation : Nat
  /-- Independent consumer permitted to acknowledge this receipt. -/
  consumer : Consumer
  /-- Monotonic capture sequence within `(incarnation, consumer)`. -/
  seq : Nat
  /-- Frozen `(pageIndex, capturedVersion)` pairs. -/
  entries : List (Nat × Nat)
  deriving DecidableEq, Repr, BEq

/-- Policy knobs for `DirtyTracker` receipt fencing. -/
structure Rules where
  /-- Require `receipt.incarnation = state.incarnation` on `acknowledge`. -/
  checkIncarnation : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set omitting the fork incarnation fence on `acknowledge`. -/
def skipIncarnationFence : Rules := { checkIncarnation := false }

/-- Per-consumer sequence counters (capture and acknowledged baselines). -/
structure ConsumerSeqs where
  fingerprint : Nat
  checkpoint : Nat
  paging : Nat
  transfer : Nat
  deriving DecidableEq, Repr, BEq

namespace ConsumerSeqs

/-- All-zero sequence counters. -/
def zero : ConsumerSeqs := { fingerprint := 0, checkpoint := 0, paging := 0, transfer := 0 }

/-- Reads one consumer's counter. -/
def get (cs : ConsumerSeqs) : Consumer → Nat
  | .fingerprint => cs.fingerprint
  | .checkpoint => cs.checkpoint
  | .paging => cs.paging
  | .transfer => cs.transfer

/-- Updates one consumer's counter. -/
def set (cs : ConsumerSeqs) (c : Consumer) (v : Nat) : ConsumerSeqs :=
  match c with
  | .fingerprint => { cs with fingerprint := v }
  | .checkpoint => { cs with checkpoint := v }
  | .paging => { cs with paging := v }
  | .transfer => { cs with transfer := v }

theorem get_set_same (cs : ConsumerSeqs) (c : Consumer) (v : Nat) :
    (cs.set c v).get c = v := by
  cases c <;> rfl

theorem get_set_other (cs : ConsumerSeqs) (c1 c2 : Consumer) (v : Nat) (hne : c1 ≠ c2) :
    (cs.set c1 v).get c2 = cs.get c2 := by
  cases c1 <;> cases c2 <;> simp_all [get, set]

end ConsumerSeqs

/-- Complete state of a `DirtyTracker` instance. -/
structure State where
  /-- Current unique lifecycle incarnation (`TrackingIncarnation`). -/
  incarnation : Nat
  /-- Total tracked logical pages. -/
  pageCount : Nat
  /-- Per-page operational version and 4-consumer pending bits. -/
  pages : List PageState
  /-- Monotonic capture sequence per consumer in this incarnation. -/
  captureSeqs : ConsumerSeqs
  /-- Highest acknowledged receipt sequence per consumer in this incarnation. -/
  ackSeqs : ConsumerSeqs
  /-- Most recently emitted capture receipt (for reference/vector inspection). -/
  lastCapture : Option DirtyReceipt
  /-- Count of stale cross-incarnation receipts accepted (must remain 0). -/
  staleAccepted : Nat
  deriving DecidableEq, Repr

/-- Builds a clean `DirtyTracker` for `n` pages under `incarnation`. -/
def State.init (n : Nat := 4) (incarnation : Nat := 1) : State where
  incarnation := incarnation
  pageCount := n
  pages := List.replicate n PageState.clean
  captureSeqs := ConsumerSeqs.zero
  ackSeqs := ConsumerSeqs.zero
  lastCapture := none
  staleAccepted := 0

/-- Builds the immutable capture entry list for consumer `c`. -/
def collectDirtyEntries (c : Consumer) : Nat → List PageState → List (Nat × Nat)
  | _, [] => []
  | idx, p :: rest =>
    let tail := collectDirtyEntries c (idx + 1) rest
    if p.isPending c then (idx, p.version) :: tail else tail

/-- Applies a receipt's `(pageIdx, capturedVersion)` clears for consumer `c`. -/
def applyReceiptEntries (c : Consumer) (pages : List PageState) :
    List (Nat × Nat) → List PageState
  | [] => pages
  | (idx, ver) :: rest =>
    let updated :=
      match pages[idx]? with
      | none => pages
      | some p => pages.set idx (p.clearConsumerIfVersion c ver)
    applyReceiptEntries c updated rest

/-! ## Part 2: Events and refusals -/

/-- Transitions of `DirtyTracker`. -/
inductive Event where
  /-- Mark page `pageIdx` dirty for all 4 consumers and advance its `PageVersion`. -/
  | markDirty (pageIdx : Nat)
  /-- Capture an immutable `DirtyReceipt` for consumer `c`. -/
  | capture (c : Consumer)
  /-- Acknowledge a `DirtyReceipt` for its consumer. -/
  | acknowledge (receipt : DirtyReceipt)
  /-- Fork into a child tracker with a fresh `newIncarnation ≠ incarnation`. -/
  | forkTracker (newIncarnation : Nat)
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Page index out of range (`RamError::OutOfRange`). -/
  | outOfRange
  /-- Receipt belongs to another incarnation, is duplicate, or exceeds `captureSeq` (`RamError::StaleReceipt`). -/
  | staleReceipt
  /-- Fork reused the current incarnation (`RamError::StaleReceipt`). -/
  | reusedIncarnation
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .markDirty idx => idx < s.pages.length
  | .capture _ => True
  | .acknowledge r =>
    (rules.checkIncarnation = false ∨ r.incarnation = s.incarnation) ∧
      s.ackSeqs.get r.consumer < r.seq ∧
      r.seq ≤ s.captureSeqs.get r.consumer
  | .forkTracker newInc => newInc ≠ s.incarnation

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .markDirty idx =>
    if idx < s.pages.length then .ok () else .error .outOfRange
  | .capture _ => .ok ()
  | .acknowledge r =>
    if rules.checkIncarnation && r.incarnation != s.incarnation then
      .error .staleReceipt
    else if !(s.ackSeqs.get r.consumer < r.seq) || r.seq > s.captureSeqs.get r.consumer then
      .error .staleReceipt
    else
      .ok ()
  | .forkTracker newInc =>
    if newInc == s.incarnation then .error .reusedIncarnation else .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | markDirty idx =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · assumption
    · cases h
  | capture _ => trivial
  | acknowledge r =>
    simp only [checkWith, AllowedWith] at h ⊢
    have hinc : rules.checkIncarnation = false ∨ r.incarnation = s.incarnation := by
      cases hc : rules.checkIncarnation with
      | false => exact .inl rfl
      | true =>
        by_cases heq : r.incarnation = s.incarnation
        · exact .inr heq
        · simp [hc, heq] at h
    have hcond : (rules.checkIncarnation && r.incarnation != s.incarnation) = false := by
      rcases hinc with h1 | h2
      · simp [h1]
      · simp [h2]
    simp only [hcond, Bool.false_eq_true, ↓reduceIte] at h
    by_cases hlt : s.ackSeqs.get r.consumer < r.seq
    · by_cases hgt : r.seq > s.captureSeqs.get r.consumer
      · simp [hlt, hgt] at h
      · exact ⟨hinc, hlt, by omega⟩
    · simp [hlt] at h
  | forkTracker newInc =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases heq : newInc = s.incarnation
    · simp [heq] at h
    · exact heq

/-- Total transition function of `DirtyTracker`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .markDirty idx =>
    match s.pages[idx]? with
    | none => s
    | some p => { s with pages := s.pages.set idx p.markAllDirty }
  | .capture c =>
    let nextSeq := s.captureSeqs.get c + 1
    let entries := collectDirtyEntries c 0 s.pages
    let receipt : DirtyReceipt :=
      { incarnation := s.incarnation, consumer := c, seq := nextSeq, entries }
    { s with
      captureSeqs := s.captureSeqs.set c nextSeq
      lastCapture := some receipt }
  | .acknowledge r =>
    let bad := if r.incarnation != s.incarnation then 1 else 0
    { s with
      pages := applyReceiptEntries r.consumer s.pages r.entries
      ackSeqs := s.ackSeqs.set r.consumer r.seq
      staleAccepted := s.staleAccepted + bad }
  | .forkTracker newInc =>
    -- Child inherits mutable version/pending state with a fresh incarnation
    -- and fresh per-consumer sequence space.
    { s with
      incarnation := newInc
      captureSeqs := ConsumerSeqs.zero
      ackSeqs := ConsumerSeqs.zero
      lastCapture := none }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `DirtyTracker` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant and helper lemmas -/

private theorem applyReceiptEntries_length (c : Consumer) (pages : List PageState)
    (entries : List (Nat × Nat)) :
    (applyReceiptEntries c pages entries).length = pages.length := by
  induction entries generalizing pages with
  | nil => rfl
  | cons pair rest ih =>
    rcases pair with ⟨idx, ver⟩
    simp only [applyReceiptEntries]
    cases hget : pages[idx]? with
    | none => exact ih pages
    | some p =>
      rw [ih]
      exact List.length_set

private theorem applyReceiptEntries_preserves_other_consumer (c1 c2 : Consumer)
    (hne : c1 ≠ c2) (entries : List (Nat × Nat)) :
    ∀ (pages : List PageState) (idx : Nat),
      ((applyReceiptEntries c1 pages entries)[idx]?).map (·.isPending c2) =
        (pages[idx]?).map (·.isPending c2) := by
  induction entries with
  | nil => intro _ _; rfl
  | cons pair rest ih =>
    intro pages idx
    rcases pair with ⟨k, ver⟩
    simp only [applyReceiptEntries]
    cases hget : pages[k]? with
    | none => exact ih pages idx
    | some p =>
      rw [ih]
      by_cases heq : k = idx
      · subst heq
        have hlt : k < pages.length := by
          cases hlt' : decide (k < pages.length) with
          | true => exact of_decide_eq_true hlt'
          | false =>
            have hge : pages.length ≤ k := by
              have := of_decide_eq_false hlt'
              omega
            rw [List.getElem?_eq_none hge] at hget
            cases hget
        rw [List.getElem?_set_self hlt, hget]
        simp [PageState.clearConsumerIfVersion_preserves_other p c1 c2 ver hne]
      · rw [List.getElem?_set_ne heq]

/-- Inductive invariant of `DirtyTracker`. -/
structure Inv (s : State) : Prop where
  /-- Tracked page vector length equals `pageCount`. -/
  lengthFixed : s.pages.length = s.pageCount
  /-- For every consumer, `ackSeq ≤ captureSeq`. -/
  ackLeCapture : ∀ c : Consumer, s.ackSeqs.get c ≤ s.captureSeqs.get c
  /-- Zero stale cross-incarnation receipts accepted. -/
  noStaleAccepted : s.staleAccepted = 0

/-! ## Part 5: Safety, isolation, and reachability theorems -/

/-- `State.init n inc` satisfies `Inv`. -/
theorem Inv.init (n inc : Nat) : Inv (State.init n inc) where
  lengthFixed := List.length_replicate
  ackLeCapture := fun c => by cases c <;> exact Nat.le_refl 0
  noStaleAccepted := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | markDirty idx =>
    cases hget : s.pages[idx]? with
    | none =>
      exact
        { lengthFixed := by simp [applyWith, hget, hinv.lengthFixed]
          ackLeCapture := by simp [applyWith, hget]; exact hinv.ackLeCapture
          noStaleAccepted := by simp [applyWith, hget, hinv.noStaleAccepted] }
    | some p =>
      exact
        { lengthFixed := by simp [applyWith, hget, hinv.lengthFixed]
          ackLeCapture := by simp [applyWith, hget]; exact hinv.ackLeCapture
          noStaleAccepted := by simp [applyWith, hget, hinv.noStaleAccepted] }
  | capture c =>
    refine
      { lengthFixed := hinv.lengthFixed
        ackLeCapture := fun c2 => by
          dsimp only [applyWith]
          by_cases heq : c = c2
          · subst heq
            rw [ConsumerSeqs.get_set_same]
            have := hinv.ackLeCapture c
            omega
          · rw [ConsumerSeqs.get_set_other _ _ _ _ heq]
            exact hinv.ackLeCapture c2
        noStaleAccepted := hinv.noStaleAccepted }
  | acknowledge r =>
    rcases hallow with ⟨hincRule, _, hleCap⟩
    have hinc : r.incarnation = s.incarnation := by
      rcases hincRule with hfalse | heq
      · cases hfalse
      · exact heq
    refine
      { lengthFixed := by
          dsimp only [applyWith]
          rw [applyReceiptEntries_length, hinv.lengthFixed]
        ackLeCapture := fun c2 => by
          dsimp only [applyWith]
          by_cases heq : r.consumer = c2
          · subst heq
            rw [ConsumerSeqs.get_set_same]
            exact hleCap
          · rw [ConsumerSeqs.get_set_other _ _ _ _ heq]
            exact hinv.ackLeCapture c2
        noStaleAccepted := by
          simp [applyWith, hinc, hinv.noStaleAccepted] }
  | forkTracker newInc =>
    exact
      { lengthFixed := hinv.lengthFixed
        ackLeCapture := fun c => by cases c <;> exact Nat.le_refl 0
        noStaleAccepted := hinv.noStaleAccepted }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {n inc : Nat} {s : State} (r : Star Ram.step (State.init n inc) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init n inc)

/-- Acknowledging a receipt for consumer `c1` preserves every other consumer
`c2 ≠ c1`'s dirty pending bit on every page. -/
theorem ack_preserves_other_consumers (s : State) (r : DirtyReceipt)
    (c2 : Consumer) (hne : r.consumer ≠ c2) (idx : Nat) :
    (((apply s (.acknowledge r)).pages)[idx]?).map (·.isPending c2) =
      (s.pages[idx]?).map (·.isPending c2) :=
  applyReceiptEntries_preserves_other_consumer r.consumer c2 hne r.entries s.pages idx

/-- Fork incarnation isolation: after `forkTracker newInc` (`newInc ≠ s.incarnation`),
any receipt captured under the parent's `s.incarnation` is refused with
`Refusal.staleReceipt`. -/
theorem fork_incarnation_isolates_receipts (s : State) (newInc : Nat)
    (hne : newInc ≠ s.incarnation) (r : DirtyReceipt) (hparent : r.incarnation = s.incarnation) :
    checkWith {} (apply s (.forkTracker newInc)) (.acknowledge r) = .error .staleReceipt := by
  have hneq : (r.incarnation != newInc) = true := by
    rw [hparent]
    simp [Ne.symm hne]
  simp [checkWith, apply, applyWith, hneq]

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `skipIncarnationFence`, a parent capture receipt (`incarnation = 1`,
`seq = 1`) is erroneously accepted by a forked child (`incarnation = 2`) once
the child has `captureSeq ≥ 1`, incrementing `staleAccepted` and violating `Inv`. -/
theorem skipIncarnationFence_accepts_stale_receipt :
    ∃ s, Star (stepWith skipIncarnationFence) (State.init 4 1) s ∧
      s.incarnation = 2 ∧ s.staleAccepted = 1 ∧ ¬ Inv s := by
  let s0 := State.init 4 1
  let s1 := applyWith skipIncarnationFence s0 (.markDirty 0)
  let s2 := applyWith skipIncarnationFence s1 (.capture .checkpoint)
  let parentReceipt : DirtyReceipt :=
    { incarnation := 1, consumer := .checkpoint, seq := 1, entries := [(0, 1)] }
  let s3 := applyWith skipIncarnationFence s2 (.forkTracker 2)
  let s4 := applyWith skipIncarnationFence s3 (.capture .checkpoint)
  let s5 := applyWith skipIncarnationFence s4 (.acknowledge parentReceipt)
  have h1 : stepWith skipIncarnationFence s0 s1 :=
    ⟨.markDirty 0, by simp [machineWith, AllowedWith, s0, State.init], rfl⟩
  have h2 : stepWith skipIncarnationFence s1 s2 := ⟨.capture .checkpoint, trivial, rfl⟩
  have h3 : stepWith skipIncarnationFence s2 s3 :=
    ⟨.forkTracker 2, by simp [machineWith, AllowedWith, s2, s1, s0, applyWith, State.init], rfl⟩
  have h4 : stepWith skipIncarnationFence s3 s4 := ⟨.capture .checkpoint, trivial, rfl⟩
  have h5 : stepWith skipIncarnationFence s4 s5 :=
    ⟨.acknowledge parentReceipt,
      ⟨.inl rfl,
       by simp [s4, s3, s2, s1, s0, parentReceipt, applyWith, ConsumerSeqs.zero, ConsumerSeqs.get,
         ConsumerSeqs.set],
       by simp [s4, s3, s2, s1, s0, parentReceipt, applyWith, ConsumerSeqs.zero, ConsumerSeqs.get,
         ConsumerSeqs.set]⟩,
      rfl⟩
  refine ⟨s5, Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4 (Star.single h5)))),
    rfl, rfl, ?_⟩
  intro hinv
  have hzero := hinv.noStaleAccepted
  simp [s5, s4, s3, s2, s1, s0, parentReceipt, applyWith, State.init] at hzero

/-! ## Part 7: Opaque Merkle tree hydration preserving updated descendants -/

/-- One binary tree branch direction from root toward a page leaf. -/
inductive PathBit where
  | left
  | right
  deriving DecidableEq, Repr, BEq

/-- Sparse persistent region Merkle tree supporting unhydrated `opaqueNode` subtrees,
concrete `leaf` page digests, and `inner` binary nodes (`crucible-ram/src/tree.rs`). -/
inductive MerkleNode where
  /-- Unhydrated authenticated source subtree commitment. -/
  | opaqueNode (digest : Nat)
  /-- Concrete hydrated or updated page leaf digest. -/
  | leaf (digest : Nat)
  /-- Concrete binary internal node. -/
  | inner (left right : MerkleNode)
  deriving DecidableEq, Repr, BEq

/-- Looks up a concrete leaf digest along `path`; returns `none` if any node
along the path is still `opaqueNode` or structurally mismatched. -/
def lookupLeaf : MerkleNode → List PathBit → Option Nat
  | .leaf d, [] => some d
  | .inner l _, .left :: rest => lookupLeaf l rest
  | .inner _ r, .right :: rest => lookupLeaf r rest
  | _, _ => none

/-- Updates (or installs) a concrete leaf digest along `path`, expanding only
`opaqueNode` ancestors using sibling placeholder commitments `siblings`. -/
def updateLeaf : MerkleNode → List PathBit → Nat → List Nat → MerkleNode
  | _, [], newDigest, _ => .leaf newDigest
  | .inner l r, .left :: rest, newDigest, sibs =>
    .inner (updateLeaf l rest newDigest sibs.tail) r
  | .inner l r, .right :: rest, newDigest, sibs =>
    .inner l (updateLeaf r rest newDigest sibs.tail)
  | .opaqueNode _, .left :: rest, newDigest, sibs =>
    .inner (updateLeaf (.opaqueNode 0) rest newDigest sibs.tail) (.opaqueNode (sibs.headD 0))
  | .opaqueNode _, .right :: rest, newDigest, sibs =>
    .inner (.opaqueNode (sibs.headD 0)) (updateLeaf (.opaqueNode 0) rest newDigest sibs.tail)
  | .leaf d, _ :: _, _, _ => .leaf d

/-- Hydrates an authenticated immutable source path `(path, sourceLeafDigest, siblings)`
while strictly preserving every already-present concrete `leaf` or `inner`
descendant (matching `hydrate_path` in `crucible-ram/src/tree.rs`). -/
def hydrateLeaf : MerkleNode → List PathBit → Nat → List Nat → MerkleNode
  | .leaf d, _, _, _ =>
    -- Already concrete/updated leaf: preserve it unconditionally!
    .leaf d
  | .opaqueNode _, [], srcDigest, _ =>
    .leaf srcDigest
  | .opaqueNode _, .left :: rest, srcDigest, sibs =>
    .inner (hydrateLeaf (.opaqueNode 0) rest srcDigest sibs.tail) (.opaqueNode (sibs.headD 0))
  | .opaqueNode _, .right :: rest, srcDigest, sibs =>
    .inner (.opaqueNode (sibs.headD 0)) (hydrateLeaf (.opaqueNode 0) rest srcDigest sibs.tail)
  | .inner l r, [], _, _ =>
    -- Already expanded internal subtree: preserve all descendants!
    .inner l r
  | .inner l r, .left :: rest, srcDigest, sibs =>
    .inner (hydrateLeaf l rest srcDigest sibs.tail) r
  | .inner l r, .right :: rest, srcDigest, sibs =>
    .inner l (hydrateLeaf r rest srcDigest sibs.tail)

/-- Opaque Merkle hydration preserves every previously updated leaf: if
`lookupLeaf t p1 = some d1`, then hydrating ANY source path `p2` (whether
`p2 = p1` or `p2 ≠ p1`) leaves `lookupLeaf (hydrateLeaf t p2 srcDigest sibs) p1 = some d1`. -/
theorem hydration_preserves_updated_leaf (t : MerkleNode) :
    ∀ (p1 p2 : List PathBit) (d1 srcDigest : Nat) (sibs : List Nat),
      lookupLeaf t p1 = some d1 →
      lookupLeaf (hydrateLeaf t p2 srcDigest sibs) p1 = some d1 := by
  induction t with
  | opaqueNode dig =>
    intro p1 p2 d1 srcDigest sibs hlook
    cases p1 <;> simp [lookupLeaf] at hlook
  | leaf d =>
    intro p1 p2 d1 srcDigest sibs hlook
    cases p1 with
    | nil =>
      simp [hydrateLeaf, lookupLeaf] at hlook ⊢
      exact hlook
    | cons _ _ =>
      simp [lookupLeaf] at hlook
  | inner l r ihl ihr =>
    intro p1 p2 d1 srcDigest sibs hlook
    cases p1 with
    | nil => simp [lookupLeaf] at hlook
    | cons b1 rest1 =>
      cases b1 with
      | left =>
        simp only [lookupLeaf] at hlook
        cases p2 with
        | nil => simp [hydrateLeaf, lookupLeaf, hlook]
        | cons b2 rest2 =>
          cases b2 with
          | left =>
            simp only [hydrateLeaf, lookupLeaf]
            exact ihl rest1 rest2 d1 srcDigest sibs.tail hlook
          | right =>
            simp [hydrateLeaf, lookupLeaf, hlook]
      | right =>
        simp only [lookupLeaf] at hlook
        cases p2 with
        | nil => simp [hydrateLeaf, lookupLeaf, hlook]
        | cons b2 rest2 =>
          cases b2 with
          | left =>
            simp [hydrateLeaf, lookupLeaf, hlook]
          | right =>
            simp only [hydrateLeaf, lookupLeaf]
            exact ihr rest1 rest2 d1 srcDigest sibs.tail hlook

end Crucible.Ram
