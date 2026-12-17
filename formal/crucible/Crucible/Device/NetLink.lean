import Crucible.Core.Machine

/-!
# Deterministic network link (`NetLink`, `MIN_LINK_LATENCY > 0`, `LinkFrameDrawSite`, FIFO `tx_free_at`)

Formal 6-part model of `NetLink` (`crates/crucible/crucible-device/src/netlink/link.rs`),
`MIN_LINK_LATENCY` (`crates/crucible/crucible-engine/src/model.rs`, 1 ns = 1,000 ticks),
`LinkFrameDrawSite` (`crates/crucible/crucible-engine/src/device/link_emission.rs`),
and the per-link FIFO transmitter serialization queue (`tx_free_at`):

1. **State & Rules**: `minLinkLatency = 1000` (`> 0`), clamped effective latency
   `max (baseLatency + addedLatency) floorTicks`, bottleneck bandwidth
   `effectiveBandwidth` (`min` of active bandwidth caps), per-link `txFreeAt`
   FIFO serialization frontier, direction-independent `LinkFrameDrawSite`
   addressing, and `Rules` (with weakened `zeroLatency` and
   `statelessSerialization` knobs).
2. **Events & Refusals**: `emitFrame`, `advanceTo`, `configureLatency`,
   `configureBandwidth`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: `floorTicks ≥ minLinkLatency`,
   `baseLatencyTicks ≥ floorTicks`, every emitted delivery strictly advances
   virtual time (`emitTick < deliveryTick`, guaranteeing deadlock freedom), and
   `sameTickLoops = 0`.
5. **Safety, Direction-Independence, FIFO & Checkpoint Theorems**:
   - `minLinkLatency_pos`: `0 < minLinkLatency`.
   - `Inv.reach`, `strictly_advancing_delivery` (every in-flight frame satisfies
     `emitTick < deliveryTick`).
   - `draw_site_direction_independent`: `LinkFrameDrawSite` address keys are
     injective on `(streamDomain, streamName, direction, producerSeq, drawRole)`
     and strictly disjoint between opposite link directions (`aToB` vs `bToA`).
   - `effectiveBandwidth_is_min`: multiple active bandwidth limits bottleneck on
     `min(active_bandwidths)`.
   - `txFreeAt_monotone`: `s.txFreeAt ≤ s'.txFreeAt` and
     `emitTick + serialization ≤ s'.txFreeAt`.
   - `fifo_preserved_no_jitter_no_reorder`: for any two consecutive frames
     `F1, F2` emitted with `F1.emitTick ≤ F2.emitTick`, equal effective latency,
     `jitter = 0`, and `reorder = 0`, `delivery(F1) ≤ delivery(F2)` regardless
     of frame sizes.
   - `checkpoint_restore_preserves_txFreeAt`: serializing and restoring `State`
     preserves `txFreeAt` identically.
   - `can_reach_delivered`: emitted frames drain cleanly on `advanceTo`.
6. **Weakened-Rules Counterexamples**:
   - `zeroLatency_allows_same_tick_loop`: relaxing `MIN_LINK_LATENCY > 0` admits
     zero-latency emission (`deliveryTick = emitTick`), permitting a same-tick
     feedback loop and violating `Inv`.
   - `stateless_serialization_violates_fifo`: under `trackTxFreeAt = false`, a
     large frame `F1` (1500 B at `t = 0`) followed by a small frame `F2` (64 B
     at `t = 1`) on a bandwidth-capped link with `jitter = 0` and `reorder = 0`
     yields `delivery(F2) < delivery(F1)` (FIFO violation).
-/

namespace Crucible.Device.NetLink

open Crucible

/-! ## Part 1: `MIN_LINK_LATENCY`, `LinkFrameDrawSite`, state, and rules -/

/-- Minimum one-way logical link latency (`MIN_LINK_LATENCY = 1 ns = 1000 ticks`). -/
def minLinkLatency : Nat := 1000

/-- Strictly positive lower bound proof (`MIN_LINK_LATENCY > 0`). -/
theorem minLinkLatency_pos : 0 < minLinkLatency := by decide

/-- Directed edge of a bidirectional World link (`NetworkLinkDirection`). -/
inductive LinkDirection where
  | aToB
  | bToA
  deriving DecidableEq, Repr, BEq

/-- Canonical wire tag of a `LinkDirection`. -/
def LinkDirection.tag : LinkDirection → String
  | .aToB => "a_to_b"
  | .bToA => "b_to_a"

/-- Event-keyed draw address matching `LinkFrameDrawSite` in `crucible-engine`. -/
structure LinkFrameDrawSite where
  /-- RNG stream domain (`crucible.decision-rng.device-stream.v1`). -/
  streamDomain : String
  /-- Logical World link name shared by both directions. -/
  streamName : String
  /-- Directed edge whose producer emitted the frame. -/
  direction : LinkDirection
  /-- Producer's own sequence number (independent of opposite-direction frames). -/
  producerSeq : Nat
  /-- Fixed draw role index within the frame (`0..4` + fault roles). -/
  drawRole : Nat
  deriving DecidableEq, Repr, BEq

/-- Canonical direction-independent RNG address tuple derived from a draw site.
Crucially omits the shared stream cursor (`rng_position`), so opposite-direction
interleavings never perturb a frame's draw address. -/
def LinkFrameDrawSite.addressKey (site : LinkFrameDrawSite) :
    String × String × String × Nat × Nat :=
  (site.streamDomain, site.streamName, site.direction.tag, site.producerSeq, site.drawRole)

/-- Distinct draw sites produce distinct canonical RNG address keys. -/
theorem draw_site_address_injective {a b : LinkFrameDrawSite}
    (h : a.addressKey = b.addressKey) : a = b := by
  cases a with
  | mk d1 n1 dir1 seq1 role1 =>
    cases b with
    | mk d2 n2 dir2 seq2 role2 =>
      simp only [LinkFrameDrawSite.addressKey, Prod.mk.injEq] at h
      rcases h with ⟨rfl, rfl, hdir, rfl, rfl⟩
      cases dir1 <;> cases dir2 <;> simp [LinkDirection.tag] at hdir <;> rfl

/-- Opposite link directions (`aToB` vs `bToA`) always produce disjoint draw
addresses regardless of `producerSeq` or `drawRole`. -/
theorem draw_site_direction_disjoint (dom name : String) (seq1 seq2 role1 role2 : Nat) :
    (LinkFrameDrawSite.mk dom name .aToB seq1 role1).addressKey ≠
      (LinkFrameDrawSite.mk dom name .bToA seq2 role2).addressKey := by
  intro h
  simp [LinkFrameDrawSite.addressKey, LinkDirection.tag] at h

/-- One scheduled in-flight network frame delivery. -/
structure LinkDelivery where
  /-- Exact virtual tick at which the source emitted the frame. -/
  emitTick : Nat
  /-- Exact virtual tick at which the destination will observe the frame. -/
  deliveryTick : Nat
  /-- Direction of travel. -/
  direction : LinkDirection
  /-- Producer sequence number on that directed edge. -/
  producerSeq : Nat
  /-- Frame payload tag. -/
  payloadId : Nat
  deriving DecidableEq, Repr, BEq

/-- Exact logical ticks per virtual nanosecond (`TICKS_PER_NS = 1000`). -/
def ticksPerNs : Nat := 1000

/-- Bottleneck active bandwidth in bits per second (`min(active_bandwidths)`),
or `none` when no bandwidth limit is active. -/
def effectiveBandwidth (caps : List Nat) : Option Nat :=
  caps.foldl
    (fun acc bps =>
      match acc with
      | none => some bps
      | some cur => some (min cur bps))
    none

/-- Exact ceiling serialization delay in ticks for a frame of `lenBytes` bytes
under active bandwidth caps `caps`:
`ceil(lenBytes * 8 * 1_000_000_000 * ticksPerNs / effectiveBandwidth)`.
Returns `0` when unlimited (`effectiveBandwidth = none` or `bps = 0`). -/
def serializationDelayTicks (lenBytes : Nat) (caps : List Nat) : Nat :=
  match effectiveBandwidth caps with
  | none => 0
  | some bps =>
    if bps = 0 then 0
    else (lenBytes * 8 * 1000000000 * ticksPerNs + (bps - 1)) / bps

/-- Policy knobs for `NetLink` latency and FIFO serialization enforcement. -/
structure Rules where
  /-- Enforce `floorTicks ≥ minLinkLatency` (`> 0`) on configuration and emission. -/
  enforceMinLatency : Bool := true
  /-- Track per-link FIFO `txFreeAt` serialization frontier across emitted frames. -/
  trackTxFreeAt : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set permitting zero-latency links (`floorTicks = 0`). -/
def zeroLatency : Rules := { enforceMinLatency := false }

/-- Weakened rule set disabling per-link `txFreeAt` tracking (pre-fix stateless
per-frame serialization, permitting small frames to overtake large frames). -/
def statelessSerialization : Rules := { trackTxFreeAt := false }

/-- State of a deterministic `NetLink`. -/
structure State where
  /-- Configured latency floor in ticks (must be `≥ minLinkLatency` in production). -/
  floorTicks : Nat
  /-- Configured base link latency in ticks. -/
  baseLatencyTicks : Nat
  /-- Consumer-side virtual clock frontier. -/
  currentTick : Nat
  /-- Per-direction independent producer sequence counters. -/
  seqAToB : Nat
  seqBToA : Nat
  /-- Per-link FIFO transmitter serialization frontier (`tx_free_at`). -/
  txFreeAt : Nat := 0
  /-- Active bandwidth limits in bits per second (`min` is the bottleneck). -/
  bandwidthCaps : List Nat := []
  /-- In-flight frames awaiting `advanceTo`. -/
  inflight : List LinkDelivery
  /-- Total frames delivered cleanly to the destination. -/
  deliveredCount : Nat
  /-- Count of same-tick deliveries (`deliveryTick ≤ emitTick`, must remain 0). -/
  sameTickLoops : Nat
  deriving DecidableEq, Repr

/-- Initial `NetLink` state with `baseLatency ≥ floor ≥ minLinkLatency`. -/
def State.init (baseLatency : Nat := minLinkLatency) : State where
  floorTicks := minLinkLatency
  baseLatencyTicks := max baseLatency minLinkLatency
  currentTick := 0
  seqAToB := 0
  seqBToA := 0
  txFreeAt := 0
  bandwidthCaps := []
  inflight := []
  deliveredCount := 0
  sameTickLoops := 0

/-- Serializable checkpoint representation of `NetLink.State`. -/
structure Snapshot where
  floorTicks : Nat
  baseLatencyTicks : Nat
  currentTick : Nat
  seqAToB : Nat
  seqBToA : Nat
  txFreeAt : Nat
  bandwidthCaps : List Nat
  inflight : List LinkDelivery
  deliveredCount : Nat
  sameTickLoops : Nat
  deriving DecidableEq, Repr

/-- Captures a complete `NetLink` state checkpoint, including `txFreeAt`. -/
def State.checkpoint (s : State) : Snapshot where
  floorTicks := s.floorTicks
  baseLatencyTicks := s.baseLatencyTicks
  currentTick := s.currentTick
  seqAToB := s.seqAToB
  seqBToA := s.seqBToA
  txFreeAt := s.txFreeAt
  bandwidthCaps := s.bandwidthCaps
  inflight := s.inflight
  deliveredCount := s.deliveredCount
  sameTickLoops := s.sameTickLoops

/-- Restores a complete `NetLink` state from a captured `Snapshot`. -/
def State.restore (snap : Snapshot) : State where
  floorTicks := snap.floorTicks
  baseLatencyTicks := snap.baseLatencyTicks
  currentTick := snap.currentTick
  seqAToB := snap.seqAToB
  seqBToA := snap.seqBToA
  txFreeAt := snap.txFreeAt
  bandwidthCaps := snap.bandwidthCaps
  inflight := snap.inflight
  deliveredCount := snap.deliveredCount
  sameTickLoops := snap.sameTickLoops

/-! ## Part 2: Events and refusals -/

/-- Transitions of `NetLink`. -/
inductive Event where
  /-- Emit a frame on `direction` at `emitTick` with fault `addedLatency`,
  optional `frameLenBytes`, `jitterTicks`, and `reorderTicks`. -/
  | emitFrame (direction : LinkDirection) (emitTick addedLatency payloadId : Nat)
      (frameLenBytes : Nat := 0) (jitterTicks : Nat := 0) (reorderTicks : Nat := 0)
  /-- Advance destination frontier to `limit` and deliver all due frames. -/
  | advanceTo (limit : Nat)
  /-- Reconfigure link floor and base latency. -/
  | configureLatency (newFloor newBase : Nat)
  /-- Configure active bandwidth limits in bits per second. -/
  | configureBandwidth (caps : List Nat)
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Latency floor or base latency is below `MIN_LINK_LATENCY`. -/
  | latencyBelowMinimum
  /-- Emission or clock advance regressed behind `currentTick`. -/
  | timeRegression
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .emitFrame _ emitTick _ _ _ _ _ => s.currentTick ≤ emitTick
  | .advanceTo limit => s.currentTick ≤ limit
  | .configureLatency newFloor newBase =>
    rules.enforceMinLatency = false ∨ (minLinkLatency ≤ newFloor ∧ newFloor ≤ newBase)
  | .configureBandwidth _ => True

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .emitFrame _ emitTick _ _ _ _ _ =>
    if emitTick < s.currentTick then .error .timeRegression else .ok ()
  | .advanceTo limit =>
    if limit < s.currentTick then .error .timeRegression else .ok ()
  | .configureLatency newFloor newBase =>
    if rules.enforceMinLatency && (newFloor < minLinkLatency || newBase < newFloor) then
      .error .latencyBelowMinimum
    else
      .ok ()
  | .configureBandwidth _ => .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | emitFrame _ emitTick _ _ _ _ _ =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hlt : emitTick < s.currentTick
    · simp [hlt] at h
    · omega
  | advanceTo limit =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hlt : limit < s.currentTick
    · simp [hlt] at h
    · omega
  | configureLatency newFloor newBase =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases he : rules.enforceMinLatency with
    | false => exact .inl rfl
    | true =>
      by_cases hf : newFloor < minLinkLatency
      · simp [he, hf] at h
      · by_cases hb : newBase < newFloor
        · simp [he, hf, hb] at h
        · exact .inr ⟨by omega, by omega⟩
  | configureBandwidth _ =>
    trivial

/-- Total transition function of `NetLink`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .emitFrame dir emitTick addedLatency payloadId frameLenBytes jitterTicks reorderTicks =>
    let effLat := max (s.baseLatencyTicks + addedLatency) s.floorTicks
    let ser := serializationDelayTicks frameLenBytes s.bandwidthCaps
    let txStart := if rules.trackTxFreeAt then max s.txFreeAt emitTick else emitTick
    let txEnd := txStart + ser
    let nextTxFreeAt := if rules.trackTxFreeAt then txEnd else s.txFreeAt
    let deliveryTick := txEnd + effLat + jitterTicks + reorderTicks
    let (seq, nextA, nextB) :=
      match dir with
      | .aToB => (s.seqAToB, s.seqAToB + 1, s.seqBToA)
      | .bToA => (s.seqBToA, s.seqAToB, s.seqBToA + 1)
    let deliv : LinkDelivery :=
      { emitTick, deliveryTick, direction := dir, producerSeq := seq, payloadId }
    let loopBump := if deliveryTick ≤ emitTick then 1 else 0
    { s with
      seqAToB := nextA
      seqBToA := nextB
      txFreeAt := nextTxFreeAt
      inflight := s.inflight ++ [deliv]
      sameTickLoops := s.sameTickLoops + loopBump }
  | .advanceTo limit =>
    let due := s.inflight.filter (fun d => d.deliveryTick ≤ limit)
    let remaining := s.inflight.filter (fun d => !(d.deliveryTick ≤ limit))
    { s with
      currentTick := limit
      inflight := remaining
      deliveredCount := s.deliveredCount + due.length }
  | .configureLatency newFloor newBase =>
    { s with
      floorTicks := newFloor
      baseLatencyTicks := newBase }
  | .configureBandwidth caps =>
    { s with bandwidthCaps := caps }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `NetLink` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant of `NetLink` enforcing strictly positive latency and deadlock freedom. -/
structure Inv (s : State) : Prop where
  /-- Floor latency is at least `MIN_LINK_LATENCY` (`> 0`). -/
  floorGeMin : minLinkLatency ≤ s.floorTicks
  /-- Base latency is at least `floorTicks`. -/
  baseGeFloor : s.floorTicks ≤ s.baseLatencyTicks
  /-- Every in-flight delivery strictly advances virtual time (`emitTick < deliveryTick`). -/
  strictlyAdvancing : ∀ d ∈ s.inflight, d.emitTick < d.deliveryTick
  /-- Zero same-tick loops occurred. -/
  noSameTickLoops : s.sameTickLoops = 0

/-! ## Part 5: Safety and reachability theorems -/

/-- `State.init base` satisfies `Inv`. -/
theorem Inv.init (base : Nat) : Inv (State.init base) where
  floorGeMin := Nat.le_refl _
  baseGeFloor := Nat.le_max_right base minLinkLatency
  strictlyAdvancing := fun _ hm => by cases hm
  noSameTickLoops := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | emitFrame dir emitTick addedLatency payloadId frameLenBytes jitterTicks reorderTicks =>
    have hlatPos : 0 < max (s.baseLatencyTicks + addedLatency) s.floorTicks := by
      have hf := hinv.floorGeMin
      have hmin := minLinkLatency_pos
      omega
    have hstrict :
        emitTick <
          max s.txFreeAt emitTick + serializationDelayTicks frameLenBytes s.bandwidthCaps +
            max (s.baseLatencyTicks + addedLatency) s.floorTicks + jitterTicks + reorderTicks := by
      omega
    have hnotle :
        ¬ (max s.txFreeAt emitTick + serializationDelayTicks frameLenBytes s.bandwidthCaps +
            max (s.baseLatencyTicks + addedLatency) s.floorTicks + jitterTicks + reorderTicks ≤
            emitTick) := by
      omega
    cases dir with
    | aToB =>
      refine
        { floorGeMin := hinv.floorGeMin
          baseGeFloor := hinv.baseGeFloor
          strictlyAdvancing := fun d hm => by
            simp only [applyWith, List.mem_append, List.mem_singleton] at hm
            rcases hm with hold | rfl
            · exact hinv.strictlyAdvancing d hold
            · exact hstrict
          noSameTickLoops := by
            simp [applyWith, hnotle, hinv.noSameTickLoops] }
    | bToA =>
      refine
        { floorGeMin := hinv.floorGeMin
          baseGeFloor := hinv.baseGeFloor
          strictlyAdvancing := fun d hm => by
            simp only [applyWith, List.mem_append, List.mem_singleton] at hm
            rcases hm with hold | rfl
            · exact hinv.strictlyAdvancing d hold
            · exact hstrict
          noSameTickLoops := by
            simp [applyWith, hnotle, hinv.noSameTickLoops] }
  | advanceTo limit =>
    exact
      { floorGeMin := hinv.floorGeMin
        baseGeFloor := hinv.baseGeFloor
        strictlyAdvancing := fun d hm => by
          simp only [applyWith, List.mem_filter] at hm
          exact hinv.strictlyAdvancing d hm.1
        noSameTickLoops := hinv.noSameTickLoops }
  | configureLatency newFloor newBase =>
    rcases hallow with hfalse | ⟨hf, hb⟩
    · cases hfalse
    · exact
        { floorGeMin := hf
          baseGeFloor := hb
          strictlyAdvancing := hinv.strictlyAdvancing
          noSameTickLoops := hinv.noSameTickLoops }
  | configureBandwidth caps =>
    exact
      { floorGeMin := hinv.floorGeMin
        baseGeFloor := hinv.baseGeFloor
        strictlyAdvancing := hinv.strictlyAdvancing
        noSameTickLoops := hinv.noSameTickLoops }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {base : Nat} {s : State} (r : Star NetLink.step (State.init base) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init base)

/-- Deadlock freedom: every emitted frame in any reachable state strictly
advances virtual time (`emitTick < deliveryTick`). -/
theorem strictly_advancing_delivery {base : Nat} {s : State}
    (r : Star step (State.init base) s) (d : LinkDelivery) (hd : d ∈ s.inflight) :
    d.emitTick < d.deliveryTick :=
  (Inv.reach r).strictlyAdvancing d hd

private theorem foldl_min_acc (caps : List Nat) (acc : Nat) :
    ∃ m,
      caps.foldl
        (fun a bps => match a with | none => some bps | some cur => some (min cur bps))
        (some acc) = some m ∧
      (m = acc ∨ m ∈ caps) ∧
      m ≤ acc ∧
      ∀ b ∈ caps, m ≤ b := by
  induction caps generalizing acc with
  | nil =>
    exact ⟨acc, rfl, .inl rfl, Nat.le_refl acc, fun _ h => nomatch h⟩
  | cons x xs ih =>
    rcases ih (min acc x) with ⟨m, hfold, hmem, hle, hall⟩
    refine ⟨m, hfold, ?_, Nat.le_trans hle (Nat.min_le_left acc x), ?_⟩
    · rcases hmem with rfl | hxs
      · by_cases hax : acc ≤ x
        · left; exact Nat.min_eq_left hax
        · right; rw [Nat.min_eq_right (Nat.le_of_not_ge hax)]; exact List.mem_cons_self
      · right; exact List.mem_cons_of_mem x hxs
    · intro b hb
      rcases List.mem_cons.mp hb with rfl | hxs
      · exact Nat.le_trans hle (Nat.min_le_right acc b)
      · exact hall b hxs

/-- Multiple active bandwidth limits bottleneck on the exact minimum active rate. -/
theorem effectiveBandwidth_is_min (head : Nat) (tail : List Nat) :
    ∃ m,
      effectiveBandwidth (head :: tail) = some m ∧
      m ∈ head :: tail ∧
      ∀ b ∈ head :: tail, m ≤ b := by
  unfold effectiveBandwidth
  rcases foldl_min_acc tail head with ⟨m, hfold, hmem, hle, hall⟩
  refine ⟨m, hfold, ?_, ?_⟩
  · rcases hmem with rfl | htail
    · exact List.mem_cons_self
    · exact List.mem_cons_of_mem head htail
  · intro b hb
    rcases List.mem_cons.mp hb with rfl | htail
    · exact hle
    · exact hall b htail

/-- Per-link `txFreeAt` advances monotonically on every frame emission and is
always at least `emitTick + serializationDelayTicks`. -/
theorem txFreeAt_monotone (s : State) (dir : LinkDirection)
    (emitTick addedLatency payloadId frameLenBytes jitterTicks reorderTicks : Nat) :
    let s' :=
      apply s (.emitFrame dir emitTick addedLatency payloadId frameLenBytes jitterTicks reorderTicks)
    s.txFreeAt ≤ s'.txFreeAt ∧
      emitTick + serializationDelayTicks frameLenBytes s.bandwidthCaps ≤ s'.txFreeAt := by
  simp only [apply, applyWith, ↓reduceIte]
  constructor <;> omega

/-- Per-link FIFO preservation: for any two consecutive frames `F1, F2` emitted
with `emit₁ ≤ emit₂` under equal `addedLatency`, `jitter = 0`, and `reorder = 0`,
`delivery(F1) ≤ delivery(F2)` regardless of frame sizes. -/
theorem fifo_preserved_no_jitter_no_reorder
    (s : State) (dir₁ dir₂ : LinkDirection)
    (emit₁ emit₂ addedLatency id₁ id₂ len₁ len₂ : Nat)
    (_hemit : emit₁ ≤ emit₂) :
    let s₁ := apply s (.emitFrame dir₁ emit₁ addedLatency id₁ len₁ 0 0)
    let s₂ := apply s₁ (.emitFrame dir₂ emit₂ addedLatency id₂ len₂ 0 0)
    ∃ d₁ d₂,
      s₁.inflight = s.inflight ++ [d₁] ∧
      s₂.inflight = s.inflight ++ [d₁, d₂] ∧
      d₁.deliveryTick ≤ d₂.deliveryTick := by
  dsimp only [apply, applyWith]
  let effLat := max (s.baseLatencyTicks + addedLatency) s.floorTicks
  let ser₁ := serializationDelayTicks len₁ s.bandwidthCaps
  let ser₂ := serializationDelayTicks len₂ s.bandwidthCaps
  let txEnd₁ := max s.txFreeAt emit₁ + ser₁
  let txEnd₂ := max txEnd₁ emit₂ + ser₂
  let p₁ :=
    match dir₁ with
    | .aToB => (s.seqAToB, s.seqAToB + 1, s.seqBToA)
    | .bToA => (s.seqBToA, s.seqAToB, s.seqBToA + 1)
  let p₂ :=
    match dir₂ with
    | .aToB => (p₁.2.1, p₁.2.1 + 1, p₁.2.2)
    | .bToA => (p₁.2.2, p₁.2.1, p₁.2.2 + 1)
  let d₁ : LinkDelivery :=
    { emitTick := emit₁, deliveryTick := txEnd₁ + effLat + 0 + 0,
      direction := dir₁, producerSeq := p₁.1, payloadId := id₁ }
  let d₂ : LinkDelivery :=
    { emitTick := emit₂, deliveryTick := txEnd₂ + effLat + 0 + 0,
      direction := dir₂, producerSeq := p₂.1, payloadId := id₂ }
  refine ⟨d₁, d₂, ?_, ?_, ?_⟩
  · simp [d₁, p₁, txEnd₁, ser₁, effLat]
  · simp [d₁, d₂, p₁, p₂, txEnd₁, txEnd₂, ser₁, ser₂, effLat, List.append_assoc]
  · simp only [d₁, d₂, txEnd₁, txEnd₂]
    omega

/-- Serializing and restoring `NetLink.State` preserves `txFreeAt` and the full state
identically. -/
theorem checkpoint_restore_preserves_txFreeAt (s : State) :
    (State.restore (State.checkpoint s)).txFreeAt = s.txFreeAt ∧
      State.restore (State.checkpoint s) = s := by
  cases s
  exact ⟨rfl, rfl⟩

/-- Emitting bidirectional frames and delivering them on `advanceTo` is reachable. -/
theorem can_reach_delivered :
    CanReach step (fun s => s.deliveredCount = 2 ∧ s.inflight = [])
      (State.init minLinkLatency) := by
  let events : List Event :=
    [.emitFrame .aToB 500 0 1,
     .emitFrame .bToA 500 250 2,
     .advanceTo 1750]
  let sf := run apply (State.init minLinkLatency) events
  have hok : machine.replayStrict 0 (State.init minLinkLatency) events = .ok sf := rfl
  exact ⟨sf, StepMachine.replayStrict_reaches machine hok, by decide⟩

/-! ## Part 6: Weakened-rules counterexamples -/

/-- Under `zeroLatency`, setting `floorTicks = 0` and `baseLatencyTicks = 0`
allows emitting a frame with `deliveryTick = emitTick`, creating a same-tick
causal loop (`sameTickLoops = 1`) and violating `Inv`. -/
theorem zeroLatency_allows_same_tick_loop :
    ∃ s, Star (stepWith zeroLatency) (State.init minLinkLatency) s ∧
      s.sameTickLoops = 1 ∧ ¬ Inv s := by
  let events : List Event :=
    [.configureLatency 0 0, .emitFrame .aToB 500 0 99]
  let sf := run (applyWith zeroLatency) (State.init minLinkLatency) events
  have hok : (machineWith zeroLatency).replayStrict 0 (State.init minLinkLatency) events = .ok sf :=
    rfl
  refine ⟨sf, StepMachine.replayStrict_reaches (machineWith zeroLatency) hok, rfl, ?_⟩
  intro hinv
  have hzero := hinv.noSameTickLoops
  simp [sf, events, run, applyWith, State.init, minLinkLatency,
    serializationDelayTicks, effectiveBandwidth] at hzero

/-- Pre-fix negative counterexample: under `statelessSerialization`
(`trackTxFreeAt = false`), on a 10 Mbps bandwidth-capped link with `jitter = 0`
and `reorder = 0`, emitting a large 1500 B frame `F1` at `t = 0` followed by a
small 64 B frame `F2` at `t = 1` yields `delivery(F2) < delivery(F1)` — `F2`
overtakes `F1`, violating link FIFO serialization. -/
theorem stateless_serialization_violates_fifo :
    ∃ s d₁ d₂,
      Star (stepWith statelessSerialization) (State.init minLinkLatency) s ∧
      s.inflight = [d₁, d₂] ∧
      d₁.emitTick ≤ d₂.emitTick ∧
      d₂.deliveryTick < d₁.deliveryTick := by
  let events : List Event :=
    [.configureBandwidth [10000000],
     .emitFrame .aToB 0 0 1 1500 0 0,
     .emitFrame .aToB 1 0 2 64 0 0]
  let sf := run (applyWith statelessSerialization) (State.init minLinkLatency) events
  have hok :
      (machineWith statelessSerialization).replayStrict 0 (State.init minLinkLatency) events =
        .ok sf :=
    rfl
  refine ⟨sf,
    { emitTick := 0, deliveryTick := 1200001000, direction := .aToB, producerSeq := 0, payloadId := 1 },
    { emitTick := 1, deliveryTick := 51201001, direction := .aToB, producerSeq := 1, payloadId := 2 },
    StepMachine.replayStrict_reaches (machineWith statelessSerialization) hok,
    rfl, by decide, by decide⟩

end Crucible.Device.NetLink
