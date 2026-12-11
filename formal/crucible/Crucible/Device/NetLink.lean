import Crucible.Core.Machine

/-!
# Deterministic network link (`NetLink`, `MIN_LINK_LATENCY > 0`, `LinkFrameDrawSite`)

Formal 6-part model of `NetLink` (`crates/crucible/crucible-device/src/netlink/link.rs`),
`MIN_LINK_LATENCY` (`crates/crucible/crucible-engine/src/model.rs`, 1 ns = 1,000 ticks),
and `LinkFrameDrawSite` (`crates/crucible/crucible-engine/src/device/link_emission.rs`):

1. **State & Rules**: `minLinkLatency = 1000` (`> 0`), clamped effective latency
   `max (baseLatency + addedLatency) floorTicks`, direction-independent
   `LinkFrameDrawSite` addressing, and `Rules` (with weakened `zeroLatency` knob).
2. **Events & Refusals**: `emitFrame`, `advanceTo`, `configureLatency`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: `floorTicks ≥ minLinkLatency`,
   `baseLatencyTicks ≥ floorTicks`, every emitted delivery strictly advances
   virtual time (`emitTick < deliveryTick`, guaranteeing deadlock freedom), and
   `sameTickLoops = 0`.
5. **Safety, Direction-Independence & Liveness Theorems**:
   - `minLinkLatency_pos`: `0 < minLinkLatency`.
   - `Inv.reach`, `strictly_advancing_delivery` (every in-flight frame satisfies
     `emitTick < deliveryTick`).
   - `draw_site_direction_independent`: `LinkFrameDrawSite` address keys are
     injective on `(streamDomain, streamName, direction, producerSeq, drawRole)`
     and strictly disjoint between opposite link directions (`aToB` vs `bToA`).
   - `can_reach_delivered`: emitted frames drain cleanly on `advanceTo`.
6. **Weakened-Rules Counterexample**: `zeroLatency_allows_same_tick_loop` proves
   that relaxing `MIN_LINK_LATENCY > 0` admits zero-latency emission
   (`deliveryTick = emitTick`), permitting a same-tick feedback loop and
   violating `Inv`.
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

/-- Policy knobs for `NetLink` latency enforcement. -/
structure Rules where
  /-- Enforce `floorTicks ≥ minLinkLatency` (`> 0`) on configuration and emission. -/
  enforceMinLatency : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set permitting zero-latency links (`floorTicks = 0`). -/
def zeroLatency : Rules := { enforceMinLatency := false }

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
  inflight := []
  deliveredCount := 0
  sameTickLoops := 0

/-! ## Part 2: Events and refusals -/

/-- Transitions of `NetLink`. -/
inductive Event where
  /-- Emit a frame on `direction` at `emitTick` with fault `addedLatency`. -/
  | emitFrame (direction : LinkDirection) (emitTick addedLatency payloadId : Nat)
  /-- Advance destination frontier to `limit` and deliver all due frames. -/
  | advanceTo (limit : Nat)
  /-- Reconfigure link floor and base latency. -/
  | configureLatency (newFloor newBase : Nat)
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
  | .emitFrame _ emitTick _ _ => s.currentTick ≤ emitTick
  | .advanceTo limit => s.currentTick ≤ limit
  | .configureLatency newFloor newBase =>
    rules.enforceMinLatency = false ∨ (minLinkLatency ≤ newFloor ∧ newFloor ≤ newBase)

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .emitFrame _ emitTick _ _ =>
    if emitTick < s.currentTick then .error .timeRegression else .ok ()
  | .advanceTo limit =>
    if limit < s.currentTick then .error .timeRegression else .ok ()
  | .configureLatency newFloor newBase =>
    if rules.enforceMinLatency && (newFloor < minLinkLatency || newBase < newFloor) then
      .error .latencyBelowMinimum
    else
      .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | emitFrame _ emitTick _ _ =>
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

/-- Total transition function of `NetLink`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .emitFrame dir emitTick addedLatency payloadId =>
    let effLat := max (s.baseLatencyTicks + addedLatency) s.floorTicks
    let deliveryTick := emitTick + effLat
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
  | emitFrame dir emitTick addedLatency payloadId =>
    have hlatPos : 0 < max (s.baseLatencyTicks + addedLatency) s.floorTicks := by
      have hf := hinv.floorGeMin
      have hmin := minLinkLatency_pos
      omega
    have hstrict : emitTick < emitTick + max (s.baseLatencyTicks + addedLatency) s.floorTicks := by
      omega
    have hnotle : ¬ (emitTick + max (s.baseLatencyTicks + addedLatency) s.floorTicks ≤ emitTick) := by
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

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {base : Nat} {s : State} (r : Star NetLink.step (State.init base) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init base)

/-- Deadlock freedom: every emitted frame in any reachable state strictly
advances virtual time (`emitTick < deliveryTick`). -/
theorem strictly_advancing_delivery {base : Nat} {s : State}
    (r : Star step (State.init base) s) (d : LinkDelivery) (hd : d ∈ s.inflight) :
    d.emitTick < d.deliveryTick :=
  (Inv.reach r).strictlyAdvancing d hd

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

/-! ## Part 6: Weakened-rules counterexample -/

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
  simp [sf, events, run, applyWith, State.init, minLinkLatency] at hzero

end Crucible.Device.NetLink
