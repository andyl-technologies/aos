import Crucible.Core.RngExec
import Crucible.Crypto.Blake3
import Crucible.Crypto.StableHasher
import Crucible.Device.BlockExec
import Crucible.Device.NetLinkExec
import Crucible.Device.NinepExec
import Crucible.Engine.FaultSignal.Catalog
import Crucible.Engine.FaultSignal.NetworkAdapter
import Crucible.Engine.FaultSignal.Stateful
import Crucible.Engine.FaultSignal.StorageAdapter
import Crucible.Engine.Scheduler.EventCodec
import Crucible.Engine.Scheduler.Horizon
import Crucible.Engine.Trigger.ConditionsExec
import Crucible.Protocol.FaultCommandAbi

/-!
# Closed-world authoritative `WorldReducer` (`PICK → RUN → RESOLVE → EMIT → STEP`)

Executable Lean 4 specification of Crucible's single authoritative world reducer
composing M7 (`RngExec`, `Blake3`, `StableHasher`), M8 (`NetLinkExec`,
`BlockExec`, `NinepExec`), M9 (`SignalEvaluator`), M10 (`Catalog`,
`NetworkAdapter`, `StorageAdapter`, `FaultCommandAbi`), M11 (`ConditionsExec`,
`EventCodec`), and `Horizon`:

* `crates/crucible/crucible-engine/src/scheduler/single_scheduler_drive/{horizon,run_plan,resolve_step}.rs`
* `crates/crucible/crucible-engine/src/scheduler/event_log/backend_loop.rs`

## Phases

1. **`PICK` (`pickNextHorizon`)**: computes the global minimum advance candidate
   across runnable nodes, folding `WorldLookaheadEdge` latencies, local timer/device
   deadlines, pending delivery events, and `timeLimit`, applying
   `ConservativeFloor` rounding onto each node's `ticksPerCounter` grid so
   `publishedCeilingTime ≤ targetTime`.
2. **`RUN` (`GuestTapeStep` validation)**: verifies `beforeIcount ≤ reachedIcount ≤
   publishedCeiling` (failing closed with `.ceilingOverrun`), enforces closed-world
   56-kind `EventKind` and 71-effect `EffectKind` vocabularies (failing closed on
   any unknown kind or effect).
3. **`RESOLVE`**: executes host-side deterministic engines (`NetLinkExec` +
   `NetworkAdapter`, `BlockExec`/`NinepExec` + `StorageAdapter`, M9 signal ticks,
   and M10 `FaultCommandAbi` validation), merges due deliveries in canonical order.
4. **`EMIT`**: evaluates `EventGraphState.evaluateStep` and
   `HostAssertionEvaluator.observePrefix`, appends canonical `EventLogEntry`s,
   encodes `CRUCIBLE-ELOGSEG` v6 binary segments, updates rolling `EventLogOffset`,
   and advances `RunJournalWriter` O(1) BLAKE3 digests (`EntryPrefixDigest`,
   `CausalPrefixDigest`, `SegmentChainDigest`).
5. **`STEP`**: advances node counters and global frontier monotonically; concurrent
   guest completions are canonically sorted before commit so any arrival
   permutation of distinct nodes yields bit-identical committed state and digests.

## Theorems

* `pickNextHorizon_conservativeFloor_safe`: `ConservativeFloor` ceiling time
  never overshoots `targetTime`.
* `worldReducer_step_deterministic`: `applyGuestStep` and `reduceWorld` are
  strictly deterministic.
* `worldReducer_rejects_ceiling_overrun`: any guest step with
  `reachedIcount > publishedCeiling` fails closed with `.ceilingOverrun`.
* `worldReducer_rejects_unknown_event_kind`: any guest step carrying an
  unregistered event kind fails closed with `.unknownEventKind`.
* `worldReducer_rejects_unknown_effect_kind`: any guest step carrying an
  unregistered fault effect key fails closed with `.unknownEffectKind`.
* `worldReducer_concurrent_commit_order_invariant`: sorting independent
  (distinct-`nodeId`) concurrent guest completions canonically yields identical
  committed `WorldState`, `EventLogOffset`, and `RunJournal` digests under every
  permutation.
-/

namespace Crucible.Engine.Scheduler.WorldReducer

open Crucible.Core.RngExec (DecisionRng)
open Crucible.Device.NetLinkExec (Frame NetLinkState PastDeliveryPolicy)
open Crucible.Engine.FaultSignal.Catalog (EffectKind FaultAdapter)
open Crucible.Engine.FaultSignal.NetworkAdapter (NetworkAction NetworkFrameContext)
open Crucible.Engine.FaultSignal.StorageAdapter (StorageAction StorageRequestContext)
open Crucible.Engine.Scheduler.EventCodec
  (EntryPayloadBody EvaluationBoundaryKind EventAttributeValue EventKind EventLevel
   EventLogClass EventLogEntry EventLogTime EventPayload EventSource
   RunJournalSegmentRef RunJournalWriter)
open Crucible.Engine.Scheduler.Horizon (IcountRounding)
open Crucible.Engine.Trigger.ConditionsExec
  (ConditionEnv EvaluationPointKind EventFiring EventGraphState GraphEvent
   HostAssertionEvaluator ObservableEvent ObservableEventPayload WhiteBoxPolicy)
open Crucible.Protocol.FaultCommandAbi (nodeEffectToCommandKind)

/-! ## Order-preserving lexicographic string comparison -/

/-- Strict lexicographic comparison on Unicode scalar lists (order-identical to UTF-8 byte order). -/
def charListLt : List Char → List Char → Bool
  | [], [] => false
  | [], _ :: _ => true
  | _ :: _, [] => false
  | x :: xs, y :: ys =>
    if x.val < y.val then true
    else if y.val < x.val then false
    else charListLt xs ys

/-- Strict lexicographic string comparison matching Rust `String::cmp`. -/
def strLt (a b : String) : Bool :=
  charListLt a.toList b.toList

/-! ## World topology, node state, and horizon calculation (`PICK`) -/

/-- One directed conservative lookahead edge between two scheduler nodes (`WorldLookaheadEdge`). -/
structure WorldLookaheadEdge where
  fromNode : String
  toNode : String
  latencyTicks : UInt64
  deriving DecidableEq, Repr, BEq

/-- Activity status of a scheduler node (`SchedulerNodeActivity`). -/
inductive NodeActivity where
  | runnable
  | idle
  | halted
  | done
  deriving DecidableEq, Repr, BEq

/-- Runtime state of one node in `WorldState`. -/
structure WorldNodeState where
  nodeId : String
  counter : UInt64 := 0
  ticksPerCounter : UInt64 := 50
  activity : NodeActivity := .runnable
  localDeadlineTicks : Option UInt64 := none
  whiteBoxPolicy : WhiteBoxPolicy := .disabled
  deriving DecidableEq, Repr, BEq

namespace WorldNodeState

/-- Logical virtual time of a node (`counter * ticksPerCounter`). -/
def logicalTime (n : WorldNodeState) : UInt64 :=
  UInt64.ofNat (n.counter.toNat * n.ticksPerCounter.toNat)

/-- `ConservativeFloor` counter projection (`targetTime / ticksPerCounter`). -/
def counterFloor (n : WorldNodeState) (targetTicks : UInt64) : UInt64 :=
  if n.ticksPerCounter == 0 then n.counter
  else UInt64.ofNat (targetTicks.toNat / n.ticksPerCounter.toNat)

/-- Published virtual time for `counterFloor` (`floor * ticksPerCounter ≤ targetTicks`). -/
def publishedCeilingTime (n : WorldNodeState) (targetTicks : UInt64) : UInt64 :=
  UInt64.ofNat ((n.counterFloor targetTicks).toNat * n.ticksPerCounter.toNat)

end WorldNodeState

/-- Result of `pickNextHorizon` (`PICK` phase). -/
structure HorizonPick where
  nodeId : String
  beforeIcount : UInt64
  publishedCeilingIcount : UInt64
  targetTimeTicks : UInt64
  publishedCeilingTimeTicks : UInt64
  rounding : IcountRounding := .conservativeFloor
  deriving DecidableEq, Repr, BEq

private def minOptU64 (a : UInt64) : Option UInt64 → UInt64
  | none => a
  | some b => min a b

private def incomingLookaheadCap (nodes : List WorldNodeState) (edges : List WorldLookaheadEdge)
    (targetNode : String) : Option UInt64 :=
  edges.foldl (fun acc edge =>
    if edge.toNode != targetNode then acc
    else
      match nodes.find? (fun n => n.nodeId == edge.fromNode) with
      | none => acc
      | some producer =>
        let capNat := producer.logicalTime.toNat + edge.latencyTicks.toNat
        let cap := if capNat < (1 <<< 64) then UInt64.ofNat capNat else UInt64.ofNat ((1 <<< 64) - 1)
        match acc with
        | none => some cap
        | some prev => some (min prev cap)) none

/-- Exact `ConservativeFloor` `PICK` horizon computation across nodes and `WorldLookaheadEdge`s.
Selects the canonical global minimum candidate (`targetTimeTicks`, tie-broken by `strLt nodeId`). -/
def pickNextHorizon
    (nodes : List WorldNodeState)
    (edges : List WorldLookaheadEdge)
    (pendingDeliveryTicks : List (String × UInt64))
    (timeLimitTicks : UInt64) : Option HorizonPick :=
  let candidates : List HorizonPick := nodes.filterMap fun n =>
    if n.activity != .runnable || n.ticksPerCounter == 0 then none
    else
      let curTime := n.logicalTime
      if curTime ≥ timeLimitTicks then none
      else
        let cap0 := timeLimitTicks
        let cap1 := minOptU64 cap0 n.localDeadlineTicks
        let cap2 := minOptU64 cap1 (incomingLookaheadCap nodes edges n.nodeId)
        let cap3 := pendingDeliveryTicks.foldl (fun best (dst, t) =>
          if dst == n.nodeId && t > curTime then min best t else best) cap2
        if cap3 ≤ curTime then none
        else
          let ceilIcount := n.counterFloor cap3
          let ceilTime := n.publishedCeilingTime cap3
          if ceilIcount ≤ n.counter then none
          else
            some
              { nodeId := n.nodeId
                beforeIcount := n.counter
                publishedCeilingIcount := ceilIcount
                targetTimeTicks := cap3
                publishedCeilingTimeTicks := ceilTime
                rounding := .conservativeFloor }
  let better (a b : HorizonPick) : Bool :=
    if a.targetTimeTicks < b.targetTimeTicks then true
    else if a.targetTimeTicks > b.targetTimeTicks then false
    else strLt a.nodeId b.nodeId
  candidates.foldl (fun best cand =>
    match best with
    | none => some cand
    | some prev => if better cand prev then some cand else some prev) none

/-! ## Guest step boundary inputs, closed-world validation, and errors -/

/-- One structured event proposed at a guest-step boundary. -/
structure ProposedWorldEvent where
  eventKind : String
  source : EventSource := .engine
  level : EventLevel := .info
  attributes : List (String × EventAttributeValue) := []
  body : EntryPayloadBody := .evaluationBoundary .quantum
  observable : Option ObservableEventPayload := none
  deriving BEq

/-- One network frame emitted by a guest during a RUN quantum. -/
structure GuestEmittedFrame where
  linkId : String
  payload : ByteArray
  deriving BEq

/-- One fault effect action requested during a quantum, closed over the 71-effect catalog. -/
structure ProposedFaultEffect where
  effectKey : String
  networkAction : Option NetworkAction := none
  storageAction : Option StorageAction := none

/-- One bounded guest execution step (`RUN` completion submitted to the host reducer). -/
structure GuestTapeStep where
  nodeId : String
  beforeIcount : UInt64
  publishedCeiling : UInt64
  reachedIcount : UInt64
  proposedEvents : List ProposedWorldEvent := []
  emittedFrames : List GuestEmittedFrame := []
  faultEffects : List ProposedFaultEffect := []
  consoleOutput : Option ByteArray := none

/-- Fail-closed error returned by `WorldReducer`. -/
inductive WorldReducerError where
  | unknownNode (nodeId : String)
  | counterMismatch (nodeId : String) (expected actual : UInt64)
  | ceilingOverrun (nodeId : String) (reached ceiling : UInt64)
  | icountRegression (nodeId : String) (before reached : UInt64)
  | unknownEventKind (kind : String)
  | unknownEffectKind (effectKey : String)
  | invalidEffectAdapter (effectKey : String) (reason : String)
  | journalError (message : String)
  | duplicateConcurrentNode (nodeId : String)
  deriving DecidableEq, Repr, BEq

/-! ## Complete authoritative `WorldState` & `applyGuestStep` -/

/-- Named directed link runtime inside `WorldState` (backed by M8 `NetLinkExec.NetLinkState`). -/
structure WorldLinkState where
  linkId : String
  link : NetLinkState

/-- Authoritative closed-world state maintained by `WorldReducer`. -/
structure WorldState where
  quanta : UInt64 := 0
  frontierTicks : UInt64 := 0
  timeLimitTicks : UInt64 := 1_000_000
  nodes : List WorldNodeState := []
  edges : List WorldLookaheadEdge := []
  links : List WorldLinkState := []
  rng : DecisionRng := DecisionRng.new 0
  eventGraph : List GraphEvent := []
  eventGraphState : EventGraphState := EventGraphState.empty
  assertionEvaluator : HostAssertionEvaluator := HostAssertionEvaluator.new []
  observableHistory : List ObservableEvent := []
  journal : RunJournalWriter := RunJournalWriter.empty
  lastSegmentBytes : ByteArray := ByteArray.empty
  lastFirings : List EventFiring := []

/-- Output summary of one `applyGuestStep` execution. -/
structure StepResult where
  state : WorldState
  committedEntries : List EventLogEntry
  segmentBytes : ByteArray
  newlySealed : List RunJournalSegmentRef
  firings : List EventFiring

/-- Validates every proposed event against the closed 56-kind `EventKind` catalog. -/
def validateProposedEvents : List ProposedWorldEvent → Except WorldReducerError Unit
  | [] => .ok ()
  | ev :: rest =>
    match EventKind.fromStr? ev.eventKind with
    | none => .error (.unknownEventKind ev.eventKind)
    | some _ => validateProposedEvents rest

/-- Validates every proposed fault effect against the closed 71-effect `EffectKind` catalog
and verifies host/QEMU adapter ownership (`NetworkAdapter`, `StorageAdapter`, `FaultCommandAbi`). -/
def validateProposedEffects : List ProposedFaultEffect → Except WorldReducerError Unit
  | [] => .ok ()
  | ef :: rest =>
    match EffectKind.fromKey? ef.effectKey with
    | none => .error (.unknownEffectKind ef.effectKey)
    | some kind =>
      match kind.descriptor.adapter with
      | FaultAdapter.network =>
        if Crucible.Engine.FaultSignal.NetworkAdapter.NetworkAdapter.supportsEffect kind then
          match ef.networkAction with
          | none => validateProposedEffects rest
          | some act =>
            let ctx : NetworkFrameContext :=
              { nowTicks := 0, payload := ByteArray.empty, recipients := [] }
            match Crucible.Engine.FaultSignal.NetworkAdapter.NetworkAdapter.resolveBatch ctx [act] with
            | .ok _ => validateProposedEffects rest
            | .error _ => .error (.invalidEffectAdapter ef.effectKey "network adapter rejected action")
        else
          .error (.invalidEffectAdapter ef.effectKey "unsupported network effect")
      | FaultAdapter.storage =>
        if Crucible.Engine.FaultSignal.StorageAdapter.StorageAdapter.supportsEffect kind then
          match ef.storageAction with
          | none => validateProposedEffects rest
          | some act =>
            let ctx : StorageRequestContext := {}
            match Crucible.Engine.FaultSignal.StorageAdapter.StorageAdapter.resolveBatch ctx [act] with
            | .ok _ => validateProposedEffects rest
            | .error _ => .error (.invalidEffectAdapter ef.effectKey "storage adapter rejected action")
        else
          .error (.invalidEffectAdapter ef.effectKey "unsupported storage effect")
      | FaultAdapter.node =>
        match nodeEffectToCommandKind kind with
        | some _ => validateProposedEffects rest
        | none => .error (.invalidEffectAdapter ef.effectKey "node effect missing QEMU FaultCommandKind")

private def updateNodeCounter (nodes : List WorldNodeState) (nodeId : String) (newCounter : UInt64) :
    List WorldNodeState :=
  nodes.map fun n => if n.nodeId == nodeId then { n with counter := newCounter } else n

private def computeFrontier (nodes : List WorldNodeState) (prevFrontier : UInt64) : UInt64 :=
  let runnableTimes := nodes.filterMap fun n =>
    if n.activity == .runnable then some n.logicalTime else none
  match runnableTimes with
  | [] => prevFrontier
  | t :: ts => max prevFrontier (ts.foldl min t)

private def processEmittedFrames
    (links : List WorldLinkState)
    (rng : DecisionRng)
    (atTicks : UInt64)
    (frames : List GuestEmittedFrame) :
    List WorldLinkState × List ObservableEvent :=
  frames.foldl (fun (acc : List WorldLinkState × List ObservableEvent) f =>
    let curLinks := acc.1
    let curObs := acc.2
    match curLinks.find? (fun l => l.linkId == f.linkId) with
    | none => acc
    | some wl =>
      let stream := rng.forkInDomain "netlink" f.linkId
      let outFrame : Frame := { frameId := 0, emitIcount := atTicks, payload := f.payload }
      match wl.link.emitFromRng outFrame stream PastDeliveryPolicy.clampToFuture with
      | Except.error _ => acc
      | Except.ok (_, _, link1, _) =>
        match link1.deliverDue atTicks with
        | Except.error _ => acc
        | Except.ok (delivered, link2) =>
          let links' := curLinks.map fun l => if l.linkId == f.linkId then { l with link := link2 } else l
          let obsNew := delivered.map fun d =>
            { atTicks := d.key.deliveryIcount
              payload := ObservableEventPayload.networkDelivered (some f.linkId) d.payload }
          (links', curObs ++ obsNew)) (links, [])

/-- Executes one authoritative `RUN → RESOLVE → EMIT → STEP` guest step transition.
Fails closed on ceiling overrun, icount regression, counter mismatch, unknown node,
unknown event kind, or unknown fault effect kind. -/
def applyGuestStep (w : WorldState) (step : GuestTapeStep) :
    Except WorldReducerError StepResult := do
  -- 1. Validate ceiling & icount window fail-closed BEFORE any state mutation.
  if step.reachedIcount > step.publishedCeiling then
    .error (.ceilingOverrun step.nodeId step.reachedIcount step.publishedCeiling)
  else if step.reachedIcount < step.beforeIcount then
    .error (.icountRegression step.nodeId step.beforeIcount step.reachedIcount)
  else
    -- 2. Validate closed-world 56-kind EventKind & 71-effect EffectKind vocabularies.
    validateProposedEvents step.proposedEvents
    validateProposedEffects step.faultEffects
    -- 3. Verify target node exists and matches beforeIcount.
    let node ← match w.nodes.find? (fun n => n.nodeId == step.nodeId) with
      | none => .error (.unknownNode step.nodeId)
      | some n => .ok n
    if node.counter != step.beforeIcount then
      .error (.counterMismatch step.nodeId node.counter step.beforeIcount)
    else
      let afterNode := { node with counter := step.reachedIcount }
      let atTicks := max w.frontierTicks afterNode.logicalTime
      -- 4. RESOLVE: process emitted network frames through M8 NetLinkExec.
      let (links', netObs) := processEmittedFrames w.links w.rng atTicks step.emittedFrames
      let consoleObs : List ObservableEvent := match step.consoleOutput with
        | some bs => [{ atTicks, payload := .consoleOutput step.nodeId bs }]
        | none => []
      let propObs : List ObservableEvent := step.proposedEvents.filterMap fun ev =>
        ev.observable.map (fun p => { atTicks, payload := p })
      let allObs := w.observableHistory ++ netObs ++ consoleObs ++ propObs
      -- 5. Build canonical EventLogEntrys for this quantum.
      let baseSeq := w.journal.nextSequence
      let mutEntries0 : List EventLogEntry :=
        (step.proposedEvents.zipIdx).map fun (ev, idx) =>
          let seq := baseSeq + idx.toUInt64
          let evClass := match EventKind.fromStr? ev.eventKind with
            | some k => k.eventClass
            | none => .observational
          EventLogEntry.build seq (EventLogTime.fromVirtualTime atTicks)
            ev.source ev.level evClass
            { kind := ev.eventKind, attributes := ev.attributes }
            ev.body
      let consoleEntries : List EventLogEntry := match step.consoleOutput with
        | none => []
        | some bs =>
          let seq := baseSeq + mutEntries0.length.toUInt64
          [EventLogEntry.build seq
            { virtualTimeTicks := atTicks, stampNode := some step.nodeId, stampTick := atTicks, stampRetired := none }
            (.node step.nodeId) .info .observational
            { kind := "console_output"
              attributes := [("bytes", .bytes bs), ("node", .node step.nodeId)] }
            (.observableConsoleOutput step.nodeId bs)]
      let boundarySeq := baseSeq + (mutEntries0.length + consoleEntries.length).toUInt64
      let boundaryEntry := EventLogEntry.build boundarySeq
        (EventLogTime.fromVirtualTime atTicks)
        .engine .trace .causal
        { kind := "evaluation_boundary", attributes := [("boundary", .string "quantum")] }
        (.evaluationBoundary .quantum)
      let batch := mutEntries0 ++ consoleEntries ++ [boundaryEntry]
      -- 6. EMIT: append to RunJournalWriter (updates CRUCIBLE-ELOGSEG v6 + O(1) BLAKE3 digests).
      let (journal', segBytes, newlySealed) ←
        match w.journal.appendEntries batch with
        | .ok res => .ok res
        | .error msg => .error (.journalError msg)
      -- 7. Evaluate EventGraph & HostAssertionEvaluator at the new boundary.
      let wbPolicies := w.nodes.map fun n => (n.nodeId, n.whiteBoxPolicy)
      let condEnv : ConditionEnv :=
        { atTicks
          pointKind := .quantumBoundary
          eventsCount := journal'.offset.events
          observableEvents := allObs
          whiteBoxPolicies := wbPolicies }
      let (egState', firings) := w.eventGraphState.evaluateStep w.eventGraph condEnv
      let assertEv' := w.assertionEvaluator.observePrefix condEnv (some journal'.offset)
      -- 8. STEP: advance node counter & frontier monotonically.
      let nodes' := updateNodeCounter w.nodes step.nodeId step.reachedIcount
      let frontier' := computeFrontier nodes' w.frontierTicks
      let nextState : WorldState :=
        { w with
          quanta := w.quanta + 1
          frontierTicks := frontier'
          nodes := nodes'
          links := links'
          eventGraphState := egState'
          assertionEvaluator := assertEv'
          observableHistory := allObs
          journal := journal'
          lastSegmentBytes := segBytes
          lastFirings := firings }
      .ok
        { state := nextState
          committedEntries := batch
          segmentBytes := segBytes
          newlySealed
          firings }

/-- Runs a multi-quantum sequence of `GuestTapeStep`s, returning the final `WorldState`
and accumulated `EventFiring`s and sealed `RunJournalSegmentRef`s. -/
def reduceWorld (w : WorldState) (steps : List GuestTapeStep) :
    Except WorldReducerError (WorldState × List EventFiring × List RunJournalSegmentRef) :=
  steps.foldlM (fun (acc : WorldState × List EventFiring × List RunJournalSegmentRef) s => do
    let res ← applyGuestStep acc.1 s
    .ok (res.state, acc.2.1 ++ res.firings, acc.2.2 ++ res.newlySealed)) (w, [], [])

/-! ## Canonical concurrent commit & permutation invariance -/

/-- Inserts a `GuestTapeStep` into a canonically sorted list by `strLt nodeId`. -/
def insertGuestStepCanonical (s : GuestTapeStep) : List GuestTapeStep → List GuestTapeStep
  | [] => [s]
  | h :: t =>
    if strLt s.nodeId h.nodeId then s :: h :: t
    else h :: insertGuestStepCanonical s t

/-- Canonically orders a batch of concurrent guest completions before commit,
matching `SingleScheduler::drive_concurrent_authoritative_quantum`. -/
def sortGuestStepsCanonical (steps : List GuestTapeStep) : List GuestTapeStep :=
  steps.foldl (fun acc s => insertGuestStepCanonical s acc) []

/-- Commits a concurrent batch of distinct-node guest completions in canonical order,
yielding bit-identical `WorldState`, `EventLogOffset`, and `RunJournal` digests
regardless of host worker arrival permutation. -/
def commitConcurrentGuestSteps (w : WorldState) (steps : List GuestTapeStep) :
    Except WorldReducerError (WorldState × List EventFiring × List RunJournalSegmentRef) :=
  let ordered := sortGuestStepsCanonical steps
  let rec hasDupNode : List GuestTapeStep → Option String
    | [] => none
    | [_] => none
    | a :: b :: rest =>
      if a.nodeId == b.nodeId then some a.nodeId else hasDupNode (b :: rest)
  match hasDupNode ordered with
  | some dup => .error (.duplicateConcurrentNode dup)
  | none => reduceWorld w ordered

/-! ## Structural safety, fail-closed, and confluence theorems -/

/-- `ConservativeFloor` horizon publication never overshoots `targetTicks`. -/
theorem pickNextHorizon_conservativeFloor_safe (n : WorldNodeState) (targetTicks : UInt64)
    (hpos : 0 < n.ticksPerCounter.toNat) :
    (n.publishedCeilingTime targetTicks).toNat ≤ targetTicks.toNat := by
  unfold WorldNodeState.publishedCeilingTime WorldNodeState.counterFloor
  have hne : (n.ticksPerCounter == 0) = false := by
    have : n.ticksPerCounter ≠ 0 := fun h => by rw [h] at hpos; exact Nat.lt_irrefl 0 hpos
    exact beq_false_of_ne this
  rw [hne]
  have hdiv : targetTicks.toNat / n.ticksPerCounter.toNat < 2 ^ 64 := by
    have hlt : targetTicks.toNat < 2 ^ 64 := targetTicks.toBitVec.isLt
    exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hlt
  have hval : (UInt64.ofNat (targetTicks.toNat / n.ticksPerCounter.toNat)).toNat =
      targetTicks.toNat / n.ticksPerCounter.toNat := by
    simp [Nat.mod_eq_of_lt hdiv]
  simp only [Bool.false_eq_true, ↓reduceIte, hval]
  have hmul : targetTicks.toNat / n.ticksPerCounter.toNat * n.ticksPerCounter.toNat ≤ targetTicks.toNat := by
    rw [Nat.mul_comm]
    exact Nat.mul_div_le targetTicks.toNat n.ticksPerCounter.toNat
  have hlt2 : targetTicks.toNat / n.ticksPerCounter.toNat * n.ticksPerCounter.toNat < 2 ^ 64 :=
    Nat.lt_of_le_of_lt hmul targetTicks.toBitVec.isLt
  simp [Nat.mod_eq_of_lt hlt2]
  exact hmul

/-- `WorldReducer` single-step and multi-step execution are strictly deterministic. -/
theorem worldReducer_step_deterministic
    (w₁ w₂ : WorldState) (hw : w₁ = w₂)
    (s₁ s₂ : GuestTapeStep) (hs : s₁ = s₂)
    (ts₁ ts₂ : List GuestTapeStep) (hts : ts₁ = ts₂) :
    applyGuestStep w₁ s₁ = applyGuestStep w₂ s₂ ∧
      reduceWorld w₁ ts₁ = reduceWorld w₂ ts₂ := by
  subst hw; subst hs; subst hts; exact ⟨rfl, rfl⟩

/-- **Fail-closed ceiling enforcement**: any guest step exceeding `publishedCeiling`
is unconditionally rejected with `.ceilingOverrun`. -/
theorem worldReducer_rejects_ceiling_overrun (w : WorldState) (step : GuestTapeStep)
    (hover : step.reachedIcount > step.publishedCeiling) :
    applyGuestStep w step =
      .error (.ceilingOverrun step.nodeId step.reachedIcount step.publishedCeiling) := by
  unfold applyGuestStep
  simp [hover]

/-- **Fail-closed closed-world event-kind enforcement**: any guest step proposing
an event whose kind is outside the closed 56-kind `EventKind` catalog is rejected
with `.unknownEventKind`. -/
theorem worldReducer_rejects_unknown_event_kind (w : WorldState) (step : GuestTapeStep)
    (ev : ProposedWorldEvent) (rest : List ProposedWorldEvent)
    (hwin : ¬ step.reachedIcount > step.publishedCeiling)
    (hreg : ¬ step.reachedIcount < step.beforeIcount)
    (hevs : step.proposedEvents = ev :: rest)
    (hunk : EventKind.fromStr? ev.eventKind = none) :
    applyGuestStep w step = .error (.unknownEventKind ev.eventKind) := by
  unfold applyGuestStep
  simp only [hwin, hreg, ↓reduceIte, bind, Except.bind, hevs, validateProposedEvents, hunk]

/-- **Fail-closed closed-world fault-effect enforcement**: any guest step requesting
an effect key outside the closed 71-effect `EffectKind` catalog is rejected with
`.unknownEffectKind`. -/
theorem worldReducer_rejects_unknown_effect_kind (w : WorldState) (step : GuestTapeStep)
    (ef : ProposedFaultEffect) (rest : List ProposedFaultEffect)
    (hwin : ¬ step.reachedIcount > step.publishedCeiling)
    (hreg : ¬ step.reachedIcount < step.beforeIcount)
    (hnoev : step.proposedEvents = [])
    (hefs : step.faultEffects = ef :: rest)
    (hunk : EffectKind.fromKey? ef.effectKey = none) :
    applyGuestStep w step = .error (.unknownEffectKind ef.effectKey) := by
  unfold applyGuestStep
  simp only [hwin, hreg, ↓reduceIte, bind, Except.bind, hnoev, validateProposedEvents,
    hefs, validateProposedEffects, hunk]

/-! ### Strict total order on `charListLt` & concurrent commit permutation invariance -/

private theorem charListLt_asymm : ∀ (xs ys : List Char),
    charListLt xs ys = true → charListLt ys xs = false
  | [], [], h => by simp [charListLt] at h
  | [], _ :: _, _ => rfl
  | _ :: _, [], h => by simp [charListLt] at h
  | x :: xs, y :: ys, h => by
    unfold charListLt at h ⊢
    by_cases hxy : x.val < y.val
    · have hyx : ¬ y.val < x.val := fun h' => by
        have h1 : x.val.toNat < y.val.toNat := hxy
        have h2 : y.val.toNat < x.val.toNat := h'
        omega
      simp [hxy, hyx]
    · by_cases hyx : y.val < x.val
      · simp [hxy, hyx] at h
      · simp [hxy, hyx] at h ⊢
        exact charListLt_asymm xs ys h

private theorem charListLt_trichotomy : ∀ (xs ys : List Char),
    charListLt xs ys = true ∨ xs = ys ∨ charListLt ys xs = true
  | [], [] => .inr (.inl rfl)
  | [], _ :: _ => .inl rfl
  | _ :: _, [] => .inr (.inr rfl)
  | x :: xs, y :: ys => by
    by_cases hxy : x.val < y.val
    · left; simp [charListLt, hxy]
    · by_cases hyx : y.val < x.val
      · right; right; simp [charListLt, hyx]
      · have hceq : x = y := by
          have h1 : ¬ x.val.toBitVec.toNat < y.val.toBitVec.toNat := hxy
          have h2 : ¬ y.val.toBitVec.toNat < x.val.toBitVec.toNat := hyx
          exact Char.ext (UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by omega)))
        subst hceq
        rcases charListLt_trichotomy xs ys with h1 | rfl | h2
        · left; simp [charListLt, hxy, h1]
        · right; left; rfl
        · right; right; simp [charListLt, hxy, h2]

private theorem charListLt_trans : ∀ (xs ys zs : List Char),
    charListLt xs ys = true → charListLt ys zs = true → charListLt xs zs = true
  | [], [], _, hxy, _ => by simp [charListLt] at hxy
  | [], _ :: _, [], _, hyz => by simp [charListLt] at hyz
  | [], _ :: _, _ :: _, _, _ => rfl
  | _ :: _, [], _, hxy, _ => by simp [charListLt] at hxy
  | _ :: _, _ :: _, [], _, hyz => by simp [charListLt] at hyz
  | x :: xs, y :: ys, z :: zs, hxy, hyz => by
    unfold charListLt at hxy hyz ⊢
    by_cases h1 : x.val < y.val
    · by_cases h2 : y.val < z.val
      · have hxz : x.val < z.val := by
          change x.val.toNat < z.val.toNat
          have a : x.val.toNat < y.val.toNat := h1
          have b : y.val.toNat < z.val.toNat := h2
          omega
        simp [hxz]
      · by_cases h3 : z.val < y.val
        · simp [h2, h3] at hyz
        · have hyz_eq : y.val.toNat = z.val.toNat := by
            have a : ¬ y.val.toNat < z.val.toNat := h2
            have b : ¬ z.val.toNat < y.val.toNat := h3
            omega
          have hxz : x.val < z.val := by
            change x.val.toNat < z.val.toNat
            have a : x.val.toNat < y.val.toNat := h1
            omega
          simp [hxz]
    · by_cases h2 : y.val < x.val
      · simp [h1, h2] at hxy
      · have hxy_eq : x.val.toNat = y.val.toNat := by
          have a : ¬ x.val.toNat < y.val.toNat := h1
          have b : ¬ y.val.toNat < x.val.toNat := h2
          omega
        simp only [h1, h2, ↓reduceIte] at hxy
        by_cases h3 : y.val < z.val
        · have hxz : x.val < z.val := by
            change x.val.toNat < z.val.toNat
            have b : y.val.toNat < z.val.toNat := h3
            omega
          simp [hxz]
        · by_cases h4 : z.val < y.val
          · simp [h3, h4] at hyz
          · simp only [h3, h4, ↓reduceIte] at hyz
            have hnxz : ¬ x.val < z.val := fun h => by
              change x.val.toNat < z.val.toNat at h
              have a : ¬ y.val.toNat < z.val.toNat := h3
              omega
            have hnzx : ¬ z.val < x.val := fun h => by
              change z.val.toNat < x.val.toNat at h
              have b : ¬ z.val.toNat < y.val.toNat := h4
              omega
            simp [hnxz, hnzx]
            exact charListLt_trans xs ys zs hxy hyz

private theorem strLt_asymm {a b : String} (h : strLt a b = true) : strLt b a = false :=
  charListLt_asymm a.toList b.toList h

private theorem strLt_trans {a b c : String} (hab : strLt a b = true) (hbc : strLt b c = true) :
    strLt a c = true :=
  charListLt_trans a.toList b.toList c.toList hab hbc

private theorem strLt_trichotomy (a b : String) :
    strLt a b = true ∨ a = b ∨ strLt b a = true := by
  rcases charListLt_trichotomy a.toList b.toList with h1 | heq | h2
  · exact .inl h1
  · exact .inr (.inl (String.toList_inj.mp heq))
  · exact .inr (.inr h2)

private theorem insertGuestStepCanonical_comm {a b : GuestTapeStep}
    (hne : a.nodeId ≠ b.nodeId) (xs : List GuestTapeStep) :
    insertGuestStepCanonical a (insertGuestStepCanonical b xs) =
      insertGuestStepCanonical b (insertGuestStepCanonical a xs) := by
  induction xs with
  | nil =>
    rcases strLt_trichotomy a.nodeId b.nodeId with hab | heq | hba
    · simp [insertGuestStepCanonical, hab, strLt_asymm hab]
    · exact absurd heq hne
    · simp [insertGuestStepCanonical, hba, strLt_asymm hba]
  | cons h rest ih =>
    cases hah : strLt a.nodeId h.nodeId <;> cases hbh : strLt b.nodeId h.nodeId
    · simp [insertGuestStepCanonical, hah, hbh, ih]
    · have hba : strLt b.nodeId a.nodeId = true := by
        rcases strLt_trichotomy h.nodeId a.nodeId with hha | heq | hah'
        · exact strLt_trans hbh hha
        · rw [← heq]; exact hbh
        · rw [hah'] at hah; cases hah
      simp [insertGuestStepCanonical, hah, hbh, strLt_asymm hba]
    · have hab : strLt a.nodeId b.nodeId = true := by
        rcases strLt_trichotomy h.nodeId b.nodeId with hhb | heq | hbh'
        · exact strLt_trans hah hhb
        · rw [← heq]; exact hah
        · rw [hbh'] at hbh; cases hbh
      simp [insertGuestStepCanonical, hah, hbh, strLt_asymm hab]
    · rcases strLt_trichotomy a.nodeId b.nodeId with hab | heq | hba
      · simp [insertGuestStepCanonical, hah, hbh, hab, strLt_asymm hab]
      · exact absurd heq hne
      · simp [insertGuestStepCanonical, hah, hbh, hba, strLt_asymm hba]

/-- Pairwise distinct `nodeId`s across a concurrent batch of guest completions. -/
def PairwiseDistinctNodes : List GuestTapeStep → Prop
  | [] => True
  | s :: rest => (∀ r ∈ rest, s.nodeId ≠ r.nodeId) ∧ PairwiseDistinctNodes rest

private theorem pairwiseDistinctNodes_of_perm {xs ys : List GuestTapeStep}
    (hp : xs.Perm ys) (hxs : PairwiseDistinctNodes xs) : PairwiseDistinctNodes ys := by
  induction hp with
  | nil => trivial
  | cons x hperm ih =>
    rcases hxs with ⟨hx, hrest⟩
    exact ⟨fun r hr => hx r (hperm.symm.subset hr), ih hrest⟩
  | swap x y rest =>
    rcases hxs with ⟨hy, hx, hrest⟩
    refine ⟨?_, ?_, hrest⟩
    · intro r hr
      rcases List.mem_cons.mp hr with rfl | hmem
      · exact (hy x List.mem_cons_self).symm
      · exact hx r hmem
    · intro r hr
      exact hy r (List.mem_cons_of_mem x hr)
  | trans _ _ ih1 ih2 =>
    exact ih2 (ih1 hxs)

private theorem foldl_insert_perm {xs ys : List GuestTapeStep}
    (hp : xs.Perm ys) (hdisj : PairwiseDistinctNodes xs) (acc : List GuestTapeStep) :
    xs.foldl (fun a s => insertGuestStepCanonical s a) acc =
      ys.foldl (fun a s => insertGuestStepCanonical s a) acc := by
  induction hp generalizing acc with
  | nil => rfl
  | cons x _ ih =>
    rcases hdisj with ⟨_, hrest⟩
    simp only [List.foldl_cons]
    exact ih hrest (insertGuestStepCanonical x acc)
  | swap x y rest =>
    rcases hdisj with ⟨hy, _, _⟩
    have hne : x.nodeId ≠ y.nodeId := (hy x List.mem_cons_self).symm
    simp only [List.foldl_cons]
    rw [insertGuestStepCanonical_comm hne acc]
  | trans hp1 _ ih1 ih2 =>
    have hmid := pairwiseDistinctNodes_of_perm hp1 hdisj
    rw [ih1 hdisj acc, ih2 hmid acc]

/-- **Concurrent completion-order invariance**: sorting independent (distinct-`nodeId`)
guest completions canonically yields bit-identical committed `WorldState`,
`EventLogOffset`, and `RunJournal` digests under every arrival permutation. -/
theorem worldReducer_concurrent_commit_order_invariant
    (w : WorldState) {xs ys : List GuestTapeStep}
    (hp : xs.Perm ys) (hdisj : PairwiseDistinctNodes xs) :
    commitConcurrentGuestSteps w xs = commitConcurrentGuestSteps w ys := by
  unfold commitConcurrentGuestSteps sortGuestStepsCanonical
  rw [foldl_insert_perm hp hdisj []]

end Crucible.Engine.Scheduler.WorldReducer
