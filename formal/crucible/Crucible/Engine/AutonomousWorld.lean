/-
Copyright 2026 Andyl, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-/
import Crucible.Core.Machine
import Crucible.Crypto.Blake3
import Crucible.Device.AcceleratorExec
import Crucible.Engine.ClosedWorld
import Crucible.Engine.FaultSignal.Catalog
import Crucible.Engine.FaultSignal.NetworkAdapter
import Crucible.Engine.FaultSignal.Stateful
import Crucible.Engine.FaultSignal.StorageAdapter
import Crucible.Engine.Scheduler.WorldReducer
import Crucible.Engine.StateRootV0
import Crucible.Engine.Trigger.ConditionsExec
import Crucible.Protocol.FaultCommandAbi
import Crucible.Vm.ClockModel
import Crucible.Vm.FaultEngine
import Crucible.Vm.RrMachine
import Crucible.Cpu.InstructionBoundary
import Crucible.Cpu.InterruptModel
import Crucible.Cpu.MemoryFaultBus
import Crucible.Cpu.RegisterFile

/-!
# Autonomous Closed-World Executable Simulator (`AutonomousWorld`)

Executable host and device simulator running autonomously above guest CPU
instruction execution without a pre-recorded guest tape:

1. **Pluggable Guest Interface (`GuestModel G`)**: the sole open interface above
   guest ISA execution. Each scheduled quantum supplies a deterministic
   `GuestStepContext` (inbound delivered frames, virtual clock reading, pending
   IRQ count, completed accelerator jobs, live 4 KiB RAM Merkle page digests,
   and register slot count) and accepts a `GuestStepEmission`.
2. **Concrete Abstract Guest (`AutomatonGuest`)**: built-in deterministic
   per-node rule-table guest supporting `always`, `stepIndexEquals`,
   `hasRxFrame`, and `minClockNanos` triggers, bounded or deliberately
   overrunning icount advances, frame emission, block/9P/accelerator operations,
   console output, telemetry, proposed events, and physical stops.
3. **Internal Fault Feedback Pipeline (`FaultBindingRule`,
   `synthesizeFaultDispatch`)**: validates every binding action fail-closed
   against `ClosedWorld.routeEffectKind` and `FaultCommandAbi.nodeEffectToCommandKind`,
   evaluates inline `SignalEvaluator` outputs, and synthesizes network/storage
   `ProposedFaultEffect`s or complete 7-step guarded `FaultEngine` command
   lifecycles (`receive → validate → arm → reach → beginApply → finishApply →
   acknowledge`) paired with target node/CPU/accelerator submachine events.
4. **Autonomous Scheduler & Step Loop (`pickAutonomousHorizon`,
   `stepAutonomousWorld`, `runAutonomousWorld`)**: excludes halted, hung, and
   non-runnable nodes, feeds live in-flight `NetLinkExec` delivery ticks into
   `WorldReducer.pickNextHorizon`, enforces fail-closed guest icount bounds,
   mutates `ClosedWorldState` strictly through `ClosedWorld.stepClosedWorld`,
   and records a self-contained `ClosedWorldTape` whose replay matches every
   quantum bit-for-bit.

## Theorems

* `stepAutonomousWorld_deterministic` & `runAutonomousWorld_deterministic`:
  strict determinism of single-step and multi-quantum autonomous execution.
* `stepAutonomousWorld_preserves_closedWorldInv` &
  `runAutonomousWorld_preserves_closedWorldInv`: every autonomous step and run
  preserves `ClosedWorldInv` across all 8 guarded submachines.
* `stepAutonomousWorld_rejects_ceiling_overrun`: fail-closed rejection when a
  guest reports `reachedIcount > publishedCeilingIcount`.
* `stepAutonomousWorld_rejects_icount_regression`: fail-closed rejection when a
  guest reports `reachedIcount < beforeIcount`.
* `validateFaultBindingAction_aligns_routeEffectKind`: every validated binding
  action aligns with `routeEffectKind` and (for `.node`) carries a registered
  `FaultCommandKind` matching its owning `EffectSubsystem`.
* `pickAutonomousHorizon_skips_hung_node`: a node whose `RrMachine` has
  `hangActive = true` is never selected by `pickAutonomousHorizon`.
* `stepAutonomousWorld_replay_matches_closedWorld`: replaying any synthesized
  `ClosedWorldStep` through `ClosedWorld.stepClosedWorld` reproduces the exact
  committed `(nextState.closed, snapshot)` pair.
-/

namespace Crucible.Engine.AutonomousWorld

open Crucible
open Crucible.Crypto.Blake3 (Blake3Digest)
open Crucible.Engine.ClosedWorld
  (ClosedWorldInv ClosedWorldResolution ClosedWorldState ClosedWorldStep ClosedWorldTape
   CLOSED_WORLD_TAPE_SCHEMA EffectSubsystem assocLookup assocUpdate
   closedWorld_preserves_submachine_invariants routeEffectKind
   stepClosedWorld stepSignalProgram)
open Crucible.Engine.FaultSignal.Catalog (EffectKind)
open Crucible.Engine.FaultSignal.NetworkAdapter (NetworkAction)
open Crucible.Engine.FaultSignal.StorageAdapter (StorageAction)
open Crucible.Engine.FaultSignal.Values (SignalValue)
open Crucible.Engine.Scheduler.WorldReducer
  (GuestBlockOp GuestEmittedFrame GuestNinepOp HorizonPick ProposedFaultEffect
   ProposedWorldEvent WorldLinkState WorldNodeState WorldState pickNextHorizon)
open Crucible.Engine.StateRootV0
  (DivergenceReport GuestStepRecord PhysicalStop QuantumDigestSnapshot)
open Crucible.Engine.Trigger.ConditionsExec (ObservableEventPayload PropertyLifecycleState)
open Crucible.Protocol.FaultCommandAbi (FaultCommandKind nodeEffectToCommandKind)
open Crucible.Vm
open Crucible.Cpu
open Crucible.Device

/-! ## Part 1: Pluggable guest interface (`GuestModel`) -/

/-- Deterministic host/device observation context supplied to a guest model at
the start of one scheduled quantum. -/
structure GuestStepContext where
  /-- Zero-based quantum index about to execute. -/
  quantumIndex : UInt64
  /-- Scheduled node identifier selected by `pickAutonomousHorizon`. -/
  nodeId : String
  /-- Node retired-instruction counter entering this quantum. -/
  beforeIcount : UInt64
  /-- Conservative floor icount ceiling published by the scheduler. -/
  publishedCeilingIcount : UInt64
  /-- Target virtual time (in logical ticks) authorizing this horizon. -/
  targetTimeTicks : UInt64
  /-- Current global scheduler frontier in logical ticks. -/
  frontierTicks : UInt64
  /-- Logical ticks per retired instruction for `nodeId`. -/
  ticksPerCounter : UInt64
  /-- Inbound network frames delivered to `nodeId` for this quantum window. -/
  rxFrames : List (String × ByteArray) := []
  /-- Most recent guest-visible virtual clock reading in nanoseconds, if configured. -/
  clockNanos : Option Nat := none
  /-- Number of currently pending interrupt lines in `InterruptModel`. -/
  pendingIrqCount : Nat := 0
  /-- Total completed jobs across configured co-simulated accelerators. -/
  completedAccelJobs : Nat := 0
  /-- Current live 4 KiB RAM Merkle `(pageIdx, blake3Digest)` readouts for `nodeId`. -/
  ramPageDigests : List (Nat × Blake3Digest) := []
  /-- Number of materialized architectural register slots in `RegisterFile`. -/
  registerSlotCount : Nat := 0

/-- Guest-produced execution summary and device/submachine emissions for one
scheduled quantum. -/
structure GuestStepEmission where
  /-- Retired-instruction counter reached by the guest (`beforeIcount ≤ reached ≤ ceiling`). -/
  reachedIcount : UInt64
  /-- Outbound network frames emitted during this quantum. -/
  emittedFrames : List GuestEmittedFrame := []
  /-- Block-device operations submitted during this quantum. -/
  blockOps : List GuestBlockOp := []
  /-- 9P2000.L filesystem operations submitted during this quantum. -/
  ninepOps : List GuestNinepOp := []
  /-- Co-simulated `(acceleratorId, event)` operations submitted during this quantum. -/
  acceleratorEvents : List (String × AcceleratorExec.Event) := []
  /-- Explicit guest-side `RrMachine` events for `nodeId`. -/
  rrEvents : List RrMachine.Event := []
  /-- Explicit guest-side `ClockModel` events for `nodeId`. -/
  clockEvents : List ClockModel.Event := []
  /-- Explicit guest-side `MemoryFaultBus` events for `nodeId`. -/
  memoryEvents : List MemoryFaultBus.Event := []
  /-- Explicit guest-side `RegisterFile` events for `nodeId`. -/
  registerEvents : List RegisterFile.Event := []
  /-- Explicit guest-side `InterruptModel` events for `nodeId`. -/
  interruptEvents : List InterruptModel.Event := []
  /-- Explicit guest-side `InstructionBoundary` events for `nodeId`. -/
  instructionEvents : List InstructionBoundary.Event := []
  /-- Optional console output bytes emitted during this quantum. -/
  consoleOutput : Option ByteArray := none
  /-- Structured world events proposed at the quantum boundary. -/
  proposedEvents : List ProposedWorldEvent := []
  /-- Telemetry `(field, value)` samples fed into the inline `SignalEvaluator`. -/
  telemetry : List (String × SignalValue) := []
  /-- Optional physical stop reason (`none` defaults to `"horizon"`). -/
  physicalStop : Option String := none

/-- Sole open interface above guest ISA execution: a deterministic total step
function returning either an explicit guest error or `(nextGuest, emission)`. -/
structure GuestModel (G : Type) where
  step : G → GuestStepContext → Except String (G × GuestStepEmission)

/-! ## Part 2: Built-in concrete abstract guest (`AutomatonGuest`) -/

/-- Activation trigger for one rule in an `AutomatonNodeProgram`. -/
inductive AutomatonTrigger where
  /-- Matches every quantum scheduled on the node. -/
  | always
  /-- Matches when the node's local zero-based step count equals `stepIndex`. -/
  | stepIndexEquals (stepIndex : Nat)
  /-- Matches when at least one inbound frame arrived (optionally restricted to `linkId?`). -/
  | hasRxFrame (linkId? : Option String := none)
  /-- Matches when the node's `ClockModel` reading is at least `minNanos`. -/
  | minClockNanos (minNanos : Nat)
  deriving DecidableEq, Repr, BEq

namespace AutomatonTrigger

/-- Evaluates whether `trigger` activates for local `stepIdx` and `ctx`. -/
def isSatisfied (trigger : AutomatonTrigger) (stepIdx : Nat) (ctx : GuestStepContext) : Bool :=
  match trigger with
  | .always => true
  | .stepIndexEquals expected => stepIdx == expected
  | .hasRxFrame none => !ctx.rxFrames.isEmpty
  | .hasRxFrame (some lid) => ctx.rxFrames.any (fun (l, _) => l == lid)
  | .minClockNanos minNs =>
    match ctx.clockNanos with
    | some ns => decide (minNs ≤ ns)
    | none => false

end AutomatonTrigger

/-- One deterministic rule inside an `AutomatonNodeProgram`. -/
structure AutomatonRule where
  /-- Optional identifier used for `fireOnce` tracking. -/
  ruleId : String := ""
  /-- Condition selecting when this rule fires. -/
  trigger : AutomatonTrigger := .always
  /-- Desired retired-instruction advance for this quantum. -/
  advanceIcount : UInt64 := 1
  /-- When `false`, clamps `beforeIcount + advanceIcount` to `publishedCeilingIcount`;
  when `true`, emits the unclamped value to exercise fail-closed ceiling checks. -/
  allowOverrun : Bool := false
  /-- Outbound frames emitted when this rule fires. -/
  emittedFrames : List GuestEmittedFrame := []
  /-- Block operations submitted when this rule fires. -/
  blockOps : List GuestBlockOp := []
  /-- 9P operations submitted when this rule fires. -/
  ninepOps : List GuestNinepOp := []
  /-- Accelerator events submitted when this rule fires. -/
  acceleratorEvents : List (String × AcceleratorExec.Event) := []
  /-- Explicit `RrMachine` events emitted when this rule fires. -/
  rrEvents : List RrMachine.Event := []
  /-- Explicit `ClockModel` events emitted when this rule fires. -/
  clockEvents : List ClockModel.Event := []
  /-- Explicit `MemoryFaultBus` events emitted when this rule fires. -/
  memoryEvents : List MemoryFaultBus.Event := []
  /-- Explicit `RegisterFile` events emitted when this rule fires. -/
  registerEvents : List RegisterFile.Event := []
  /-- Explicit `InterruptModel` events emitted when this rule fires. -/
  interruptEvents : List InterruptModel.Event := []
  /-- Explicit `InstructionBoundary` events emitted when this rule fires. -/
  instructionEvents : List InstructionBoundary.Event := []
  /-- Optional console output emitted when this rule fires. -/
  consoleOutput : Option ByteArray := none
  /-- Proposed world events emitted when this rule fires. -/
  proposedEvents : List ProposedWorldEvent := []
  /-- Telemetry samples emitted when this rule fires. -/
  telemetry : List (String × SignalValue) := []
  /-- Optional physical stop reason emitted when this rule fires. -/
  physicalStop : Option String := none
  /-- When `true`, prevents this rule from firing more than once. -/
  fireOnce : Bool := false

/-- Per-node rule table for `AutomatonGuest`. -/
structure AutomatonNodeProgram where
  nodeId : String
  rules : List AutomatonRule := []
  defaultAdvanceIcount : UInt64 := 1

/-- Built-in concrete abstract guest executing deterministic per-node rule tables
without any pre-recorded tape. -/
structure AutomatonGuest where
  programs : List AutomatonNodeProgram := []
  nodeStepCounts : List (String × Nat) := []
  firedOnceRules : List String := []
  defaultAdvanceIcount : UInt64 := 1

namespace AutomatonGuest

private def ruleOnceKey (nodeId : String) (ruleIdx : Nat) (rule : AutomatonRule) : String :=
  if rule.ruleId.isEmpty then s!"{nodeId}#rule_{ruleIdx}" else s!"{nodeId}:{rule.ruleId}"

private def findMatchingRule
    (nodeId : String)
    (firedOnce : List String)
    (stepIdx : Nat)
    (ctx : GuestStepContext)
    (rules : List AutomatonRule) : Option (String × AutomatonRule) :=
  let rec go (idx : Nat) : List AutomatonRule → Option (String × AutomatonRule)
    | [] => none
    | r :: rest =>
      let key := ruleOnceKey nodeId idx r
      let alreadyFired := r.fireOnce && firedOnce.contains key
      if !alreadyFired && r.trigger.isSatisfied stepIdx ctx then
        some (key, r)
      else
        go (idx + 1) rest
  go 0 rules

private def computeReachedIcount
    (beforeIcount ceilingIcount advanceIcount : UInt64)
    (allowOverrun : Bool) : UInt64 :=
  let rawNat := beforeIcount.toNat + advanceIcount.toNat
  let rawU64 := UInt64.ofNat rawNat
  if allowOverrun then
    rawU64
  else if rawNat > ceilingIcount.toNat then
    ceilingIcount
  else
    rawU64

/-- Executes one deterministic quantum for `ctx.nodeId` using the first matching
rule in its `AutomatonNodeProgram`, or a clean default advance when no rule matches. -/
def step (g : AutomatonGuest) (ctx : GuestStepContext) :
    Except String (AutomatonGuest × GuestStepEmission) :=
  let stepIdx := (assocLookup ctx.nodeId g.nodeStepCounts).getD 0
  let nextCounts := assocUpdate ctx.nodeId (stepIdx + 1) g.nodeStepCounts
  match g.programs.find? (fun p => p.nodeId == ctx.nodeId) with
  | none =>
    let reached := computeReachedIcount ctx.beforeIcount ctx.publishedCeilingIcount
      g.defaultAdvanceIcount false
    .ok ({ g with nodeStepCounts := nextCounts }, { reachedIcount := reached })
  | some prog =>
    match findMatchingRule ctx.nodeId g.firedOnceRules stepIdx ctx prog.rules with
    | none =>
      let reached := computeReachedIcount ctx.beforeIcount ctx.publishedCeilingIcount
        prog.defaultAdvanceIcount false
      .ok ({ g with nodeStepCounts := nextCounts }, { reachedIcount := reached })
    | some (key, rule) =>
      let reached := computeReachedIcount ctx.beforeIcount ctx.publishedCeilingIcount
        rule.advanceIcount rule.allowOverrun
      let nextFired :=
        if rule.fireOnce && !g.firedOnceRules.contains key then
          g.firedOnceRules ++ [key]
        else
          g.firedOnceRules
      let emission : GuestStepEmission :=
        { reachedIcount := reached
          emittedFrames := rule.emittedFrames
          blockOps := rule.blockOps
          ninepOps := rule.ninepOps
          acceleratorEvents := rule.acceleratorEvents
          rrEvents := rule.rrEvents
          clockEvents := rule.clockEvents
          memoryEvents := rule.memoryEvents
          registerEvents := rule.registerEvents
          interruptEvents := rule.interruptEvents
          instructionEvents := rule.instructionEvents
          consoleOutput := rule.consoleOutput
          proposedEvents := rule.proposedEvents
          telemetry := rule.telemetry
          physicalStop := rule.physicalStop }
      .ok ({ g with nodeStepCounts := nextCounts, firedOnceRules := nextFired }, emission)

/-- `GuestModel` instance backed by `AutomatonGuest`. -/
def model : GuestModel AutomatonGuest where
  step := AutomatonGuest.step

end AutomatonGuest

/-! ## Part 3: Internal fault feedback pipeline (`FaultBindingRule`, `synthesizeFaultDispatch`) -/

/-- Exact predicate deciding whether an evaluated `SignalValue` activates a
`FaultBindingRule`. -/
inductive BindingTrigger where
  /-- Fires when the signal evaluates to `.bool true`. -/
  | boolTrue
  /-- Fires when an unsigned integer signal is `≥ threshold`. -/
  | uint64AtLeast (threshold : UInt64)
  /-- Fires when a signed integer signal is `≥ threshold`. -/
  | int64AtLeast (threshold : Int64)
  /-- Fires when a rational or integer signal is `≥ num / den` (with `den > 0`). -/
  | rationalAtLeast (num : Int) (den : Nat)
  /-- Fires whenever the signal output is active. -/
  | alwaysActive
  deriving DecidableEq, Repr, BEq

namespace BindingTrigger

/-- Evaluates whether `val` satisfies `trigger` using exact integer arithmetic. -/
def isSatisfied (trigger : BindingTrigger) (val : SignalValue) : Bool :=
  match trigger with
  | .alwaysActive => true
  | .boolTrue =>
    match val with
    | .bool true => true
    | _ => false
  | .uint64AtLeast threshold =>
    match val with
    | .u64 n | .durationNanos n | .ratePerSecond n | .probabilityMillionths n =>
      decide (threshold.toNat ≤ n)
    | _ => false
  | .int64AtLeast threshold =>
    match val with
    | .i64 n => decide (threshold.toInt ≤ n)
    | _ => false
  | .rationalAtLeast num den =>
    if den == 0 then
      false
    else
      match val with
      | .ratio r => decide (num * (r.denominator : Int) ≤ r.numerator * (den : Int))
      | .u64 n | .durationNanos n | .ratePerSecond n | .probabilityMillionths n =>
        decide (num ≤ (n : Int) * (den : Int))
      | .i64 n => decide (num ≤ n * (den : Int))
      | _ => false

end BindingTrigger

/-- Concrete hardware/node fault submachine event covering all 7 node-adapter
executable subsystems (`RrMachine`, `ClockModel`, `MemoryFaultBus`,
`RegisterFile`, `InterruptModel`, `InstructionBoundary`, `AcceleratorExec`). -/
inductive NodeFaultDispatch where
  | rr (event : RrMachine.Event)
  | clock (event : ClockModel.Event)
  | memory (event : MemoryFaultBus.Event)
  | register (event : RegisterFile.Event)
  | interrupt (event : InterruptModel.Event)
  | instruction (event : InstructionBoundary.Event)
  | accelerator (deviceId : String) (event : AcceleratorExec.Event)

namespace NodeFaultDispatch

/-- Owning `EffectSubsystem` for this node/hardware fault dispatch. -/
def subsystem : NodeFaultDispatch → EffectSubsystem
  | .rr _ => .rrMachine
  | .clock _ => .clockModel
  | .memory _ => .memoryFaultBus
  | .register _ => .registerFile
  | .interrupt _ => .interruptModel
  | .instruction _ => .instructionBoundary
  | .accelerator _ _ => .acceleratorExec

end NodeFaultDispatch

/-- Closed fault-binding action routed across the host network adapter, host
storage adapter, or guarded QEMU/node fault engine. -/
inductive FaultBindingAction where
  | network (effectKind : EffectKind) (action : NetworkAction)
  | storage (effectKind : EffectKind) (action : StorageAction)
  | node (effectKind : EffectKind) (phase : Nat) (dispatch : NodeFaultDispatch)

/-- One declarative binding connecting an exported `SignalEvaluator` output to
a concrete host or node fault action. -/
structure FaultBindingRule where
  ruleId : String
  signalOutput : String
  targetNode? : Option String := none
  trigger : BindingTrigger := .alwaysActive
  action : FaultBindingAction
  fireOnce : Bool := false

/-- Fail-closed static validation of a `FaultBindingAction`:
* `.network` requires `routeEffectKind effectKind = .networkExec` and
  `act.effectKind = effectKind`.
* `.storage` requires `routeEffectKind effectKind ∈ {.blockExec, .ninepExec}`
  and `act.effectKind = effectKind`.
* `.node` requires `FaultCommandAbi.nodeEffectToCommandKind effectKind = some cmdKind`
  and `routeEffectKind effectKind = dispatch.subsystem`. -/
def validateFaultBindingAction (action : FaultBindingAction) : Except String Unit :=
  match action with
  | .network effectKind act =>
    if routeEffectKind effectKind ≠ .networkExec then
      .error s!"network binding effect '{effectKind.asStr}' routes to '{(routeEffectKind effectKind).asStr}', expected 'network_exec'"
    else if act.effectKind ≠ effectKind then
      .error s!"network action effect '{act.effectKind.asStr}' mismatches binding effect '{effectKind.asStr}'"
    else
      .ok ()
  | .storage effectKind act =>
    let sub := routeEffectKind effectKind
    if sub ≠ .blockExec ∧ sub ≠ .ninepExec then
      .error s!"storage binding effect '{effectKind.asStr}' routes to '{sub.asStr}', expected 'block_exec' or 'ninep_exec'"
    else if act.effectKind ≠ effectKind then
      .error s!"storage action effect '{act.effectKind.asStr}' mismatches binding effect '{effectKind.asStr}'"
    else
      .ok ()
  | .node effectKind _ dispatch =>
    match nodeEffectToCommandKind effectKind with
    | none =>
      .error s!"node binding effect '{effectKind.asStr}' has no QEMU FaultCommandKind"
    | some _ =>
      let routed := routeEffectKind effectKind
      let target := dispatch.subsystem
      if routed ≠ target then
        .error s!"node binding effect '{effectKind.asStr}' routes to '{routed.asStr}', mismatches dispatch subsystem '{target.asStr}'"
      else
        .ok ()

/-- Validates every `FaultBindingRule` fail-closed, returning a structured
`DivergenceReport` with `field = "invalid_binding_action"` on the first violation. -/
def validateFaultBindings
    (quantumIndex : UInt64)
    (rules : List FaultBindingRule) : Except DivergenceReport Unit :=
  match rules with
  | [] => .ok ()
  | rule :: rest =>
    match validateFaultBindingAction rule.action with
    | .ok () => validateFaultBindings quantumIndex rest
    | .error msg =>
      .error
        { quantumIndex
          subsystem := "fault_binding"
          field := "invalid_binding_action"
          expected := s!"aligned effect routing for rule '{rule.ruleId}'"
          actual := msg }

/-- Accumulated host fault effects, guarded 7-step `FaultEngine` command
lifecycles, target submachine events, and updated sequence/fire-once state
synthesized for one quantum. -/
structure SynthesizedFaultDispatch where
  faultEffects : List ProposedFaultEffect := []
  faultEngineEvents : List FaultEngine.Event := []
  rrEvents : List RrMachine.Event := []
  clockEvents : List ClockModel.Event := []
  memoryEvents : List MemoryFaultBus.Event := []
  registerEvents : List RegisterFile.Event := []
  interruptEvents : List InterruptModel.Event := []
  instructionEvents : List InstructionBoundary.Event := []
  acceleratorEvents : List (String × AcceleratorExec.Event) := []
  nextFaultSeq : List (String × Nat) := []
  firedOnceRules : List String := []
  firedRuleIds : List String := []

/-- Builds the complete guarded 7-step `FaultEngine.Event` lifecycle
(`receive → validate → arm → reach → beginApply → finishApply → acknowledge`)
for one synthesized node fault command at `targetIcount ≤ ceilingIcount`. -/
def synthesizeNodeFaultLifecycle
    (ruleId nodeId : String)
    (quantumIndex : UInt64)
    (seq cmdKindTag phase targetIcount ceilingIcount : Nat) :
    List FaultEngine.Event :=
  let bindingHash := s!"binding:{ruleId}"
  let oppHash := s!"opp:{nodeId}:{quantumIndex.toNat}:{seq}"
  let beforeHash := s!"before:{nodeId}:{seq}"
  let afterHash := s!"after:{nodeId}:{seq}"
  [ .receive seq cmdKindTag phase false targetIcount ceilingIcount bindingHash oppHash beforeHash
  , .validate seq
  , .arm seq
  , .reach seq targetIcount
  , .beginApply seq
  , .finishApply seq targetIcount afterHash seq 1
  , .acknowledge seq ]

/-- Evaluates all `rules` against the current quantum's `signalOutputs`,
validating every rule fail-closed and synthesizing `ProposedFaultEffect`s,
complete 7-step `FaultEngine` lifecycles, and target submachine events. -/
def synthesizeFaultDispatch
    (nodeId : String)
    (quantumIndex reachedIcount publishedCeilingIcount : UInt64)
    (signalOutputs : List (String × SignalValue))
    (rules : List FaultBindingRule)
    (nextFaultSeq : List (String × Nat))
    (firedOnceRules : List String) :
    Except DivergenceReport SynthesizedFaultDispatch := do
  validateFaultBindings quantumIndex rules
  let initAcc : SynthesizedFaultDispatch :=
    { nextFaultSeq, firedOnceRules }
  rules.foldlM (fun acc rule => do
    let nodeMatches :=
      match rule.targetNode? with
      | none => true
      | some target => target == nodeId
    let alreadyFired := rule.fireOnce && acc.firedOnceRules.contains rule.ruleId
    if !nodeMatches || alreadyFired then
      return acc
    else
      let signalMatched : Bool :=
        match assocLookup rule.signalOutput signalOutputs with
        | some val => rule.trigger.isSatisfied val
        | none => rule.signalOutput.isEmpty && rule.trigger == .alwaysActive
      if !signalMatched then
        return acc
      else
        let nextFiredOnce :=
          if rule.fireOnce && !acc.firedOnceRules.contains rule.ruleId then
            acc.firedOnceRules ++ [rule.ruleId]
          else
            acc.firedOnceRules
        let nextFiredIds := acc.firedRuleIds ++ [rule.ruleId]
        match rule.action with
        | .network effectKind netAct =>
          let eff : ProposedFaultEffect :=
            { effectKey := effectKind.asStr
              networkAction := some netAct
              storageAction := none }
          return { acc with
            faultEffects := acc.faultEffects ++ [eff]
            firedOnceRules := nextFiredOnce
            firedRuleIds := nextFiredIds }
        | .storage effectKind storAct =>
          let eff : ProposedFaultEffect :=
            { effectKey := effectKind.asStr
              networkAction := none
              storageAction := some storAct }
          return { acc with
            faultEffects := acc.faultEffects ++ [eff]
            firedOnceRules := nextFiredOnce
            firedRuleIds := nextFiredIds }
        | .node effectKind phase dispatch =>
          match nodeEffectToCommandKind effectKind with
          | none =>
            throw
              { quantumIndex
                subsystem := "fault_binding"
                field := "invalid_binding_action"
                expected := "registered QEMU FaultCommandKind"
                actual := effectKind.asStr }
          | some cmdKind =>
            let seq := (assocLookup nodeId acc.nextFaultSeq).getD 1
            let nextSeqMap := assocUpdate nodeId (seq + 1) acc.nextFaultSeq
            let feEvents := synthesizeNodeFaultLifecycle rule.ruleId nodeId quantumIndex
              seq cmdKind.toU16.toNat phase reachedIcount.toNat publishedCeilingIcount.toNat
            let eff : ProposedFaultEffect :=
              { effectKey := effectKind.asStr
                networkAction := none
                storageAction := none }
            let baseAcc : SynthesizedFaultDispatch :=
              { acc with
                faultEffects := acc.faultEffects ++ [eff]
                faultEngineEvents := acc.faultEngineEvents ++ feEvents
                nextFaultSeq := nextSeqMap
                firedOnceRules := nextFiredOnce
                firedRuleIds := nextFiredIds }
            match dispatch with
            | .rr ev => return { baseAcc with rrEvents := baseAcc.rrEvents ++ [ev] }
            | .clock ev => return { baseAcc with clockEvents := baseAcc.clockEvents ++ [ev] }
            | .memory ev => return { baseAcc with memoryEvents := baseAcc.memoryEvents ++ [ev] }
            | .register ev => return { baseAcc with registerEvents := baseAcc.registerEvents ++ [ev] }
            | .interrupt ev => return { baseAcc with interruptEvents := baseAcc.interruptEvents ++ [ev] }
            | .instruction ev => return { baseAcc with instructionEvents := baseAcc.instructionEvents ++ [ev] }
            | .accelerator devId ev =>
              return { baseAcc with acceleratorEvents := baseAcc.acceleratorEvents ++ [(devId, ev)] }
  ) initAcc

/-! ## Part 4: Autonomous scheduler, runtime state, step, and loop -/

/-- Configuration governing one autonomous closed-world execution run. -/
structure AutonomousWorldConfig where
  /-- Closed-world execution resolution (`.event` or `.faultBoundary`). -/
  resolution : ClosedWorldResolution := .faultBoundary
  /-- Directed network routing table `(linkId, destinationNodeId)` used to deliver
  inbound frames and report pending delivery ticks to the scheduler. -/
  linkDestinations : List (String × String) := []
  /-- Declarative `SignalEvaluator → FaultAdapter/FaultEngine` feedback rules. -/
  faultBindings : List FaultBindingRule := []
  /-- Upper bound on quanta executed by `runAutonomousWorld`. -/
  maxQuanta : Nat := 100
  /-- When `true`, terminates the run immediately after any host or guest
  assertion reaches `.violated`. -/
  stopOnAssertionViolation : Bool := false

/-- Mutable runtime state of an autonomous closed-world simulation.
`closed` is mutated exclusively through `ClosedWorld.stepClosedWorld`. -/
structure AutonomousRuntimeState (G : Type) where
  /-- Authoritative closed-world state across all host and node submachines. -/
  closed : ClosedWorldState
  /-- Pluggable guest model state. -/
  guest : G
  /-- Monotonic per-node sequence counter for synthesized `FaultEngine` commands. -/
  nextFaultSeq : List (String × Nat) := []
  /-- Rule identifiers for `fireOnce = true` fault bindings that have already fired. -/
  firedOnceRules : List String := []
  /-- Nodes halted by a terminal guest `physicalStop`. -/
  haltedNodes : List String := []
  /-- Monotonic cursor into `closed.world.observableHistory` for already-retired
  delivered network observations. -/
  deliveredObsCursor : Nat := 0
  /-- Chronological log of `(quantumIndex, ruleId)` bindings that fired. -/
  firedBindings : List (UInt64 × String) := []

/-- Terminal stop reason of an autonomous simulation run. -/
inductive AutonomousStopReason where
  | maxQuantaReached
  | quiescent
  | timeLimitReached
  | assertionViolated
  | diverged (report : DivergenceReport)
  deriving DecidableEq, Repr, BEq

namespace AutonomousStopReason

/-- Canonical `snake_case` stop-reason label. -/
def label : AutonomousStopReason → String
  | .maxQuantaReached => "max_quanta_reached"
  | .quiescent => "quiescent"
  | .timeLimitReached => "time_limit_reached"
  | .assertionViolated => "assertion_violated"
  | .diverged _ => "diverged"

end AutonomousStopReason

/-- Single-step result of `stepAutonomousWorld`. -/
inductive AutonomousStepOutcome (G : Type) where
  | stepped (nextState : AutonomousRuntimeState G) (step : ClosedWorldStep)
      (snapshot : QuantumDigestSnapshot)
  | stopped (reason : AutonomousStopReason)
  | error (report : DivergenceReport)

/-- Aggregate result returned by `runAutonomousWorld`, including a
self-contained `recordedTape` suitable for `ClosedWorld.diffClosedWorld`. -/
structure AutonomousRunResult (G : Type) where
  stopReason : AutonomousStopReason
  quantaExecuted : Nat
  finalState : AutonomousRuntimeState G
  snapshots : List QuantumDigestSnapshot
  recordedTape : ClosedWorldTape
  firedBindings : List (UInt64 × String)

/-- Returns `true` when `n` is eligible for autonomous scheduling: not halted
by a guest physical stop and (when backed by an `RrMachine`) neither hung nor
in a non-runnable node lifecycle state. -/
def isNodeAutonomousRunnable
    (st : ClosedWorldState)
    (haltedNodes : List String)
    (n : WorldNodeState) : Bool :=
  if haltedNodes.contains n.nodeId then
    false
  else
    match assocLookup n.nodeId st.rrMachines with
    | none => true
    | some rr => !rr.hangActive && rr.lifecycleState.isRunnable

/-- Gathers all pending `(destinationNodeId, deliveryTick)` pairs from in-flight
`NetLinkExec` queues using `linkDestinations`. -/
def gatherPendingDeliveryTicks
    (links : List WorldLinkState)
    (linkDestinations : List (String × String)) : List (String × UInt64) :=
  links.foldl (fun acc wl =>
    match assocLookup wl.linkId linkDestinations with
    | none => acc
    | some dstNode =>
      acc ++ wl.link.inflight.entries.map (fun d => (dstNode, d.key.deliveryIcount))) []

/-- Autonomous `PICK` horizon selector: excludes halted, hung, and non-runnable
nodes, gathers live pending delivery ticks from `NetLinkExec` links, and
delegates to `WorldReducer.pickNextHorizon`. -/
def pickAutonomousHorizon {G : Type}
    (cfg : AutonomousWorldConfig)
    (rt : AutonomousRuntimeState G) : Option HorizonPick :=
  let activeNodes := rt.closed.world.nodes.filter
    (isNodeAutonomousRunnable rt.closed rt.haltedNodes)
  let pending := gatherPendingDeliveryTicks rt.closed.world.links cfg.linkDestinations
  pickNextHorizon activeNodes rt.closed.world.edges pending rt.closed.world.timeLimitTicks

private def classifyNoHorizonReason {G : Type}
    (rt : AutonomousRuntimeState G) : AutonomousStopReason :=
  let activeRunnable := rt.closed.world.nodes.filter fun n =>
    n.activity == .runnable && n.ticksPerCounter != 0 &&
      isNodeAutonomousRunnable rt.closed rt.haltedNodes n
  if !activeRunnable.isEmpty &&
      activeRunnable.all (fun n => decide (rt.closed.world.timeLimitTicks ≤ n.logicalTime)) then
    .timeLimitReached
  else
    .quiescent

private def linkTargetsNode
    (linkDestinations : List (String × String))
    (linkId nodeId : String) : Bool :=
  match assocLookup linkId linkDestinations with
  | some dst => dst == nodeId
  | none => false

private def collectInboundRxFrames {G : Type}
    (cfg : AutonomousWorldConfig)
    (rt : AutonomousRuntimeState G)
    (pick : HorizonPick)
    (beforeTimeTicks : UInt64) : List (String × ByteArray) :=
  let obsFrames :=
    (rt.closed.world.observableHistory.drop rt.deliveredObsCursor).filterMap fun ev =>
      if ev.atTicks > beforeTimeTicks && ev.atTicks ≤ pick.targetTimeTicks then
        match ev.payload with
        | .networkDelivered (some linkId) payload =>
          if linkTargetsNode cfg.linkDestinations linkId pick.nodeId then
            some (linkId, payload)
          else
            none
        | _ => none
      else
        none
  let inflightFrames :=
    rt.closed.world.links.foldl (fun acc wl =>
      if !linkTargetsNode cfg.linkDestinations wl.linkId pick.nodeId then
        acc
      else
        let due := wl.link.inflight.entries.filterMap fun d =>
          if d.key.deliveryIcount > beforeTimeTicks &&
              d.key.deliveryIcount ≤ pick.targetTimeTicks then
            some (wl.linkId, d.payload)
          else
            none
        acc ++ due) []
  obsFrames ++ inflightFrames

private def advanceDeliveredObsCursor
    (w : WorldState)
    (cursor : Nat) : Nat :=
  let rec go (idx : Nat) : List Crucible.Engine.Trigger.ConditionsExec.ObservableEvent → Nat
    | [] => idx
    | ev :: rest =>
      match ev.payload with
      | .networkDelivered _ _ =>
        if ev.atTicks ≤ w.frontierTicks then go (idx + 1) rest else idx
      | _ => go (idx + 1) rest
  go cursor (w.observableHistory.drop cursor)

/-- Builds the deterministic `GuestStepContext` readouts for `pick` from the
current `AutonomousRuntimeState`. -/
def buildGuestStepContext {G : Type}
    (cfg : AutonomousWorldConfig)
    (rt : AutonomousRuntimeState G)
    (pick : HorizonPick) : GuestStepContext :=
  let node? := rt.closed.world.nodes.find? (fun n => n.nodeId == pick.nodeId)
  let ticksPerCounter : UInt64 :=
    match node? with
    | some n => n.ticksPerCounter
    | none => 50
  let beforeTimeTicks : UInt64 :=
    UInt64.ofNat (pick.beforeIcount.toNat * ticksPerCounter.toNat)
  let rxFrames := collectInboundRxFrames cfg rt pick beforeTimeTicks
  let clockNanos := (assocLookup pick.nodeId rt.closed.clocks).map (·.lastObservedNanos)
  let pendingIrqCount :=
    match assocLookup pick.nodeId rt.closed.interruptModels with
    | none => 0
    | some irq => (irq.lines.filter (fun l => l.pending)).length
  let completedAccelJobs :=
    rt.closed.accelerators.foldl (fun acc (_, st) => acc + st.servicer.completedCount) 0
  let ramPageDigests :=
    match assocLookup pick.nodeId rt.closed.memoryBuses with
    | none => []
    | some mem =>
      (mem.ram.toMerklePageDigests.zipIdx).filterMap fun (res, idx) =>
        match res with
        | .ok pd => some (idx, pd.digest)
        | .error _ => none
  let registerSlotCount :=
    match assocLookup pick.nodeId rt.closed.registerFiles with
    | none => 0
    | some rf => rf.regFile.values.length
  { quantumIndex := rt.closed.world.quanta
    nodeId := pick.nodeId
    beforeIcount := pick.beforeIcount
    publishedCeilingIcount := pick.publishedCeilingIcount
    targetTimeTicks := pick.targetTimeTicks
    frontierTicks := rt.closed.world.frontierTicks
    ticksPerCounter
    rxFrames
    clockNanos
    pendingIrqCount
    completedAccelJobs
    ramPageDigests
    registerSlotCount }

private def resolvePhysicalStop (raw? : Option String) : String × Bool :=
  match raw? with
  | none => ("horizon", false)
  | some s =>
    match s with
    | "halted" | "done" | "shutdown" | "power_off" => ("unclassified_pause", true)
    | "idle" | "unclassified_pause" => (s, true)
    | other => (other, false)

/-- Returns `true` when any host assertion or guest marker assertion in `st`
has reached `.violated`. -/
def hasAssertionViolation (st : ClosedWorldState) : Bool :=
  st.world.assertionEvaluator.states.any (fun a => a.lifecycle == PropertyLifecycleState.violated) ||
  st.world.assertionEvaluator.guestMarkerStates.any
    (fun g => g.lifecycle == PropertyLifecycleState.violated)

/-- Executes one autonomous quantum:
1. Calls `pickAutonomousHorizon` (stopping cleanly with `.quiescent` or
   `.timeLimitReached` when no node can advance).
2. Builds `GuestStepContext` from live host and node submachines.
3. Invokes `guestModel.step`, failing closed on guest error, `ceiling_overrun`,
   or `icount_regression`.
4. Validates all `cfg.faultBindings` fail-closed; in `.faultBoundary`
   resolution, evaluates `ClosedWorld.stepSignalProgram` on a probe step with
   `emission.telemetry`, runs `synthesizeFaultDispatch`, prepends automatic
   `RrMachine.Event.retire delta` and `ClockModel` base-advance/read events,
   and constructs the exact `ClosedWorldStep`.
5. Calls `ClosedWorld.stepClosedWorld cfg.resolution rt.closed synthesizedStep`.
6. Updates `AutonomousRuntimeState` and returns `.stepped nextRt synthesizedStep snap`. -/
def stepAutonomousWorld {G : Type}
    (cfg : AutonomousWorldConfig)
    (guestModel : GuestModel G)
    (rt : AutonomousRuntimeState G) : AutonomousStepOutcome G :=
  match pickAutonomousHorizon cfg rt with
  | none => .stopped (classifyNoHorizonReason rt)
  | some pick =>
    let q := rt.closed.world.quanta
    let ctx := buildGuestStepContext cfg rt pick
    match guestModel.step rt.guest ctx with
    | .error errMsg =>
      .error
        { quantumIndex := q
          subsystem := "guest"
          field := "guest_step"
          expected := "valid guest emission"
          actual := errMsg }
    | .ok (nextGuest, emission) =>
      if emission.reachedIcount > pick.publishedCeilingIcount then
        .error
          { quantumIndex := q
            subsystem := "guest"
            field := "ceiling_overrun"
            expected := s!"<= {pick.publishedCeilingIcount.toNat}"
            actual := toString emission.reachedIcount.toNat }
      else if emission.reachedIcount < pick.beforeIcount then
        .error
          { quantumIndex := q
            subsystem := "guest"
            field := "icount_regression"
            expected := s!">= {pick.beforeIcount.toNat}"
            actual := toString emission.reachedIcount.toNat }
      else
        match validateFaultBindings q cfg.faultBindings with
        | .error div => .error div
        | .ok () =>
          let (wireStop, haltNode) := resolvePhysicalStop emission.physicalStop
          let baseWithoutFaults : GuestStepRecord :=
            { quantumIndex := q
              nodeId := pick.nodeId
              runSeq := q
              beforeIcount := pick.beforeIcount
              publishedCeilingIcount := pick.publishedCeilingIcount
              reachedIcount := emission.reachedIcount
              physicalStop := wireStop
              txFrames := emission.emittedFrames
              blockOps := emission.blockOps
              ninepOps := emission.ninepOps
              events := emission.proposedEvents
              faultEffects := []
              consoleOutput := emission.consoleOutput }
          let stepBuild : Except DivergenceReport (ClosedWorldStep × SynthesizedFaultDispatch) :=
            match cfg.resolution with
            | .event =>
              .ok ({ base := baseWithoutFaults, signalInputs := emission.telemetry },
                   { nextFaultSeq := rt.nextFaultSeq, firedOnceRules := rt.firedOnceRules })
            | .faultBoundary => do
              let probeStep : ClosedWorldStep :=
                { base := baseWithoutFaults, signalInputs := emission.telemetry }
              let (_, sigOutputs) ← stepSignalProgram rt.closed probeStep
              let dispatch ← synthesizeFaultDispatch pick.nodeId q emission.reachedIcount
                pick.publishedCeilingIcount sigOutputs cfg.faultBindings
                rt.nextFaultSeq rt.firedOnceRules
              let deltaIcount := emission.reachedIcount.toNat - pick.beforeIcount.toNat
              let autoRrEvents : List RrMachine.Event :=
                if deltaIcount > 0 && (assocLookup pick.nodeId rt.closed.rrMachines).isSome then
                  [.retire deltaIcount]
                else
                  []
              let afterTimeTicks : UInt64 :=
                max rt.closed.world.frontierTicks
                  (UInt64.ofNat (emission.reachedIcount.toNat * ctx.ticksPerCounter.toNat))
              let autoClockEvents : List ClockModel.Event :=
                match assocLookup pick.nodeId rt.closed.clocks with
                | none => []
                | some clk =>
                  if afterTimeTicks.toNat > clk.baseLogicalTicks then
                    let deltaTicks := afterTimeTicks.toNat - clk.baseLogicalTicks
                    let canRead :=
                      !clk.faultedOnBackward && clk.sourceState != .failed .readError
                    if canRead then
                      [.advanceBase deltaTicks, .readClock]
                    else
                      [.advanceBase deltaTicks]
                  else
                    []
              let synthesized : ClosedWorldStep :=
                { base := { baseWithoutFaults with faultEffects := dispatch.faultEffects }
                  signalInputs := emission.telemetry
                  faultEngineEvents := dispatch.faultEngineEvents
                  rrEvents := autoRrEvents ++ emission.rrEvents ++ dispatch.rrEvents
                  clockEvents := autoClockEvents ++ emission.clockEvents ++ dispatch.clockEvents
                  memoryEvents := emission.memoryEvents ++ dispatch.memoryEvents
                  registerEvents := emission.registerEvents ++ dispatch.registerEvents
                  interruptEvents := emission.interruptEvents ++ dispatch.interruptEvents
                  instructionEvents := emission.instructionEvents ++ dispatch.instructionEvents
                  acceleratorEvents := emission.acceleratorEvents ++ dispatch.acceleratorEvents }
              return (synthesized, dispatch)
          match stepBuild with
          | .error div => .error div
          | .ok (synthesizedStep, dispatch) =>
            match stepClosedWorld cfg.resolution rt.closed synthesizedStep with
            | .error div => .error div
            | .ok (nextClosed, snap) =>
              let nextHalted :=
                if haltNode && !rt.haltedNodes.contains pick.nodeId then
                  rt.haltedNodes ++ [pick.nodeId]
                else
                  rt.haltedNodes
              let nextCursor := advanceDeliveredObsCursor nextClosed.world rt.deliveredObsCursor
              let newlyFired := dispatch.firedRuleIds.map (fun rid => (q, rid))
              let nextRt : AutonomousRuntimeState G :=
                { closed := nextClosed
                  guest := nextGuest
                  nextFaultSeq := dispatch.nextFaultSeq
                  firedOnceRules := dispatch.firedOnceRules
                  haltedNodes := nextHalted
                  deliveredObsCursor := nextCursor
                  firedBindings := rt.firedBindings ++ newlyFired }
              .stepped nextRt synthesizedStep snap

private def runAutonomousLoop {G : Type}
    (cfg : AutonomousWorldConfig)
    (guestModel : GuestModel G)
    (initClosed : ClosedWorldState)
    (rt : AutonomousRuntimeState G)
    (stepsRev : List ClosedWorldStep)
    (snapsRev : List QuantumDigestSnapshot) : Nat → AutonomousRunResult G
  | 0 =>
    { stopReason := .maxQuantaReached
      quantaExecuted := stepsRev.length
      finalState := rt
      snapshots := snapsRev.reverse
      recordedTape :=
        { schema := CLOSED_WORLD_TAPE_SCHEMA
          resolution := cfg.resolution
          initialState := initClosed
          steps := stepsRev.reverse
          expectedFinal := none }
      firedBindings := rt.firedBindings }
  | n + 1 =>
    match stepAutonomousWorld cfg guestModel rt with
    | .stopped reason =>
      { stopReason := reason
        quantaExecuted := stepsRev.length
        finalState := rt
        snapshots := snapsRev.reverse
        recordedTape :=
          { schema := CLOSED_WORLD_TAPE_SCHEMA
            resolution := cfg.resolution
            initialState := initClosed
            steps := stepsRev.reverse
            expectedFinal := none }
        firedBindings := rt.firedBindings }
    | .error report =>
      { stopReason := .diverged report
        quantaExecuted := stepsRev.length
        finalState := rt
        snapshots := snapsRev.reverse
        recordedTape :=
          { schema := CLOSED_WORLD_TAPE_SCHEMA
            resolution := cfg.resolution
            initialState := initClosed
            steps := stepsRev.reverse
            expectedFinal := none }
        firedBindings := rt.firedBindings }
    | .stepped nextRt step snap =>
      let stepsRev' := step :: stepsRev
      let snapsRev' := snap :: snapsRev
      if cfg.stopOnAssertionViolation && hasAssertionViolation nextRt.closed then
        { stopReason := .assertionViolated
          quantaExecuted := stepsRev'.length
          finalState := nextRt
          snapshots := snapsRev'.reverse
          recordedTape :=
            { schema := CLOSED_WORLD_TAPE_SCHEMA
              resolution := cfg.resolution
              initialState := initClosed
              steps := stepsRev'.reverse
              expectedFinal := none }
          firedBindings := nextRt.firedBindings }
      else
        runAutonomousLoop cfg guestModel initClosed nextRt stepsRev' snapsRev' n

/-- Runs the autonomous closed-world simulator deterministically for up to
`cfg.maxQuanta` quanta without any pre-recorded tape, returning the final state,
quantum snapshots, fired fault bindings, and a self-contained `recordedTape`. -/
def runAutonomousWorld {G : Type}
    (cfg : AutonomousWorldConfig)
    (guestModel : GuestModel G)
    (initRt : AutonomousRuntimeState G) : AutonomousRunResult G :=
  runAutonomousLoop cfg guestModel initRt.closed initRt [] [] cfg.maxQuanta

/-! ## Part 5: Structural determinism, fail-closed, safety, scheduling, and replay theorems -/

private theorem foldl_select_mem {α : Type} (f : Option α → α → Option α)
    (hstep : ∀ acc x y, f acc x = some y → acc = some y ∨ y = x)
    (xs : List α) (init : Option α) (res : α)
    (h : xs.foldl f init = some res) :
    init = some res ∨ res ∈ xs := by
  induction xs generalizing init with
  | nil =>
    simp only [List.foldl_nil] at h
    exact .inl h
  | cons hd tl ih =>
    simp only [List.foldl_cons] at h
    rcases ih (f init hd) h with hprev | hmem
    · rcases hstep init hd res hprev with hinit | rfl
      · exact .inl hinit
      · exact .inr (List.mem_cons_self ..)
    · exact .inr (List.mem_cons_of_mem _ hmem)

/-- Every `HorizonPick` returned by `WorldReducer.pickNextHorizon` comes from
some node in `nodes` and satisfies `pick.beforeIcount < pick.publishedCeilingIcount`. -/
theorem pickNextHorizon_mem_and_lt
    (nodes : List WorldNodeState)
    (edges : List Crucible.Engine.Scheduler.WorldReducer.WorldLookaheadEdge)
    (pending : List (String × UInt64))
    (limit : UInt64)
    (pick : HorizonPick)
    (hpick : pickNextHorizon nodes edges pending limit = some pick) :
    (∃ n ∈ nodes, n.nodeId = pick.nodeId) ∧ pick.beforeIcount < pick.publishedCeilingIcount := by
  simp only [pickNextHorizon] at hpick
  have hmem := foldl_select_mem _ (by
    intro acc x y hf
    cases acc with
    | none =>
      injection hf with hxy
      exact .inr hxy.symm
    | some prev =>
      dsimp only at hf
      cases hc : (if x.targetTimeTicks < prev.targetTimeTicks then true
          else if x.targetTimeTicks > prev.targetTimeTicks then false
          else Crucible.Engine.Scheduler.WorldReducer.strLt x.nodeId prev.nodeId) with
      | true =>
        simp only [hc, ↓reduceIte] at hf
        injection hf with hxy
        exact .inr hxy.symm
      | false =>
        simp only [hc, Bool.false_eq_true, ↓reduceIte] at hf
        exact .inl hf) _ none pick hpick
  rcases hmem with hnone | hcand
  · cases hnone
  · rw [List.mem_filterMap] at hcand
    rcases hcand with ⟨n, hn, hsome⟩
    split at hsome
    · cases hsome
    · split at hsome
      · cases hsome
      · split at hsome
        · cases hsome
        · split at hsome
          · cases hsome
          · rename_i hnotle
            injection hsome with hp
            subst hp
            refine ⟨⟨n, hn, rfl⟩, ?_⟩
            exact UInt64.lt_iff_toNat_lt.mpr
              (Nat.lt_of_not_le (fun hle => hnotle (UInt64.le_iff_toNat_le.mpr hle)))

/-- 1a. Single-step autonomous execution is strictly deterministic. -/
theorem stepAutonomousWorld_deterministic {G : Type}
    (c₁ c₂ : AutonomousWorldConfig) (hc : c₁ = c₂)
    (g₁ g₂ : GuestModel G) (hg : g₁ = g₂)
    (r₁ r₂ : AutonomousRuntimeState G) (hr : r₁ = r₂) :
    stepAutonomousWorld c₁ g₁ r₁ = stepAutonomousWorld c₂ g₂ r₂ := by
  subst hc; subst hg; subst hr; rfl

/-- 1b. Multi-quantum autonomous execution is strictly deterministic. -/
theorem runAutonomousWorld_deterministic {G : Type}
    (c₁ c₂ : AutonomousWorldConfig) (hc : c₁ = c₂)
    (g₁ g₂ : GuestModel G) (hg : g₁ = g₂)
    (r₁ r₂ : AutonomousRuntimeState G) (hr : r₁ = r₂) :
    runAutonomousWorld c₁ g₁ r₁ = runAutonomousWorld c₂ g₂ r₂ := by
  subst hc; subst hg; subst hr; rfl

/-- 8. **Exact replay equivalence**: every accepted autonomous step synthesizes
a `ClosedWorldStep` whose direct replay through `ClosedWorld.stepClosedWorld`
yields the exact same `(nextRt.closed, snap)` pair. -/
theorem stepAutonomousWorld_replay_matches_closedWorld {G : Type}
    (cfg : AutonomousWorldConfig)
    (guestModel : GuestModel G)
    (rt nextRt : AutonomousRuntimeState G)
    (step : ClosedWorldStep)
    (snap : QuantumDigestSnapshot)
    (hok : stepAutonomousWorld cfg guestModel rt = .stepped nextRt step snap) :
    stepClosedWorld cfg.resolution rt.closed step = .ok (nextRt.closed, snap) := by
  unfold stepAutonomousWorld at hok
  cases hpick : pickAutonomousHorizon cfg rt with
  | none => simp [hpick] at hok
  | some pick =>
    simp only [hpick] at hok
    cases hgst : guestModel.step rt.guest (buildGuestStepContext cfg rt pick) with
    | error _ => simp [hgst] at hok
    | ok pair =>
      rcases pair with ⟨nextGuest, emission⟩
      simp only [hgst] at hok
      split at hok
      · cases hok
      · split at hok
        · cases hok
        · cases hval : validateFaultBindings rt.closed.world.quanta cfg.faultBindings with
          | error _ => simp [hval] at hok
          | ok u =>
            cases u
            simp only [hval] at hok
            split at hok
            · cases hok
            · rename_i synthesizedStep dispatch _
              cases hcw : stepClosedWorld cfg.resolution rt.closed synthesizedStep with
              | error _ => simp [hcw] at hok
              | ok cwPair =>
                rcases cwPair with ⟨nextClosed, snap'⟩
                simp only [hcw, AutonomousStepOutcome.stepped.injEq] at hok
                rcases hok with ⟨rfl, rfl, rfl⟩
                exact hcw

/-- 2. **Single-step invariant preservation**: every accepted autonomous quantum
preserves `ClosedWorldInv` across all 8 guarded submachines, directly reusing
`ClosedWorld.closedWorld_preserves_submachine_invariants`. -/
theorem stepAutonomousWorld_preserves_closedWorldInv {G : Type}
    (cfg : AutonomousWorldConfig)
    (guestModel : GuestModel G)
    (rt nextRt : AutonomousRuntimeState G)
    (step : ClosedWorldStep)
    (snap : QuantumDigestSnapshot)
    (hinv : ClosedWorldInv rt.closed)
    (hok : stepAutonomousWorld cfg guestModel rt = .stepped nextRt step snap) :
    ClosedWorldInv nextRt.closed :=
  closedWorld_preserves_submachine_invariants cfg.resolution rt.closed nextRt.closed step snap
    hinv (stepAutonomousWorld_replay_matches_closedWorld cfg guestModel rt nextRt step snap hok)

private theorem runAutonomousLoop_preserves_closedWorldInv {G : Type}
    (cfg : AutonomousWorldConfig)
    (guestModel : GuestModel G)
    (initClosed : ClosedWorldState)
    (stepsRev : List ClosedWorldStep)
    (snapsRev : List QuantumDigestSnapshot)
    (remaining : Nat)
    (rt : AutonomousRuntimeState G)
    (hinv : ClosedWorldInv rt.closed) :
    ClosedWorldInv
      (runAutonomousLoop cfg guestModel initClosed rt stepsRev snapsRev remaining).finalState.closed := by
  induction remaining generalizing rt stepsRev snapsRev with
  | zero =>
    simpa [runAutonomousLoop] using hinv
  | succ n ih =>
    unfold runAutonomousLoop
    cases hstep : stepAutonomousWorld cfg guestModel rt with
    | stopped _ => exact hinv
    | error _ => exact hinv
    | stepped nextRt step snap =>
      simp only
      have hinv' : ClosedWorldInv nextRt.closed :=
        stepAutonomousWorld_preserves_closedWorldInv cfg guestModel rt nextRt step snap hinv hstep
      split
      · exact hinv'
      · exact ih (step :: stepsRev) (snap :: snapsRev) nextRt hinv'

/-- 3. **Multi-quantum invariant preservation**: any full `runAutonomousWorld`
execution starting from a `ClosedWorldInv`-valid state ends in a
`ClosedWorldInv`-valid `finalState.closed`. -/
theorem runAutonomousWorld_preserves_closedWorldInv {G : Type}
    (cfg : AutonomousWorldConfig)
    (guestModel : GuestModel G)
    (initRt : AutonomousRuntimeState G)
    (hinv : ClosedWorldInv initRt.closed) :
    ClosedWorldInv (runAutonomousWorld cfg guestModel initRt).finalState.closed :=
  runAutonomousLoop_preserves_closedWorldInv cfg guestModel initRt.closed [] [] cfg.maxQuanta
    initRt hinv

/-- 4. **Fail-closed guest ceiling enforcement**: whenever a guest emits
`reachedIcount > publishedCeilingIcount`, `stepAutonomousWorld` unconditionally
rejects the step with `subsystem = "guest"`, `field = "ceiling_overrun"`. -/
theorem stepAutonomousWorld_rejects_ceiling_overrun {G : Type}
    (cfg : AutonomousWorldConfig)
    (guestModel : GuestModel G)
    (rt : AutonomousRuntimeState G)
    (pick : HorizonPick)
    (nextGuest : G)
    (emission : GuestStepEmission)
    (hpick : pickAutonomousHorizon cfg rt = some pick)
    (hstep : guestModel.step rt.guest (buildGuestStepContext cfg rt pick) = .ok (nextGuest, emission))
    (hover : emission.reachedIcount > pick.publishedCeilingIcount) :
    stepAutonomousWorld cfg guestModel rt =
      .error
        { quantumIndex := rt.closed.world.quanta
          subsystem := "guest"
          field := "ceiling_overrun"
          expected := s!"<= {pick.publishedCeilingIcount.toNat}"
          actual := toString emission.reachedIcount.toNat } := by
  unfold stepAutonomousWorld
  simp [hpick, hstep, hover]

/-- 5. **Fail-closed guest icount regression enforcement**: whenever a guest
emits `reachedIcount < beforeIcount`, `stepAutonomousWorld` unconditionally
rejects the step with `subsystem = "guest"`, `field = "icount_regression"`. -/
theorem stepAutonomousWorld_rejects_icount_regression {G : Type}
    (cfg : AutonomousWorldConfig)
    (guestModel : GuestModel G)
    (rt : AutonomousRuntimeState G)
    (pick : HorizonPick)
    (nextGuest : G)
    (emission : GuestStepEmission)
    (hpick : pickAutonomousHorizon cfg rt = some pick)
    (hstep : guestModel.step rt.guest (buildGuestStepContext cfg rt pick) = .ok (nextGuest, emission))
    (hreg : emission.reachedIcount < pick.beforeIcount) :
    stepAutonomousWorld cfg guestModel rt =
      .error
        { quantumIndex := rt.closed.world.quanta
          subsystem := "guest"
          field := "icount_regression"
          expected := s!">= {pick.beforeIcount.toNat}"
          actual := toString emission.reachedIcount.toNat } := by
  have hlt : pick.beforeIcount < pick.publishedCeilingIcount :=
    (pickNextHorizon_mem_and_lt _ _ _ _ pick hpick).2
  have hnotover : ¬ (emission.reachedIcount > pick.publishedCeilingIcount) := by
    intro hover
    have h1 : emission.reachedIcount.toNat < pick.beforeIcount.toNat := hreg
    have h2 : pick.beforeIcount.toNat < pick.publishedCeilingIcount.toNat := hlt
    have h3 : pick.publishedCeilingIcount.toNat < emission.reachedIcount.toNat := hover
    omega
  unfold stepAutonomousWorld
  simp [hpick, hstep, hnotover, hreg]

/-- 6. **Fault-binding routing alignment**: every `FaultBindingAction` admitted
by `validateFaultBindingAction` routes to its matching `EffectSubsystem` under
`ClosedWorld.routeEffectKind`, and every `.node` action maps to a registered
QEMU `FaultCommandKind`. -/
theorem validateFaultBindingAction_aligns_routeEffectKind
    (action : FaultBindingAction)
    (hok : validateFaultBindingAction action = .ok ()) :
    match action with
    | .network k act => routeEffectKind k = .networkExec ∧ act.effectKind = k
    | .storage k act =>
      (routeEffectKind k = .blockExec ∨ routeEffectKind k = .ninepExec) ∧ act.effectKind = k
    | .node k _ d =>
      (∃ cmd : FaultCommandKind, nodeEffectToCommandKind k = some cmd) ∧
        routeEffectKind k = d.subsystem := by
  cases action with
  | network k act =>
    simp only [validateFaultBindingAction] at hok
    by_cases hsub : routeEffectKind k ≠ .networkExec
    · simp [hsub] at hok
    · simp only [hsub, ↓reduceIte] at hok
      by_cases hact : act.effectKind ≠ k
      · simp [hact] at hok
      · exact ⟨Classical.not_not.mp hsub, Classical.not_not.mp hact⟩
  | storage k act =>
    simp only [validateFaultBindingAction] at hok
    by_cases hsub : routeEffectKind k ≠ .blockExec ∧ routeEffectKind k ≠ .ninepExec
    · simp [hsub] at hok
    · simp only [hsub, ↓reduceIte] at hok
      by_cases hact : act.effectKind ≠ k
      · simp [hact] at hok
      · have h1 : routeEffectKind k = .blockExec ∨ routeEffectKind k = .ninepExec := by
          by_cases hb : routeEffectKind k = .blockExec
          · exact .inl hb
          · by_cases hn : routeEffectKind k = .ninepExec
            · exact .inr hn
            · exact False.elim (hsub ⟨hb, hn⟩)
        exact ⟨h1, Classical.not_not.mp hact⟩
  | node k phase d =>
    simp only [validateFaultBindingAction] at hok
    cases hcmd : nodeEffectToCommandKind k with
    | none => simp [hcmd] at hok
    | some cmd =>
      simp only [hcmd] at hok
      by_cases hsub : routeEffectKind k ≠ d.subsystem
      · simp [hsub] at hok
      · exact ⟨⟨cmd, hcmd⟩, Classical.not_not.mp hsub⟩

/-- 7. **Hung-node scheduling exclusion**: if `hungNodeId` has an `RrMachine`
entry with `hangActive = true`, `pickAutonomousHorizon` never selects it. -/
theorem pickAutonomousHorizon_skips_hung_node {G : Type}
    (cfg : AutonomousWorldConfig)
    (rt : AutonomousRuntimeState G)
    (hungNodeId : String)
    (rr : RrMachine.State)
    (hrr : assocLookup hungNodeId rt.closed.rrMachines = some rr)
    (hhung : rr.hangActive = true)
    (pick : HorizonPick)
    (hpick : pickAutonomousHorizon cfg rt = some pick) :
    pick.nodeId ≠ hungNodeId := by
  intro heq
  unfold pickAutonomousHorizon at hpick
  rcases (pickNextHorizon_mem_and_lt _ _ _ _ pick hpick).1 with ⟨n, hn, hnid⟩
  rw [List.mem_filter] at hn
  have hrun := hn.2
  have hnEq : n.nodeId = hungNodeId := hnid.trans heq
  unfold isNodeAutonomousRunnable at hrun
  rw [hnEq] at hrun
  simp [hrr, hhung] at hrun

end Crucible.Engine.AutonomousWorld
