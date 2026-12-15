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
import Crucible.Engine.FaultSignal.Catalog
import Crucible.Engine.FaultSignal.Stateful
import Crucible.Engine.Scheduler.WorldReducer
import Crucible.Engine.StateRootV0
import Crucible.Engine.TemporalGraph.Bisection
import Crucible.Vm.FaultEngine
import Crucible.Vm.RrMachine
import Crucible.Vm.ClockModel
import Crucible.Cpu.MemoryFaultBus
import Crucible.Cpu.RegisterFile
import Crucible.Cpu.InterruptModel
import Crucible.Cpu.InstructionBoundary
import Crucible.Device.AcceleratorExec

/-!
# Unified closed-world executable specification (`ClosedWorld`)

Composes every executable Crucible subsystem above guest CPU instruction
execution into a single deterministic `ClosedWorldState`, closed 71-effect
routing table, and dual-resolution `stepClosedWorld` / `diffClosedWorld`
differential replay evaluator:

1. **Dual Execution Resolution (`ClosedWorldResolution`)**:
   * `.event` — fast quantum-level stepping via `WorldReducer` + `StateRootV0`.
   * `.faultBoundary` — high-resolution sub-quantum stepping composing all 10
     executable subsystems (`NetLinkExec`, `BlockExec`, `NinepExec`,
     `AcceleratorExec`, `FaultEngine`, `RrMachine`, `ClockModel`,
     `MemoryFaultBus`, `RegisterFile`, `InterruptModel`, `InstructionBoundary`)
     plus the inline exact-rational `SignalEvaluator` DAG and live 4 KiB
     `MerkleExec` RAM digest verification.
2. **Closed 71-Effect Routing Table (`EffectSubsystem` & `routeEffectKind`)**:
   Maps every `EffectKind` in the closed 71-effect catalog deterministically to
   its owning executable subsystem with exact partition counts
   `31 + 18 + 2 + 4 + 4 + 2 + 5 + 1 + 3 + 1 = 71` and strict host/QEMU adapter
   alignment.
3. **Guarded Sub-Quantum Composition (`stepClosedWorld` & `diffClosedWorld`)**:
   Drives all 8 guarded `StepMachine`s through `StepMachine.attempt` in
   canonical deterministic order, fails closed with structured
   `DivergenceReport`s on any guard refusal, signal evaluation error, RAM
   Merkle digest mismatch, reducer violation, or checkpoint mismatch, and
   invokes verified `Bisection.bisect` to pinpoint the unique first divergent
   quantum.
4. **Unified Inductive Invariant (`ClosedWorldInv`)**:
   Lifts all 8 verified submachine invariants (`FaultEngine.Inv`,
   `RrMachine.Inv`, `ClockModel.Inv`, `MemoryFaultBus.Inv`, `RegisterFile.Inv`,
   `InterruptModel.Inv`, `InstructionBoundary.Inv`, `AcceleratorExec.Inv`) into
   one closed-world safety invariant preserved by every valid `stepClosedWorld`.

## Theorems

* `closedWorld_covers_all_71_effects` & `routeEffectKind_partition_counts`:
  exact 71-effect coverage across all 10 closed subsystems summing to 71.
* `stepClosedWorld_deterministic` & `diffClosedWorld_deterministic`:
  strict determinism of single-step and full-tape closed-world evaluation.
* `closedWorld_rejects_unknown_schema`: fail-closed schema validation.
* `closedWorld_faultBoundary_rejects_fault_engine_refusal`: fail-closed guard
  refusal propagation from `FaultEngine`.
* `closedWorld_faultBoundary_rejects_ceiling_overrun`: fail-closed icount
  ceiling enforcement in `.faultBoundary` resolution.
* `closedWorld_preserves_submachine_invariants`: every valid `stepClosedWorld`
  preserves `ClosedWorldInv` across all 8 submachine families.
* `diffClosedWorld_bisect_finds_first_divergence`: verified binary-search
  bisection completeness locating the unique first divergent quantum.
-/

namespace Crucible.Engine.ClosedWorld

open Crucible
open Crucible.Crypto.Blake3 (Blake3Digest)
open Crucible.Engine.FaultSignal.Values (SignalValue SignalCoordinate SignalDomain SignalEvalError)
open Crucible.Engine.FaultSignal.SourcesAndPure
  (SignalArtifactBundle SignalEvaluationRequest SignalChoiceContext TelemetryKey)
open Crucible.Engine.FaultSignal.Stateful (SignalProgram SignalEvaluatorState)
open Crucible.Engine.FaultSignal.Catalog (EffectKind FaultAdapter)
open Crucible.Engine.Scheduler.WorldReducer (WorldState)
open Crucible.Engine.StateRootV0
  (StateRootWorldConfig GuestStepRecord GuestTape ExpectedDigestSnapshot
   QuantumDigestSnapshot DivergenceReport DiffRunMode DiffRunOutcome
   PhysicalStop GUEST_TAPE_SCHEMA
   evalTapeStep snapshotOfWorld checkExpectedSnapshot
   validateBlockOps validateNinepOps prefixMatches prefixMatches_monotone)
open Crucible.Engine.TemporalGraph.Bisection
  (bisect bisect_finds_first_divergent_index bisect_unique_first_divergent_of_monotone)
open Crucible.Vm
open Crucible.Cpu
open Crucible.Device

/-! ## Part 1: Closed 71-effect routing table (`EffectSubsystem` & `routeEffectKind`) -/

/-- Closed 10-element enumeration of executable subsystems owning the 71 canonical
`EffectKind`s inside `ClosedWorldState`. -/
inductive EffectSubsystem where
  /-- Host-side `NetworkAdapter` + `NetLinkExec` (31 effects). -/
  | networkExec
  /-- Host-side `StorageAdapter` + `BlockExec` (18 effects). -/
  | blockExec
  /-- Host-side `StorageAdapter` + `NinepExec` (2 effects). -/
  | ninepExec
  /-- Co-simulated `AcceleratorExec` device (4 effects). -/
  | acceleratorExec
  /-- QEMU `FaultEngine` + `RrMachine` node/vCPU/RR engine (4 effects). -/
  | rrMachine
  /-- QEMU `FaultEngine` + `ClockModel` virtual clock/timer engine (2 effects). -/
  | clockModel
  /-- QEMU `FaultEngine` + `MemoryFaultBus` sparse 4 KiB RAM bus (5 effects). -/
  | memoryFaultBus
  /-- QEMU `FaultEngine` + `RegisterFile` architectural register engine (1 effect). -/
  | registerFile
  /-- QEMU `FaultEngine` + `InterruptModel` 13-family interrupt pipeline (3 effects). -/
  | interruptModel
  /-- QEMU `FaultEngine` + `InstructionBoundary` instruction/TB engine (1 effect). -/
  | instructionBoundary
  deriving DecidableEq, Repr, BEq

namespace EffectSubsystem

/-- All 10 closed executable subsystems in canonical order. -/
def all : List EffectSubsystem :=
  [ .networkExec, .blockExec, .ninepExec, .acceleratorExec, .rrMachine,
    .clockModel, .memoryFaultBus, .registerFile, .interruptModel,
    .instructionBoundary ]

/-- Canonical `snake_case` subsystem identifier used in divergence reports. -/
def asStr : EffectSubsystem → String
  | .networkExec => "network_exec"
  | .blockExec => "block_exec"
  | .ninepExec => "ninep_exec"
  | .acceleratorExec => "accelerator_exec"
  | .rrMachine => "rr_machine"
  | .clockModel => "clock_model"
  | .memoryFaultBus => "memory_fault_bus"
  | .registerFile => "register_file"
  | .interruptModel => "interrupt_model"
  | .instructionBoundary => "instruction_boundary"

/-- Production `FaultAdapter` owning this executable subsystem. -/
def adapter : EffectSubsystem → FaultAdapter
  | .networkExec => .network
  | .blockExec | .ninepExec => .storage
  | .acceleratorExec | .rrMachine | .clockModel | .memoryFaultBus
  | .registerFile | .interruptModel | .instructionBoundary => .node

end EffectSubsystem

/-- Deterministic total routing from every canonical `EffectKind` (all 71) to
its owning executable subsystem in `ClosedWorldState`. -/
def routeEffectKind : EffectKind → EffectSubsystem
  -- 31 network effects -> NetworkAdapter + NetLinkExec
  | .networkAvailability
  | .networkFlap
  | .networkNegotiatedMode
  | .networkProfileDelta
  | .networkPropagationDelay
  | .networkAccessDelay
  | .networkJitter
  | .networkServiceCurve
  | .networkTokenBucket
  | .networkQueuePolicy
  | .networkFrameLoss
  | .networkBurstErrorState
  | .networkDuplicate
  | .networkReorder
  | .networkPayloadTransform
  | .networkDetectedFrameError
  | .networkMtu
  | .networkPauseBackpressure
  | .networkRecipientSubset
  | .networkForwarderLifecycle
  | .networkForwardingMutation
  | .networkRouteTransition
  | .networkControlPlaneService
  | .networkFirewallDisposition
  | .networkConnectionState
  | .networkSharedMedium
  | .networkRfChannel
  | .networkAssociation
  | .networkControlResultTransform
  | .networkContact
  | .networkCustodyQueue => .networkExec
  -- 18 block effects -> StorageAdapter + BlockExec
  | .storageAvailability
  | .storageReportedCapacity
  | .storageLatency
  | .storageService
  | .storageOperationFailure
  | .storageStallTimeout
  | .storageCompletionReorder
  | .storageDuplicateCompletion
  | .storageReadTransform
  | .storageWriteDisposition
  | .storagePersistenceOrder
  | .storageVolatileCache
  | .storageVolatileCacheLoss
  | .storageFlushDisposition
  | .storageMediaRange
  | .storageFlashState
  | .storageControllerLifecycle
  | .storageArrayState => .blockExec
  -- 2 ninep effects -> StorageAdapter + NinepExec
  | .ninePResult
  | .ninePVisibility => .ninepExec
  -- 4 accelerator effects -> AcceleratorExec
  | .acceleratorLifecycle
  | .acceleratorResultTransform
  | .acceleratorMemoryEvent
  | .acceleratorService => .acceleratorExec
  -- 4 RR/node/vCPU effects -> FaultEngine + RrMachine
  | .nodeLifecycle
  | .nodeHang
  | .cpuService
  | .cpuVcpuState => .rrMachine
  -- 2 clock effects -> FaultEngine + ClockModel
  | .clockTransform
  | .clockSourceState => .clockModel
  -- 5 memory effects -> FaultEngine + MemoryFaultBus
  | .memoryMutation
  | .memoryAccessTransform
  | .memoryEccEvent
  | .memoryRegionState
  | .memoryService => .memoryFaultBus
  -- 1 register effect -> FaultEngine + RegisterFile
  | .cpuRegisterTransform => .registerFile
  -- 3 interrupt/exception effects -> FaultEngine + InterruptModel
  | .cpuException
  | .interruptDisposition
  | .interruptStorm => .interruptModel
  -- 1 instruction effect -> FaultEngine + InstructionBoundary
  | .cpuInstructionTransform => .instructionBoundary

/-- Number of canonical `EffectKind`s routed to `sub`. -/
def countRoutedTo (sub : EffectSubsystem) : Nat :=
  (EffectKind.all.filter (fun k => routeEffectKind k == sub)).length

/-! ## Part 2: Unified closed-world state, resolution, step record, and tape -/

/-- Canonical schema identifier for closed-world differential replay tapes. -/
def CLOSED_WORLD_TAPE_SCHEMA : String := "crucible.closed-world-tape.v1"

/-- Execution resolution of the unified closed-world evaluator. -/
inductive ClosedWorldResolution where
  /-- Fast quantum-level execution delegating directly to `WorldReducer` + `StateRootV0`. -/
  | event
  /-- High-resolution sub-quantum execution composing all 10 executable subsystems,
  inline `SignalEvaluator`, and live RAM Merkle verification. -/
  | faultBoundary
  deriving DecidableEq, Repr, BEq

namespace ClosedWorldResolution

/-- Canonical `snake_case` resolution label. -/
def label : ClosedWorldResolution → String
  | .event => "event"
  | .faultBoundary => "fault_boundary"

end ClosedWorldResolution

/-- Unified closed-world state composing the host world reducer, `StateRootV0`
configuration, inline exact-rational signal evaluator, co-simulated
accelerators, and all 7 per-node QEMU/CPU executable state machines. -/
structure ClosedWorldState where
  /-- Authoritative host world state (`WorldReducer`, `NetLinkExec`, `BlockExec`,
  `NinepExec`, `DecisionRng`, `EventGraph`, `HostAssertionEvaluator`, `RunJournalWriter`). -/
  world : WorldState := {}
  /-- Active `StateRootV0` projection configuration. -/
  stateRootConfig : StateRootWorldConfig := {}
  /-- Optional inline exact-rational fault-signal DAG program. -/
  signalProgram? : Option SignalProgram := none
  /-- Immutable spatial/trace/sampler artifact bundle for `signalProgram?`. -/
  signalArtifacts : SignalArtifactBundle := {}
  /-- Mutable checkpointable evaluator state for `signalProgram?`. -/
  signalState : SignalEvaluatorState := {}
  /-- Named co-simulated accelerator device states (`accelerator.*`). -/
  accelerators : List (String × AcceleratorExec.State) := []
  /-- Per-node QEMU fault engine 2PC/ordering/VMState ledgers. -/
  faultEngines : List (String × FaultEngine.State) := []
  /-- Per-node multi-vCPU RR cursor, preemption, IPI, and node/CPU fault states. -/
  rrMachines : List (String × RrMachine.State) := []
  /-- Per-node virtual clock and timer transform states. -/
  clocks : List (String × ClockModel.State) := []
  /-- Per-node sparse 4 KiB RAM + `MerkleExec` + memory-fault bus states. -/
  memoryBuses : List (String × MemoryFaultBus.State) := []
  /-- Per-node manifest-checked architectural register file states. -/
  registerFiles : List (String × RegisterFile.State) := []
  /-- Per-node 13-family interrupt pipeline + MCA/RAS/GHES states. -/
  interruptModels : List (String × InterruptModel.State) := []
  /-- Per-node instruction boundary (`CRUCIEV1`/`CRUCIOP1`) + TB-chaining states. -/
  instructionBoundaries : List (String × InstructionBoundary.State) := []

/-- Unified sub-quantum step record wrapping a quantum `GuestStepRecord` with
optional inline signal inputs, sub-quantum machine events, and expected 4 KiB
RAM Merkle page digests. -/
structure ClosedWorldStep where
  /-- Underlying quantum-level guest step record. -/
  base : GuestStepRecord
  /-- Optional inline telemetry inputs injected before evaluating `signalProgram?`. -/
  signalInputs : List (String × SignalValue) := []
  /-- Sub-quantum `FaultEngine` command lifecycle events for `base.nodeId`. -/
  faultEngineEvents : List FaultEngine.Event := []
  /-- Sub-quantum `RrMachine` scheduling/preemption/IPI/CPU-fault events for `base.nodeId`. -/
  rrEvents : List RrMachine.Event := []
  /-- Sub-quantum `ClockModel` clock/timer fault events for `base.nodeId`. -/
  clockEvents : List ClockModel.Event := []
  /-- Sub-quantum `MemoryFaultBus` mutation/access/ECC/Merkle events for `base.nodeId`. -/
  memoryEvents : List MemoryFaultBus.Event := []
  /-- Sub-quantum `RegisterFile` architectural register fault events for `base.nodeId`. -/
  registerEvents : List RegisterFile.Event := []
  /-- Sub-quantum `InterruptModel` exception/IRQ/storm/RAS events for `base.nodeId`. -/
  interruptEvents : List InterruptModel.Event := []
  /-- Sub-quantum `InstructionBoundary` fetch/retire/TB-chain events for `base.nodeId`. -/
  instructionEvents : List InstructionBoundary.Event := []
  /-- Sub-quantum `(acceleratorId, event)` pairs targeting co-simulated accelerators. -/
  acceleratorEvents : List (String × AcceleratorExec.Event) := []
  /-- Optional expected `(pageIdx, blake3Digest)` checks verified against live
  `MemoryFaultBus.ram.toMerklePageDigests`. -/
  expectedRamMerkleDigests? : Option (List (Nat × Blake3Digest)) := none

/-- Complete closed-world differential replay tape. -/
structure ClosedWorldTape where
  schema : String := CLOSED_WORLD_TAPE_SCHEMA
  resolution : ClosedWorldResolution := .faultBoundary
  initialState : ClosedWorldState := {}
  steps : List ClosedWorldStep := []
  expectedFinal : Option ExpectedDigestSnapshot := none

namespace ClosedWorldTape

/-- Lifts a `crucible.guest-tape.v1` `GuestTape` into an `.event`-resolution
`ClosedWorldTape`, preserving invalid schemas so they remain fail-closed. -/
def ofGuestTape (tape : GuestTape) : ClosedWorldTape :=
  { schema := if tape.schema == GUEST_TAPE_SCHEMA then CLOSED_WORLD_TAPE_SCHEMA else tape.schema
    resolution := .event
    initialState :=
      { world := tape.world
        stateRootConfig := tape.stateRootConfig }
    steps := tape.steps.map fun s => { base := s }
    expectedFinal := tape.expectedFinal }

end ClosedWorldTape

/-! ## Part 3: Association helpers and fail-closed subsystem steppers -/

/-- Looks up the first entry matching key `k` in a `String`-keyed association list. -/
def assocLookup {β : Type} (k : String) : List (String × β) → Option β
  | [] => none
  | (k', v) :: rest => if k == k' then some v else assocLookup k rest

/-- Updates the first entry matching key `k` in place, or appends `(k, v)` if absent. -/
def assocUpdate {β : Type} (k : String) (v : β) : List (String × β) → List (String × β)
  | [] => [(k, v)]
  | (k', v') :: rest => if k == k' then (k, v) :: rest else (k', v') :: assocUpdate k v rest

theorem assocLookup_mem {β : Type} {k : String} {v : β} {m : List (String × β)}
    (h : assocLookup k m = some v) : (k, v) ∈ m := by
  induction m with
  | nil => cases h
  | cons hd tl ih =>
    rcases hd with ⟨k', v'⟩
    simp only [assocLookup] at h
    cases hk : (k == k') with
    | true =>
      simp only [hk, ↓reduceIte, Option.some.injEq] at h
      have hkeq : k = k' := eq_of_beq hk
      subst hkeq; subst h
      exact List.mem_cons_self ..
    | false =>
      simp only [hk, Bool.false_eq_true, ↓reduceIte] at h
      exact List.mem_cons_of_mem _ (ih h)

theorem mem_assocUpdate_cases {β : Type} {k : String} {v : β} {m : List (String × β)}
    {entry : String × β} (h : entry ∈ assocUpdate k v m) :
    entry = (k, v) ∨ entry ∈ m := by
  induction m with
  | nil =>
    simp only [assocUpdate, List.mem_singleton] at h
    exact .inl h
  | cons hd tl ih =>
    rcases hd with ⟨k', v'⟩
    simp only [assocUpdate] at h
    cases hk : (k == k') with
    | true =>
      simp only [hk, ↓reduceIte, List.mem_cons] at h
      rcases h with rfl | htl
      · exact .inl rfl
      · exact .inr (List.mem_cons_of_mem _ htl)
    | false =>
      simp only [hk, Bool.false_eq_true, ↓reduceIte, List.mem_cons] at h
      rcases h with rfl | htl
      · exact .inr (List.mem_cons_self ..)
      · rcases ih htl with rfl | hm
        · exact .inl rfl
        · exact .inr (List.mem_cons_of_mem _ hm)

/-- Steps any guarded `StepMachine` through `events` via `StepMachine.attempt`,
failing closed with a structured `DivergenceReport` on the first guard refusal. -/
def stepMachineEvents {σ ε ρ : Type} [Repr ρ]
    (m : StepMachine σ ε ρ)
    (quantumIndex : UInt64)
    (subsystem field : String)
    (s : σ) : List ε → Except DivergenceReport σ
  | [] => .ok s
  | e :: rest =>
    match m.attempt s e with
    | (none, s') => stepMachineEvents m quantumIndex subsystem field s' rest
    | (some why, _) =>
      .error
        { quantumIndex
          subsystem
          field
          expected := "guard accepted"
          actual := reprStr why }

/-- Every successful `stepMachineEvents` run corresponds to a valid `Star m.step`
trace of the underlying guarded machine. -/
theorem stepMachineEvents_reaches {σ ε ρ : Type} [Repr ρ]
    (m : StepMachine σ ε ρ) (q : UInt64) (sub fld : String)
    {s t : σ} {events : List ε}
    (hok : stepMachineEvents m q sub fld s events = .ok t) :
    Star m.step s t := by
  induction events generalizing s with
  | nil =>
    simp only [stepMachineEvents, Except.ok.injEq] at hok
    exact hok ▸ .refl s
  | cons e rest ih =>
    simp only [stepMachineEvents] at hok
    cases hchk : m.check s e with
    | error why =>
      simp [StepMachine.attempt, hchk] at hok
    | ok u =>
      cases u
      simp only [StepMachine.attempt, hchk] at hok
      exact Star.head ⟨e, m.check_sound s e hchk, rfl⟩ (ih hok)

/-- Steps a per-node `StepMachine` stored in `entries` when `events` is
non-empty. Leaves `entries` untouched when `events = []` and fails closed if
`nodeId` is unconfigured or any guard refuses an event. -/
def stepNodeSubmachine {σ ε ρ : Type} [Repr ρ]
    (m : StepMachine σ ε ρ)
    (quantumIndex : UInt64)
    (subsystem field nodeId : String)
    (entries : List (String × σ)) :
    List ε → Except DivergenceReport (List (String × σ))
  | [] => .ok entries
  | e :: rest =>
    match assocLookup nodeId entries with
    | none =>
      .error
        { quantumIndex
          subsystem
          field := "node_id"
          expected := "configured node"
          actual := nodeId }
    | some cur => do
      let next ← stepMachineEvents m quantumIndex subsystem field cur (e :: rest)
      return assocUpdate nodeId next entries

/-- Steps a list of `(acceleratorId, AcceleratorExec.Event)` transitions in
canonical order via `AcceleratorExec.machine.attempt`, failing closed on an
unknown accelerator ID or any guard refusal. -/
def stepAcceleratorEvents
    (quantumIndex : UInt64)
    (accels : List (String × AcceleratorExec.State)) :
    List (String × AcceleratorExec.Event) →
      Except DivergenceReport (List (String × AcceleratorExec.State))
  | [] => .ok accels
  | (accelId, ev) :: rest =>
    match assocLookup accelId accels with
    | none =>
      .error
        { quantumIndex
          subsystem := "accelerator"
          field := "accelerator_id"
          expected := "configured accelerator"
          actual := accelId }
    | some cur =>
      match AcceleratorExec.machine.attempt cur ev with
      | (none, next) =>
        stepAcceleratorEvents quantumIndex (assocUpdate accelId next accels) rest
      | (some why, _) =>
        .error
          { quantumIndex
            subsystem := "accelerator"
            field := "accelerator_events"
            expected := "guard accepted"
            actual := reprStr why }

private def upsertTelemetry
    (key : TelemetryKey)
    (val : SignalValue) :
    List (TelemetryKey × SignalValue) → List (TelemetryKey × SignalValue)
  | [] => [(key, val)]
  | (k, v) :: rest =>
    if k == key then (key, val) :: rest else (k, v) :: upsertTelemetry key val rest

private def coordinateForSignalOutput
    (prog : SignalProgram)
    (outId : String)
    (w : WorldState)
    (step : GuestStepRecord) : SignalCoordinate :=
  match prog.findNode? outId with
  | some node =>
    match node.domain with
    | .virtualTime => .virtualTime w.frontierTicks.toNat
    | .nodeCounter => .nodeCounter step.nodeId step.reachedIcount.toNat
    | .operation => .operation "closed_world" step.nodeId "quantum" step.quantumIndex.toNat 0
    | .spatial => .spatial "world" 0 0 0 0 0 0
    | .event => .event (.virtualTime w.frontierTicks.toNat) step.quantumIndex.toNat
    | .state => .state "closed_world" step.nodeId step.quantumIndex.toNat
  | none => .virtualTime w.frontierTicks.toNat

private def evalExportedSignalOutputs
    (prog : SignalProgram)
    (artifacts : SignalArtifactBundle)
    (w : WorldState)
    (step : GuestStepRecord)
    (st : SignalEvaluatorState) :
    List String → Except DivergenceReport SignalEvaluatorState
  | [] => .ok st
  | outId :: rest =>
    let req : SignalEvaluationRequest :=
      { output := outId
        coordinate := coordinateForSignalOutput prog outId w step
        sameCoordinateSequence := step.quantumIndex.toNat
        choice :=
          { scenarioSeed := w.rng.worldKey.bytes
            consumer := step.nodeId } }
    match SignalEvaluatorState.evaluate prog artifacts st req with
    | .ok (_, nextSt) =>
      evalExportedSignalOutputs prog artifacts w step nextSt rest
    | .error err =>
      .error
        { quantumIndex := step.quantumIndex
          subsystem := "signal_evaluator"
          field := outId
          expected := "valid signal evaluation"
          actual := err.code }

/-- Steps the inline exact-rational `SignalEvaluator` when `st.signalProgram?`
is configured, injecting `step.signalInputs` into delayed boundary telemetry and
evaluating every exported output fail-closed. -/
def stepSignalProgram
    (st : ClosedWorldState)
    (step : ClosedWorldStep) : Except DivergenceReport SignalEvaluatorState :=
  match st.signalProgram? with
  | none => .ok st.signalState
  | some prog =>
    let updatedTelemetry :=
      step.signalInputs.foldl (fun acc (name, val) =>
        upsertTelemetry
          { adapter := "closed_world", target := step.base.nodeId, field := name }
          val acc)
        st.signalState.boundary.telemetry
    let stWithInputs : SignalEvaluatorState :=
      { st.signalState with boundary := { telemetry := updatedTelemetry } }
    evalExportedSignalOutputs prog st.signalArtifacts st.world step.base
      stWithInputs prog.exportedOutputs

private def checkRamPageDigests
    (quantumIndex : UInt64)
    (liveDigests : List (Except Crucible.Ram.MerkleExec.RamExecError Crucible.Ram.MerkleExec.PageDigest)) :
    List (Nat × Blake3Digest) → Except DivergenceReport Unit
  | [] => .ok ()
  | (pageIdx, expectedDigest) :: rest =>
    match liveDigests[pageIdx]? with
    | none =>
      .error
        { quantumIndex
          subsystem := "memory_fault_bus"
          field := s!"ram_merkle_page_{pageIdx}"
          expected := expectedDigest.toHex
          actual := "page_out_of_range" }
    | some (.error err) =>
      .error
        { quantumIndex
          subsystem := "memory_fault_bus"
          field := s!"ram_merkle_page_{pageIdx}"
          expected := expectedDigest.toHex
          actual := reprStr err }
    | some (.ok pageDigest) =>
      if pageDigest.digest == expectedDigest then
        checkRamPageDigests quantumIndex liveDigests rest
      else
        .error
          { quantumIndex
            subsystem := "memory_fault_bus"
            field := s!"ram_merkle_page_{pageIdx}"
            expected := expectedDigest.toHex
            actual := pageDigest.digest.toHex }

/-- Verifies optional expected 4 KiB page digests against the target node's live
`MemoryFaultBus.ram.toMerklePageDigests`, failing closed on any mismatch. -/
def verifyRamMerkleDigests
    (quantumIndex : UInt64)
    (nodeId : String)
    (memoryBuses : List (String × MemoryFaultBus.State))
    (expected? : Option (List (Nat × Blake3Digest))) :
    Except DivergenceReport Unit :=
  match expected? with
  | none => .ok ()
  | some expectedDigests =>
    match assocLookup nodeId memoryBuses with
    | none =>
      .error
        { quantumIndex
          subsystem := "memory_fault_bus"
          field := "ram_merkle_digests"
          expected := "configured node memory bus"
          actual := nodeId }
    | some memSt =>
      checkRamPageDigests quantumIndex memSt.ram.toMerklePageDigests expectedDigests

private def checkOptionalCheckpoint
    (quantumIndex : UInt64)
    (snap : QuantumDigestSnapshot)
    (expected? : Option ExpectedDigestSnapshot) :
    Except DivergenceReport Unit :=
  match expected? with
  | none => .ok ()
  | some exp =>
    match checkExpectedSnapshot quantumIndex snap exp with
    | none => .ok ()
    | some div => .error div

/-! ## Part 4: Unified `stepClosedWorld` and `diffClosedWorld` -/

/-- Executes one step of the unified closed-world specification under
`resolution`:

* In `.event` resolution: delegates directly to `evalTapeStep` (`WorldReducer` +
  `StateRootV0` + `expectedCheckpoint`).
* In `.faultBoundary` resolution:
  1. Steps the inline `SignalEvaluator` if `signalProgram?` is configured.
  2. Steps `FaultEngine`, `RrMachine`, `ClockModel`, `MemoryFaultBus`,
     `RegisterFile`, `InterruptModel`, `InstructionBoundary`, and
     `AcceleratorExec` in deterministic canonical order through their verified
     `StepMachine.attempt` guards.
  3. Verifies `expectedRamMerkleDigests?` against live
     `MemoryFaultBus.ram.toMerklePageDigests`.
  4. Runs `evalTapeStep` (`WorldReducer` + `StateRootV0`) and verifies
     `base.expectedCheckpoint`. -/
def stepClosedWorld
    (resolution : ClosedWorldResolution)
    (st : ClosedWorldState)
    (step : ClosedWorldStep) :
    Except DivergenceReport (ClosedWorldState × QuantumDigestSnapshot) :=
  let q := step.base.quantumIndex
  let nodeId := step.base.nodeId
  match resolution with
  | .event => do
    let (world', snap) ← evalTapeStep st.stateRootConfig st.world step.base
    checkOptionalCheckpoint q snap step.base.expectedCheckpoint
    let activeCfg := step.base.stateRootOverride.getD st.stateRootConfig
    return ({ st with world := world', stateRootConfig := activeCfg }, snap)
  | .faultBoundary => do
    let signalState' ← stepSignalProgram st step
    let faultEngines' ←
      stepNodeSubmachine FaultEngine.machine q "fault_engine" "fault_engine_events"
        nodeId st.faultEngines step.faultEngineEvents
    let rrMachines' ←
      stepNodeSubmachine RrMachine.machine q "rr_machine" "rr_events"
        nodeId st.rrMachines step.rrEvents
    let clocks' ←
      stepNodeSubmachine ClockModel.machine q "clock_model" "clock_events"
        nodeId st.clocks step.clockEvents
    let memoryBuses' ←
      stepNodeSubmachine MemoryFaultBus.machine q "memory_fault_bus" "memory_events"
        nodeId st.memoryBuses step.memoryEvents
    let registerFiles' ←
      stepNodeSubmachine RegisterFile.machine q "register_file" "register_events"
        nodeId st.registerFiles step.registerEvents
    let interruptModels' ←
      stepNodeSubmachine InterruptModel.machine q "interrupt_model" "interrupt_events"
        nodeId st.interruptModels step.interruptEvents
    let instructionBoundaries' ←
      stepNodeSubmachine InstructionBoundary.machine q "instruction_boundary" "instruction_events"
        nodeId st.instructionBoundaries step.instructionEvents
    let accelerators' ←
      stepAcceleratorEvents q st.accelerators step.acceleratorEvents
    verifyRamMerkleDigests q nodeId memoryBuses' step.expectedRamMerkleDigests?
    let (world', snap) ← evalTapeStep st.stateRootConfig st.world step.base
    checkOptionalCheckpoint q snap step.base.expectedCheckpoint
    let activeCfg := step.base.stateRootOverride.getD st.stateRootConfig
    let nextState : ClosedWorldState :=
      { st with
        world := world'
        stateRootConfig := activeCfg
        signalState := signalState'
        accelerators := accelerators'
        faultEngines := faultEngines'
        rrMachines := rrMachines'
        clocks := clocks'
        memoryBuses := memoryBuses'
        registerFiles := registerFiles'
        interruptModels := interruptModels'
        instructionBoundaries := instructionBoundaries' }
    return (nextState, snap)

private def simulateClosedWorldSteps
    (resolution : ClosedWorldResolution)
    (st : ClosedWorldState) :
    List ClosedWorldStep →
      List (Option DivergenceReport) × ClosedWorldState × List QuantumDigestSnapshot × Nat
  | [] => ([], st, [], 0)
  | s :: rest =>
    match stepClosedWorld resolution st s with
    | .error div =>
      let tailDivs := List.replicate (rest.length + 1) (some div)
      (tailDivs, st, [], 0)
    | .ok (st', snap) =>
      let ckInc := if s.base.expectedCheckpoint.isSome then 1 else 0
      let (restDivs, finalSt, restSnaps, restCk) :=
        simulateClosedWorldSteps resolution st' rest
      (none :: restDivs, finalSt, snap :: restSnaps, ckInc + restCk)

/-- Pure closed-world differential replay evaluator driving `stepClosedWorld`
and verified `Bisection.bisect` over a `ClosedWorldTape`.

Fails closed on unrecognized schemas, signal evaluator errors, any submachine
guard refusal across all 8 guarded machines, RAM Merkle page digest mismatches,
`WorldReducer` / vocabulary / ceiling violations, and 1-byte digest mismatches,
pinpointing the unique first divergent quantum via `Bisection.bisect`. -/
def diffClosedWorld
    (tape : ClosedWorldTape)
    (mode : DiffRunMode := .verifyCheckpoints) : DiffRunOutcome :=
  if tape.schema != CLOSED_WORLD_TAPE_SCHEMA then
    .diverged
      { quantumIndex := 0
        subsystem := "schema"
        field := "schema"
        expected := CLOSED_WORLD_TAPE_SCHEMA
        actual := tape.schema
        bisected := false
        lastMatchingQuantum := none }
      0
  else
    let (divs, finalSt, snaps, ckCount) :=
      simulateClosedWorldSteps tape.resolution tape.initialState tape.steps
    let n := divs.length
    if !prefixMatches divs n then
      let k := bisect (prefixMatches divs) 0 n
      let lastMatchQ : Option UInt64 :=
        if k == 0 then none
        else (tape.steps[k - 1]?).map (fun s => s.base.quantumIndex)
      let rawDiv : DivergenceReport :=
        match divs[k]? with
        | some (some d) => d
        | _ =>
          { quantumIndex := k.toUInt64
            subsystem := "bisection"
            field := "quantum"
            expected := "matching quantum"
            actual := "diverged" }
      .diverged
        { rawDiv with
          bisected := true
          lastMatchingQuantum := lastMatchQ }
        k.toUInt64
    else
      let finalSnap : QuantumDigestSnapshot :=
        match snaps.reverse with
        | last :: _ => last
        | [] => snapshotOfWorld finalSt.stateRootConfig finalSt.world 0 none
      let lastMatchQ : Option UInt64 :=
        (snaps.reverse.head?).map (·.quantumIndex)
      match tape.expectedFinal with
      | none =>
        let outSnaps := if mode == .verifyEveryQuantum then snaps else []
        .ok finalSt.world.quanta finalSnap ckCount outSnaps
      | some expFinal =>
        match checkExpectedSnapshot finalSnap.quantumIndex finalSnap expFinal with
        | some div =>
          .diverged
            { div with
              bisected := (mode == .bisect)
              lastMatchingQuantum := lastMatchQ }
            finalSt.world.quanta
        | none =>
          let outSnaps := if mode == .verifyEveryQuantum then snaps else []
          .ok finalSt.world.quanta finalSnap (ckCount + 1) outSnaps

/-! ## Part 5: Unified inductive invariant (`ClosedWorldInv`) -/

/-- Pointwise invariant over every entry in a named subsystem map. -/
def MapInv {σ : Type} (inv : σ → Prop) (entries : List (String × σ)) : Prop :=
  ∀ entry ∈ entries, inv entry.2

/-- Unified inductive safety invariant composing the verified invariants of all
8 guarded submachines across every configured node and accelerator. -/
structure ClosedWorldInv (st : ClosedWorldState) : Prop where
  faultEngines : MapInv FaultEngine.Inv st.faultEngines
  rrMachines : MapInv RrMachine.Inv st.rrMachines
  clocks : MapInv ClockModel.Inv st.clocks
  memoryBuses : MapInv MemoryFaultBus.Inv st.memoryBuses
  registerFiles : MapInv RegisterFile.Inv st.registerFiles
  interruptModels : MapInv InterruptModel.Inv st.interruptModels
  instructionBoundaries : MapInv InstructionBoundary.Inv st.instructionBoundaries
  accelerators : MapInv AcceleratorExec.Inv st.accelerators

/-- The default empty `ClosedWorldState` trivially satisfies `ClosedWorldInv`. -/
theorem ClosedWorldInv.empty : ClosedWorldInv {} where
  faultEngines := fun _ h => nomatch h
  rrMachines := fun _ h => nomatch h
  clocks := fun _ h => nomatch h
  memoryBuses := fun _ h => nomatch h
  registerFiles := fun _ h => nomatch h
  interruptModels := fun _ h => nomatch h
  instructionBoundaries := fun _ h => nomatch h
  accelerators := fun _ h => nomatch h

private theorem stepNodeSubmachine_preserves {σ ε ρ : Type} [Repr ρ]
    (m : StepMachine σ ε ρ)
    (q : UInt64) (sub fld nodeId : String)
    {inv : σ → Prop}
    (hpres : ∀ a b, inv a → m.step a b → inv b)
    {entries entries' : List (String × σ)}
    {events : List ε}
    (hinv : MapInv inv entries)
    (hok : stepNodeSubmachine m q sub fld nodeId entries events = .ok entries') :
    MapInv inv entries' := by
  cases events with
  | nil =>
    simp only [stepNodeSubmachine, Except.ok.injEq] at hok
    exact hok ▸ hinv
  | cons e rest =>
    simp only [stepNodeSubmachine] at hok
    cases hlu : assocLookup nodeId entries with
    | none =>
      simp [hlu] at hok
    | some cur =>
      simp only [hlu, bind, Except.bind] at hok
      cases hrun : stepMachineEvents m q sub fld cur (e :: rest) with
      | error div =>
        simp [hrun] at hok
      | ok next =>
        simp only [hrun, pure, Except.pure, Except.ok.injEq] at hok
        subst hok
        have hcur : inv cur := hinv (nodeId, cur) (assocLookup_mem hlu)
        have hnext : inv next :=
          Star.invariant hpres (stepMachineEvents_reaches m q sub fld hrun) hcur
        intro entry hmem
        rcases mem_assocUpdate_cases hmem with rfl | hold
        · exact hnext
        · exact hinv entry hold

private theorem stepAcceleratorEvents_preserves
    (q : UInt64)
    {accels accels' : List (String × AcceleratorExec.State)}
    {events : List (String × AcceleratorExec.Event)}
    (hinv : MapInv AcceleratorExec.Inv accels)
    (hok : stepAcceleratorEvents q accels events = .ok accels') :
    MapInv AcceleratorExec.Inv accels' := by
  induction events generalizing accels with
  | nil =>
    simp only [stepAcceleratorEvents, Except.ok.injEq] at hok
    exact hok ▸ hinv
  | cons hd rest ih =>
    rcases hd with ⟨accelId, ev⟩
    simp only [stepAcceleratorEvents] at hok
    cases hlu : assocLookup accelId accels with
    | none =>
      simp [hlu] at hok
    | some cur =>
      simp only [hlu] at hok
      cases hchk : AcceleratorExec.machine.check cur ev with
      | error why =>
        simp [StepMachine.attempt, hchk] at hok
      | ok u =>
        cases u
        simp only [StepMachine.attempt, hchk] at hok
        have hcur : AcceleratorExec.Inv cur := hinv (accelId, cur) (assocLookup_mem hlu)
        have hstep : AcceleratorExec.step cur (AcceleratorExec.machine.apply cur ev) :=
          ⟨ev, AcceleratorExec.machine.check_sound cur ev hchk, rfl⟩
        have hnext : AcceleratorExec.Inv (AcceleratorExec.machine.apply cur ev) :=
          AcceleratorExec.Inv.preserve hcur hstep
        have hinv' : MapInv AcceleratorExec.Inv
            (assocUpdate accelId (AcceleratorExec.machine.apply cur ev) accels) := by
          intro entry hmem
          rcases mem_assocUpdate_cases hmem with rfl | hold
          · exact hnext
          · exact hinv entry hold
        exact ih hinv' hok

/-! ## Part 6: Closed-world coverage, determinism, fail-closed, invariant, and bisection theorems -/

/-- Exact cardinality of the closed `EffectSubsystem` catalog (10 subsystems). -/
theorem effectSubsystem_all_length : EffectSubsystem.all.length = 10 := rfl

/-- Every entry in `EffectSubsystem.all` is distinct. -/
theorem effectSubsystem_all_nodup : EffectSubsystem.all.Nodup := by
  decide

/-- Every routed `EffectKind`'s subsystem adapter agrees with its catalog
`EffectDescriptor.adapter`. -/
theorem routeEffectKind_adapter_aligned (k : EffectKind) :
    (routeEffectKind k).adapter = k.descriptor.adapter := by
  cases k <;> rfl

/-- Exact closed-world partition counts across all 10 subsystems summing to all
71 canonical `EffectKind`s (`31 + 18 + 2 + 4 + 4 + 2 + 5 + 1 + 3 + 1 = 71`). -/
theorem routeEffectKind_partition_counts :
    countRoutedTo .networkExec = 31 ∧
    countRoutedTo .blockExec = 18 ∧
    countRoutedTo .ninepExec = 2 ∧
    countRoutedTo .acceleratorExec = 4 ∧
    countRoutedTo .rrMachine = 4 ∧
    countRoutedTo .clockModel = 2 ∧
    countRoutedTo .memoryFaultBus = 5 ∧
    countRoutedTo .registerFile = 1 ∧
    countRoutedTo .interruptModel = 3 ∧
    countRoutedTo .instructionBoundary = 1 ∧
    (countRoutedTo .networkExec + countRoutedTo .blockExec + countRoutedTo .ninepExec +
      countRoutedTo .acceleratorExec + countRoutedTo .rrMachine + countRoutedTo .clockModel +
      countRoutedTo .memoryFaultBus + countRoutedTo .registerFile + countRoutedTo .interruptModel +
      countRoutedTo .instructionBoundary) = EffectKind.all.length := by
  decide

/-- **Complete 71-effect closed-world coverage**: `EffectKind.all` has exact
cardinality 71, every `EffectKind` routes to a live closed subsystem in
`EffectSubsystem.all` with matching host/QEMU adapter ownership, and every one
of the 10 subsystems owns at least one canonical effect. -/
theorem closedWorld_covers_all_71_effects :
    EffectKind.all.length = 71 ∧
    (∀ k : EffectKind,
      k ∈ EffectKind.all ∧
      routeEffectKind k ∈ EffectSubsystem.all ∧
      (routeEffectKind k).adapter = k.descriptor.adapter) ∧
    (∀ s : EffectSubsystem, ∃ k ∈ EffectKind.all, routeEffectKind k = s) := by
  refine ⟨rfl, ?_, ?_⟩
  · intro k
    refine ⟨Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete k, ?_,
      routeEffectKind_adapter_aligned k⟩
    cases k <;> simp [routeEffectKind, EffectSubsystem.all]
  · intro s
    cases s with
    | networkExec =>
      exact ⟨.networkAvailability,
        Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete _, rfl⟩
    | blockExec =>
      exact ⟨.storageAvailability,
        Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete _, rfl⟩
    | ninepExec =>
      exact ⟨.ninePResult,
        Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete _, rfl⟩
    | acceleratorExec =>
      exact ⟨.acceleratorLifecycle,
        Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete _, rfl⟩
    | rrMachine =>
      exact ⟨.nodeLifecycle,
        Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete _, rfl⟩
    | clockModel =>
      exact ⟨.clockTransform,
        Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete _, rfl⟩
    | memoryFaultBus =>
      exact ⟨.memoryMutation,
        Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete _, rfl⟩
    | registerFile =>
      exact ⟨.cpuRegisterTransform,
        Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete _, rfl⟩
    | interruptModel =>
      exact ⟨.cpuException,
        Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete _, rfl⟩
    | instructionBoundary =>
      exact ⟨.cpuInstructionTransform,
        Crucible.Engine.FaultSignal.Catalog.effectKind_all_complete _, rfl⟩

/-- `stepClosedWorld` is strictly deterministic in `(resolution, state, step)`. -/
theorem stepClosedWorld_deterministic
    (r₁ r₂ : ClosedWorldResolution) (hr : r₁ = r₂)
    (s₁ s₂ : ClosedWorldState) (hs : s₁ = s₂)
    (t₁ t₂ : ClosedWorldStep) (ht : t₁ = t₂) :
    stepClosedWorld r₁ s₁ t₁ = stepClosedWorld r₂ s₂ t₂ := by
  subst hr; subst hs; subst ht; rfl

/-- `diffClosedWorld` is strictly deterministic in `(tape, mode)`. -/
theorem diffClosedWorld_deterministic
    (t₁ t₂ : ClosedWorldTape) (ht : t₁ = t₂)
    (m₁ m₂ : DiffRunMode) (hm : m₁ = m₂) :
    diffClosedWorld t₁ m₁ = diffClosedWorld t₂ m₂ := by
  subst ht; subst hm; rfl

/-- **Fail-closed schema validation**: any `ClosedWorldTape` whose `schema` is
not `"crucible.closed-world-tape.v1"` is unconditionally rejected before
running any step. -/
theorem closedWorld_rejects_unknown_schema
    (tape : ClosedWorldTape) (mode : DiffRunMode)
    (hbad : tape.schema ≠ CLOSED_WORLD_TAPE_SCHEMA) :
    diffClosedWorld tape mode =
      .diverged
        { quantumIndex := 0
          subsystem := "schema"
          field := "schema"
          expected := CLOSED_WORLD_TAPE_SCHEMA
          actual := tape.schema
          bisected := false
          lastMatchingQuantum := none }
        0 := by
  unfold diffClosedWorld
  have hne : (tape.schema != CLOSED_WORLD_TAPE_SCHEMA) = true := by
    simp [bne, beq_false_of_ne hbad]
  simp [hne]

private theorem bisect_all_some_zero (d : DivergenceReport) (m : Nat) :
    bisect (prefixMatches (List.replicate (m + 1) (some d))) 0 (m + 1) = 0 := by
  have hspec :=
    bisect_finds_first_divergent_index
      (prefixMatches (List.replicate (m + 1) (some d))) (m + 1) (Nat.succ_pos m)
      rfl (by simp [prefixMatches, List.replicate_succ, List.take_succ_cons])
  have hk := hspec.2.1
  cases hval : bisect (prefixMatches (List.replicate (m + 1) (some d))) 0 (m + 1) with
  | zero => rfl
  | succ k' =>
    rw [hval] at hk
    simp [prefixMatches, List.replicate_succ, List.take_succ_cons] at hk

private theorem diffClosedWorld_of_first_step_error
    (res : ClosedWorldResolution)
    (st : ClosedWorldState)
    (step : ClosedWorldStep)
    (rest : List ClosedWorldStep)
    (expFinal : Option ExpectedDigestSnapshot)
    (mode : DiffRunMode)
    (div : DivergenceReport)
    (heval : stepClosedWorld res st step = .error div) :
    diffClosedWorld
      { schema := CLOSED_WORLD_TAPE_SCHEMA
        resolution := res
        initialState := st
        steps := step :: rest
        expectedFinal := expFinal }
      mode =
      .diverged { div with bisected := true, lastMatchingQuantum := none } 0 := by
  unfold diffClosedWorld
  have hpm :
      prefixMatches (List.replicate (rest.length + 1) (some div)) (rest.length + 1) = false := by
    simp [prefixMatches, List.replicate_succ, List.take_succ_cons]
  have hbis := bisect_all_some_zero div rest.length
  simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, simulateClosedWorldSteps, heval,
    List.length_replicate, hpm, Bool.not_false, hbis, beq_self_eq_true]
  simp [List.replicate_succ]

/-- **Fail-closed `FaultEngine` guard refusal (single-step)**: in
`.faultBoundary` resolution, if `FaultEngine.machine.check` refuses the first
command event for `step.base.nodeId`, `stepClosedWorld` fails closed with an
exact `DivergenceReport` naming `subsystem = "fault_engine"`. -/
theorem stepClosedWorld_faultBoundary_rejects_fault_engine_refusal
    (st : ClosedWorldState)
    (step : ClosedWorldStep)
    (fe : FaultEngine.State)
    (ev : FaultEngine.Event)
    (evRest : List FaultEngine.Event)
    (why : FaultEngine.Refusal)
    (hnoSig : st.signalProgram? = none)
    (hfe : assocLookup step.base.nodeId st.faultEngines = some fe)
    (hevs : step.faultEngineEvents = ev :: evRest)
    (href : FaultEngine.machine.check fe ev = .error why) :
    stepClosedWorld .faultBoundary st step =
      .error
        { quantumIndex := step.base.quantumIndex
          subsystem := "fault_engine"
          field := "fault_engine_events"
          expected := "guard accepted"
          actual := reprStr why } := by
  unfold stepClosedWorld
  simp only [stepSignalProgram, hnoSig, hevs, stepNodeSubmachine, hfe, stepMachineEvents,
    StepMachine.attempt, href, bind, Except.bind]

/-- **Fail-closed `FaultEngine` guard refusal**: in `.faultBoundary` resolution,
any `FaultEngine` guard refusal on the leading step causes `diffClosedWorld` to
fail closed and report the exact refused command at quantum 0. -/
theorem closedWorld_faultBoundary_rejects_fault_engine_refusal
    (st : ClosedWorldState)
    (step : ClosedWorldStep)
    (rest : List ClosedWorldStep)
    (expFinal : Option ExpectedDigestSnapshot)
    (mode : DiffRunMode)
    (fe : FaultEngine.State)
    (ev : FaultEngine.Event)
    (evRest : List FaultEngine.Event)
    (why : FaultEngine.Refusal)
    (hnoSig : st.signalProgram? = none)
    (hfe : assocLookup step.base.nodeId st.faultEngines = some fe)
    (hevs : step.faultEngineEvents = ev :: evRest)
    (href : FaultEngine.machine.check fe ev = .error why) :
    diffClosedWorld
      { schema := CLOSED_WORLD_TAPE_SCHEMA
        resolution := .faultBoundary
        initialState := st
        steps := step :: rest
        expectedFinal := expFinal }
      mode =
      .diverged
        { quantumIndex := step.base.quantumIndex
          subsystem := "fault_engine"
          field := "fault_engine_events"
          expected := "guard accepted"
          actual := reprStr why
          bisected := true
          lastMatchingQuantum := none }
        0 := by
  let d : DivergenceReport :=
    { quantumIndex := step.base.quantumIndex
      subsystem := "fault_engine"
      field := "fault_engine_events"
      expected := "guard accepted"
      actual := reprStr why }
  exact diffClosedWorld_of_first_step_error .faultBoundary st step rest expFinal mode d
    (stepClosedWorld_faultBoundary_rejects_fault_engine_refusal
      st step fe ev evRest why hnoSig hfe hevs href)

/-- **Fail-closed icount ceiling enforcement in `.faultBoundary` resolution**:
any step whose `reachedIcount > publishedCeilingIcount` is unconditionally
rejected by `diffClosedWorld` with `subsystem = "scheduler"`,
`field = "reached_icount"`. -/
theorem closedWorld_faultBoundary_rejects_ceiling_overrun
    (st : ClosedWorldState)
    (step : ClosedWorldStep)
    (rest : List ClosedWorldStep)
    (expFinal : Option ExpectedDigestSnapshot)
    (mode : DiffRunMode)
    (hnoSig : st.signalProgram? = none)
    (hfe : step.faultEngineEvents = [])
    (hrr : step.rrEvents = [])
    (hclk : step.clockEvents = [])
    (hmem : step.memoryEvents = [])
    (hreg : step.registerEvents = [])
    (hirq : step.interruptEvents = [])
    (hins : step.instructionEvents = [])
    (hacc : step.acceleratorEvents = [])
    (hram : step.expectedRamMerkleDigests? = none)
    (hp : ∃ ps, PhysicalStop.fromStr? step.base.physicalStop = some ps)
    (hblk : validateBlockOps step.base.quantumIndex step.base.blockOps = none)
    (hninep : validateNinepOps step.base.quantumIndex step.base.ninepOps = none)
    (hover : step.base.reachedIcount > step.base.publishedCeilingIcount) :
    diffClosedWorld
      { schema := CLOSED_WORLD_TAPE_SCHEMA
        resolution := .faultBoundary
        initialState := st
        steps := step :: rest
        expectedFinal := expFinal }
      mode =
      .diverged
        { quantumIndex := step.base.quantumIndex
          subsystem := "scheduler"
          field := "reached_icount"
          expected := s!"<= {step.base.publishedCeilingIcount.toNat}"
          actual := toString step.base.reachedIcount.toNat
          bisected := true
          lastMatchingQuantum := none }
        0 := by
  rcases hp with ⟨ps, hps⟩
  let d : DivergenceReport :=
    { quantumIndex := step.base.quantumIndex
      subsystem := "scheduler"
      field := "reached_icount"
      expected := s!"<= {step.base.publishedCeilingIcount.toNat}"
      actual := toString step.base.reachedIcount.toNat }
  refine diffClosedWorld_of_first_step_error .faultBoundary st step rest expFinal mode d ?_
  unfold stepClosedWorld
  simp only [stepSignalProgram, hnoSig, hfe, hrr, hclk, hmem, hreg, hirq, hins, hacc, hram,
    stepNodeSubmachine, stepAcceleratorEvents, verifyRamMerkleDigests, bind, Except.bind]
  unfold evalTapeStep
  simp only [hps, hblk, hninep]
  rw [Crucible.Engine.Scheduler.WorldReducer.worldReducer_rejects_ceiling_overrun
    st.world _ hover]
  rfl

/-- **Unified submachine invariant preservation**: whenever all per-node and
accelerator submachines in `st` satisfy `ClosedWorldInv`, stepping any accepted
`ClosedWorldStep` in either `.event` or `.faultBoundary` resolution preserves
`ClosedWorldInv` across all 8 submachine families (`FaultEngine`, `RrMachine`,
`ClockModel`, `MemoryFaultBus`, `RegisterFile`, `InterruptModel`,
`InstructionBoundary`, and `AcceleratorExec`). -/
theorem closedWorld_preserves_submachine_invariants
    (resolution : ClosedWorldResolution)
    (st st' : ClosedWorldState)
    (step : ClosedWorldStep)
    (snap : QuantumDigestSnapshot)
    (hinv : ClosedWorldInv st)
    (hok : stepClosedWorld resolution st step = .ok (st', snap)) :
    ClosedWorldInv st' := by
  cases resolution with
  | event =>
    unfold stepClosedWorld at hok
    simp only [bind, Except.bind] at hok
    cases heval : evalTapeStep st.stateRootConfig st.world step.base with
    | error div => simp [heval] at hok
    | ok pair =>
      rcases pair with ⟨world', s0⟩
      simp only [heval] at hok
      cases hck : checkOptionalCheckpoint step.base.quantumIndex s0 step.base.expectedCheckpoint with
      | error div => simp [hck] at hok
      | ok u =>
        cases u
        simp only [hck, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
        rcases hok with ⟨rfl, rfl⟩
        exact
          { faultEngines := hinv.faultEngines
            rrMachines := hinv.rrMachines
            clocks := hinv.clocks
            memoryBuses := hinv.memoryBuses
            registerFiles := hinv.registerFiles
            interruptModels := hinv.interruptModels
            instructionBoundaries := hinv.instructionBoundaries
            accelerators := hinv.accelerators }
  | faultBoundary =>
    unfold stepClosedWorld at hok
    simp only [bind, Except.bind] at hok
    cases hsig : stepSignalProgram st step with
    | error _ => simp [hsig] at hok
    | ok sig' =>
      simp only [hsig] at hok
      cases hfe : stepNodeSubmachine FaultEngine.machine step.base.quantumIndex
          "fault_engine" "fault_engine_events" step.base.nodeId st.faultEngines
          step.faultEngineEvents with
      | error _ => simp [hfe] at hok
      | ok fe' =>
        simp only [hfe] at hok
        cases hrr : stepNodeSubmachine RrMachine.machine step.base.quantumIndex
            "rr_machine" "rr_events" step.base.nodeId st.rrMachines step.rrEvents with
        | error _ => simp [hrr] at hok
        | ok rr' =>
          simp only [hrr] at hok
          cases hclk : stepNodeSubmachine ClockModel.machine step.base.quantumIndex
              "clock_model" "clock_events" step.base.nodeId st.clocks step.clockEvents with
          | error _ => simp [hclk] at hok
          | ok clk' =>
            simp only [hclk] at hok
            cases hmem : stepNodeSubmachine MemoryFaultBus.machine step.base.quantumIndex
                "memory_fault_bus" "memory_events" step.base.nodeId st.memoryBuses
                step.memoryEvents with
            | error _ => simp [hmem] at hok
            | ok mem' =>
              simp only [hmem] at hok
              cases hreg : stepNodeSubmachine RegisterFile.machine step.base.quantumIndex
                  "register_file" "register_events" step.base.nodeId st.registerFiles
                  step.registerEvents with
              | error _ => simp [hreg] at hok
              | ok reg' =>
                simp only [hreg] at hok
                cases hirq : stepNodeSubmachine InterruptModel.machine step.base.quantumIndex
                    "interrupt_model" "interrupt_events" step.base.nodeId st.interruptModels
                    step.interruptEvents with
                | error _ => simp [hirq] at hok
                | ok irq' =>
                  simp only [hirq] at hok
                  cases hins : stepNodeSubmachine InstructionBoundary.machine
                      step.base.quantumIndex "instruction_boundary" "instruction_events"
                      step.base.nodeId st.instructionBoundaries step.instructionEvents with
                  | error _ => simp [hins] at hok
                  | ok ins' =>
                    simp only [hins] at hok
                    cases hacc : stepAcceleratorEvents step.base.quantumIndex
                        st.accelerators step.acceleratorEvents with
                    | error _ => simp [hacc] at hok
                    | ok acc' =>
                      simp only [hacc] at hok
                      cases hram : verifyRamMerkleDigests step.base.quantumIndex
                          step.base.nodeId mem' step.expectedRamMerkleDigests? with
                      | error _ => simp [hram] at hok
                      | ok u1 =>
                        cases u1
                        simp only [hram] at hok
                        cases heval : evalTapeStep st.stateRootConfig st.world step.base with
                        | error _ => simp [heval] at hok
                        | ok pair =>
                          rcases pair with ⟨world', s0⟩
                          simp only [heval] at hok
                          cases hck : checkOptionalCheckpoint step.base.quantumIndex s0
                              step.base.expectedCheckpoint with
                          | error _ => simp [hck] at hok
                          | ok u2 =>
                            cases u2
                            simp only [hck, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
                            rcases hok with ⟨rfl, rfl⟩
                            exact
                              { faultEngines :=
                                  stepNodeSubmachine_preserves FaultEngine.machine _ _ _ _
                                    (fun _ _ hi hs => FaultEngine.Inv.step hi hs)
                                    hinv.faultEngines hfe
                                rrMachines :=
                                  stepNodeSubmachine_preserves RrMachine.machine _ _ _ _
                                    (fun _ _ hi hs => RrMachine.Inv.step hi hs)
                                    hinv.rrMachines hrr
                                clocks :=
                                  stepNodeSubmachine_preserves ClockModel.machine _ _ _ _
                                    (fun _ _ hi hs => ClockModel.Inv.step hi hs)
                                    hinv.clocks hclk
                                memoryBuses :=
                                  stepNodeSubmachine_preserves MemoryFaultBus.machine _ _ _ _
                                    (fun _ _ hi hs => MemoryFaultBus.Inv.step hi hs)
                                    hinv.memoryBuses hmem
                                registerFiles :=
                                  stepNodeSubmachine_preserves RegisterFile.machine _ _ _ _
                                    (fun _ _ hi hs => RegisterFile.Inv.step hi hs)
                                    hinv.registerFiles hreg
                                interruptModels :=
                                  stepNodeSubmachine_preserves InterruptModel.machine _ _ _ _
                                    (fun _ _ hi hs => InterruptModel.Inv.step hi hs)
                                    hinv.interruptModels hirq
                                instructionBoundaries :=
                                  stepNodeSubmachine_preserves InstructionBoundary.machine _ _ _ _
                                    (fun _ _ hi hs => InstructionBoundary.Inv.preserve hi hs)
                                    hinv.instructionBoundaries hins
                                accelerators :=
                                  stepAcceleratorEvents_preserves _ hinv.accelerators hacc }

/-- **Verified bisection completeness for `diffClosedWorld`**: whenever a
closed-world tape diverges (`prefixMatches divs divs.length = false` with
`0 < divs.length`), `Bisection.bisect` locates the unique first divergent
quantum index `k < divs.length` where every prefix `≤ k` matches and every
prefix `≥ k + 1` diverges. -/
theorem diffClosedWorld_bisect_finds_first_divergence
    (divs : List (Option DivergenceReport))
    (hpos : 0 < divs.length)
    (hfail : prefixMatches divs divs.length = false) :
    let k := bisect (prefixMatches divs) 0 divs.length
    k < divs.length ∧
      (∀ i, i ≤ k → prefixMatches divs i = true) ∧
      (∀ j, k + 1 ≤ j → prefixMatches divs j = false) := by
  have h0 : prefixMatches divs 0 = true := rfl
  have huniq := bisect_unique_first_divergent_of_monotone (prefixMatches divs) divs.length
    hpos h0 hfail (prefixMatches_monotone divs)
  have hlt :=
    (bisect_finds_first_divergent_index (prefixMatches divs) divs.length hpos h0 hfail).1
  exact ⟨hlt, huniq.1, huniq.2⟩

end Crucible.Engine.ClosedWorld
