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
open Crucible.Codec.Jcs (u64BE)
open Crucible.Crypto.Blake3 (Blake3Digest bytesToHex hash hash_size)
open Crucible.Engine.FaultSignal.Values (SignalValue SignalCoordinate SignalDomain SignalEvalError)
open Crucible.Engine.FaultSignal.SourcesAndPure
  (SignalArtifactBundle SignalEvaluationRequest SignalChoiceContext TelemetryKey)
open Crucible.Engine.FaultSignal.Stateful (SignalProgram SignalEvaluatorState)
open Crucible.Engine.FaultSignal.Catalog (EffectKind FaultAdapter)
open Crucible.Engine.Scheduler.WorldReducer (WorldState)
open Crucible.Engine.StateRootV0
  (StateRootWorldConfig GuestStepRecord GuestTape ExpectedDigestSnapshot
   QuantumDigestSnapshot DivergenceReport DiffRunMode DiffRunOutcome
   PhysicalStop GUEST_TAPE_SCHEMA updateLenPrefixed
   evalTapeStep snapshotOfWorld checkExpectedSnapshot
   validateBlockOps validateNinepOps prefixMatches prefixMatches_monotone)
open Crucible.Engine.TemporalGraph.Bisection
  (bisect bisect_finds_first_divergent_index bisect_unique_first_divergent_of_monotone)
open Crucible.Engine.Trigger.ConditionsExec (sortUniqueBy)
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
  /-- Evaluated exported `SignalValue` outputs retained from the most recent quantum. -/
  lastSignalOutputs : List (String × SignalValue) := []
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
failing closed with a structured `DivergenceReport` (including optional
sub-quantum `(commandSequence, icount, phase)` coordinates) on the first guard
refusal. -/
def stepMachineEvents {σ ε ρ : Type} [Repr ρ]
    (m : StepMachine σ ε ρ)
    (quantumIndex : UInt64)
    (subsystem field : String)
    (s : σ)
    (events : List ε)
    (extractCoords : σ → ε → Option UInt64 × Option UInt64 × Option String :=
      fun _ _ => (none, none, none)) : Except DivergenceReport σ :=
  match events with
  | [] => .ok s
  | e :: rest =>
    match m.attempt s e with
    | (none, s') => stepMachineEvents m quantumIndex subsystem field s' rest extractCoords
    | (some why, _) =>
      let (cmdSeq?, ic?, ph?) := extractCoords s e
      .error
        { quantumIndex
          subsystem
          field
          expected := "guard accepted"
          actual := reprStr why
          commandSequence := cmdSeq?
          icount := ic?
          phase := ph? }

/-- Every successful `stepMachineEvents` run corresponds to a valid `Star m.step`
trace of the underlying guarded machine. -/
theorem stepMachineEvents_reaches {σ ε ρ : Type} [Repr ρ]
    (m : StepMachine σ ε ρ) (q : UInt64) (sub fld : String)
    {s t : σ} {events : List ε}
    {extractCoords : σ → ε → Option UInt64 × Option UInt64 × Option String}
    (hok : stepMachineEvents m q sub fld s events extractCoords = .ok t) :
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
    (entries : List (String × σ))
    (events : List ε)
    (extractCoords : σ → ε → Option UInt64 × Option UInt64 × Option String :=
      fun _ _ => (none, none, none)) :
    Except DivergenceReport (List (String × σ)) :=
  match events with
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
      let next ← stepMachineEvents m quantumIndex subsystem field cur (e :: rest) extractCoords
      return assocUpdate nodeId next entries

/-- Extracts sub-quantum `(commandSequence, icount, phase)` coordinates from a
`FaultEngine.Event` for precise divergence localization. -/
def faultEngineEventCoords (s : FaultEngine.State) :
    FaultEngine.Event → Option UInt64 × Option UInt64 × Option String
  | .receive seq _ phase _ target _ _ _ _ => (some seq.toUInt64, some target.toUInt64, some s!"phase_{phase}")
  | .validate seq => (some seq.toUInt64, some s.currentIcount.toUInt64, some "validate")
  | .arm seq => (some seq.toUInt64, some s.currentIcount.toUInt64, some "arm")
  | .reach seq atIcount => (some seq.toUInt64, some atIcount.toUInt64, some "reach")
  | .beginApply seq => (some seq.toUInt64, some s.currentIcount.toUInt64, some "begin_apply")
  | .finishApply seq appliedIcount _ _ _ => (some seq.toUInt64, some appliedIcount.toUInt64, some "finish_apply")
  | .finishPrepare seq => (some seq.toUInt64, some s.currentIcount.toUInt64, some "finish_prepare")
  | .refuse seq _ => (some seq.toUInt64, some s.currentIcount.toUInt64, some "refuse")
  | .cancel seq => (some seq.toUInt64, some s.currentIcount.toUInt64, some "cancel")
  | .acknowledge seq => (some seq.toUInt64, some s.currentIcount.toUInt64, some "acknowledge")
  | .commitBoundaryBatch seqs =>
    (seqs.head?.map Nat.toUInt64, some s.currentIcount.toUInt64, some "commit_boundary_batch")
  | .recordFatal _ => (none, some s.currentIcount.toUInt64, some "record_fatal")
  | .captureSnapshot => (none, some s.currentIcount.toUInt64, some "capture_snapshot")
  | .restoreFromLedger => (none, some s.currentIcount.toUInt64, some "restore_from_ledger")

private def rrEventCoords (s : RrMachine.State) :
    RrMachine.Event → Option UInt64 × Option UInt64 × Option String
  | .retire _ => (none, some s.rawRetired.toUInt64, some "retire")
  | .rrSwitch _ => (none, some s.rawRetired.toUInt64, some "rr_switch")
  | .advanceIdle _ => (none, some s.rawRetired.toUInt64, some "advance_idle")
  | .publishPreemption _ _ _ _ => (some (s.mailbox.publishedSeq + 1).toUInt64, some s.rawRetired.toUInt64, some "publish_preemption")
  | .consumePreemption seq => (some seq.toUInt64, some s.rawRetired.toUInt64, some "consume_preemption")
  | .sendIpi _ _ _ => (none, some s.rawRetired.toUInt64, some "send_ipi")
  | .deliverDueIpis => (none, some s.rawRetired.toUInt64, some "deliver_due_ipis")
  | .configureCpuService _ => (none, some s.rawRetired.toUInt64, some "configure_cpu_service")
  | .setVcpuState _ _ => (none, some s.rawRetired.toUInt64, some "set_vcpu_state")
  | .triggerHang _ _ => (none, some s.rawRetired.toUInt64, some "trigger_hang")
  | .recoverHang => (none, some s.rawRetired.toUInt64, some "recover_hang")
  | .applyLifecycle _ _ _ => (none, some s.rawRetired.toUInt64, some "apply_lifecycle")

private def clockEventCoords (s : ClockModel.State) :
    ClockModel.Event → Option UInt64 × Option UInt64 × Option String
  | .advanceBase _ => (none, some s.baseLogicalTicks.toUInt64, some "advance_base")
  | .setTransform _ _ _ => (none, some s.baseLogicalTicks.toUInt64, some "set_transform")
  | .readClock => (none, some s.baseLogicalTicks.toUInt64, some "read_clock")
  | .transitionSource _ _ => (none, some s.baseLogicalTicks.toUInt64, some "transition_source")
  | .armTimer _ _ => (none, some s.baseLogicalTicks.toUInt64, some "arm_timer")
  | .checkOverdueTimer => (none, some s.baseLogicalTicks.toUInt64, some "check_overdue_timer")

private def memoryEventCoords (ic : UInt64) (_ : MemoryFaultBus.State) :
    MemoryFaultBus.Event → Option UInt64 × Option UInt64 × Option String
  | .commitBatch _ => (none, some ic, some "commit_batch")
  | .installAccessRule _ => (none, some ic, some "install_access_rule")
  | .installRegionRule _ => (none, some ic, some "install_region_rule")
  | .configureService _ => (none, some ic, some "configure_service")
  | .recordEcc _ => (none, some ic, some "record_ecc")
  | .memoryAccess _ _ _ _ => (none, some ic, some "memory_access")
  | .advanceTime _ => (none, some ic, some "advance_time")
  | .syncMerkle => (none, some ic, some "sync_merkle")

private def registerEventCoords (ic : UInt64) (_ : RegisterFile.State) :
    RegisterFile.Event → Option UInt64 × Option UInt64 × Option String
  | .registerDescriptor _ => (none, some ic, some "register_descriptor")
  | .applyTransform _ _ phase _ _ _ _ _ _ => (none, some ic, some s!"phase_{phase}")
  | .reapplyStuckRules _ => (none, some ic, some "reapply_stuck_rules")
  | .verifyEvidence ev => (none, some ev.observedIcount, some s!"phase_{ev.modelPhase.toNat}")

private def interruptEventCoords (ic : UInt64) (_ : InterruptModel.State) :
    InterruptModel.Event → Option UInt64 × Option UInt64 × Option String
  | .registerLine _ _ _ _ _ _ _ => (none, some ic, some "register_line")
  | .raiseIrq _ => (none, some ic, some "raise_irq")
  | .applyDisposition _ _ => (none, some ic, some "apply_disposition")
  | .routeIrq _ _ => (none, some ic, some "route_irq")
  | .deliverIrq _ => (none, some ic, some "deliver_irq")
  | .armStorm _ => (none, some ic, some "arm_storm")
  | .stepStorm => (none, some ic, some "step_storm")
  | .injectException _ ev => (none, some ev.deliveredIcount, some s!"phase_{ev.modelPhase.toNat}")

private def instructionEventCoords (s : InstructionBoundary.State) :
    InstructionBoundary.Event → Option UInt64 × Option UInt64 × Option String
  | .armRule _ => (none, some s.currentIcount.toUInt64, some "arm_rule")
  | .disarmRule _ => (none, some s.currentIcount.toUInt64, some "disarm_rule")
  | .translateTb _ _ _ => (none, some s.currentIcount.toUInt64, some "translate_tb")
  | .executeStep _ _ _ => (none, some s.currentIcount.toUInt64, some "execute_step")
  | .recordEvidence ev => (none, some ev.header.observedIcount, some "record_evidence")

private def acceleratorEventCoords (fallbackIc : UInt64) :
    AcceleratorExec.Event → Option UInt64 × Option UInt64 × Option String
  | .submitJob e => (some e.sequence, some e.submitIcount, some "submit_job")
  | .completeNextJob ic => (none, some ic, some "complete_next_job")
  | .cancelJob e _ => (some e.sequence, some e.submitIcount, some "cancel_job")
  | .applyLifecycle _ => (none, some fallbackIc, some "apply_lifecycle")
  | .armResultTransform _ => (none, some fallbackIc, some "arm_result_transform")
  | .applyMemoryEvent _ => (none, some fallbackIc, some "apply_memory_event")
  | .configureService _ => (none, some fallbackIc, some "configure_service")

/-- Steps a list of `(acceleratorId, AcceleratorExec.Event)` transitions in
canonical order via `AcceleratorExec.machine.attempt`, failing closed on an
unknown accelerator ID or any guard refusal. -/
def stepAcceleratorEvents
    (quantumIndex : UInt64)
    (accels : List (String × AcceleratorExec.State))
    (events : List (String × AcceleratorExec.Event))
    (fallbackIcount : UInt64 := 0) :
      Except DivergenceReport (List (String × AcceleratorExec.State)) :=
  match events with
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
        stepAcceleratorEvents quantumIndex (assocUpdate accelId next accels) rest fallbackIcount
      | (some why, _) =>
        let (cmdSeq?, ic?, ph?) := acceleratorEventCoords fallbackIcount ev
        .error
          { quantumIndex
            subsystem := "accelerator"
            field := "accelerator_events"
            expected := "guard accepted"
            actual := reprStr why
            commandSequence := cmdSeq?
            icount := ic?
            phase := ph? }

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

/-- Canonical deterministic string encoding of any `SignalValue`. -/
def canonicalSignalValueStr : SignalValue → String
  | .bool b => s!"bool({b})"
  | .i64 v => s!"i64({v})"
  | .u64 v => s!"u64({v})"
  | .ratio r => s!"ratio({r.numerator}/{r.denominator})"
  | .durationNanos v => s!"duration_ns({v})"
  | .ratePerSecond v => s!"rate_per_sec({v})"
  | .probabilityMillionths v => s!"prob_ppm({v})"
  | .enum schema variant => s!"enum({schema}:{variant})"
  | .event schema payload => s!"event({schema}:{bytesToHex payload})"
  | .vector2 x y => s!"vec2({canonicalSignalValueStr x},{canonicalSignalValueStr y})"
  | .vector3 x y z =>
    s!"vec3({canonicalSignalValueStr x},{canonicalSignalValueStr y},{canonicalSignalValueStr z})"
  | .bytes bs => s!"bytes({bytesToHex bs})"

/-- Domain separator for `closedWorldSubmachineDigest` (`37` bytes). -/
def CLOSED_WORLD_SUBMACHINE_DIGEST_DOMAIN : ByteArray :=
  "crucible.closed-world-submachines.v1".toUTF8.push 0

private def feStateTag : FaultEngine.CommandState → UInt8
  | .received => 1
  | .validated => 2
  | .armed => 3
  | .reached => 4
  | .applying => 5
  | .applied => 6
  | .acknowledged => 7
  | .canceled => 8
  | .notApplicable => 9
  | .pastBoundary => 10
  | .rejected => 11

private def encodeFaultEngineSummary (fe : FaultEngine.State) : ByteArray :=
  let head :=
    u64BE fe.currentIcount.toUInt64
      ++ u64BE fe.publishedCeiling.toUInt64
      ++ ByteArray.mk #[if fe.fatal then 1 else 0]
      ++ u64BE fe.snapshotsTaken.toUInt64
      ++ u64BE fe.committedLedger.length.toUInt64
      ++ u64BE fe.ruleIndex.length.toUInt64
      ++ u64BE fe.lastBoundaryOrder.length.toUInt64
  let withOrder := fe.lastBoundaryOrder.foldl (fun acc seq => acc ++ u64BE seq.toUInt64) head
  let withCmdCount := withOrder ++ u64BE fe.commands.length.toUInt64
  fe.commands.foldl (fun acc c =>
    acc
      ++ u64BE c.sequence.toUInt64
      ++ ByteArray.mk #[feStateTag c.state]
      ++ u64BE c.phase.toUInt64
      ++ u64BE c.targetIcount.toUInt64
      ++ u64BE c.ceilingIcount.toUInt64
      ++ u64BE c.appliedIcount.toUInt64) withCmdCount

private def encodeRrMachineSummary (rr : RrMachine.State) : ByteArray :=
  u64BE rr.vcpuCount.toUInt64
    ++ u64BE rr.rrCurrentVcpu.toUInt64
    ++ u64BE rr.rrCursorPosition.toUInt64
    ++ u64BE rr.rrSwitchQuantum.toUInt64
    ++ u64BE rr.rawRetired.toUInt64
    ++ u64BE rr.idleBias.toUInt64
    ++ u64BE rr.mailbox.publishedSeq.toUInt64
    ++ u64BE rr.mailbox.consumedSeq.toUInt64
    ++ u64BE rr.mailbox.atTick.toUInt64
    ++ ByteArray.mk #[if rr.hangActive then 1 else 0]
    ++ u64BE rr.pendingIpis.length.toUInt64

private def encodeClockSummary (clk : ClockModel.State) : ByteArray :=
  u64BE clk.sourceKind.wireCode.toUInt64
    ++ u64BE clk.baseLogicalTicks.toUInt64
    ++ u64BE clk.lastObservedNanos.toUInt64
    ++ u64BE clk.sampleCount.toUInt64
    ++ u64BE clk.timersFired.toUInt64
    ++ ByteArray.mk #[if clk.faultedOnBackward then 1 else 0]

private def encodeMemoryBusSummary (mem : MemoryFaultBus.State) : ByteArray :=
  let digests := mem.ram.toMerklePageDigests
  let head :=
    u64BE mem.ram.totalPages.toUInt64
      ++ u64BE mem.committedBatches.toUInt64
      ++ u64BE mem.rowhammerFlips.toUInt64
      ++ u64BE mem.merkleEpoch.toUInt64
      ++ ByteArray.mk #[if mem.merkleSynced then 1 else 0]
      ++ u64BE mem.eccLog.length.toUInt64
      ++ u64BE digests.length.toUInt64
  digests.foldl (fun acc dRes =>
    match dRes with
    | .ok pd => acc ++ ByteArray.mk #[1] ++ pd.digest.bytes
    | .error _ => acc ++ ByteArray.mk #[0]) head

private def encodeRegisterFileSummary (rf : RegisterFile.State) : ByteArray :=
  let head :=
    u64BE rf.regFile.archFile.architecture.toU16.toUInt64
      ++ u64BE rf.regFile.archFile.descriptors.length.toUInt64
      ++ u64BE rf.verifiedCount.toUInt64
      ++ u64BE rf.regFile.stuckRules.length.toUInt64
      ++ u64BE rf.regFile.values.length.toUInt64
  rf.regFile.values.foldl (fun acc slot =>
    acc ++ u64BE slot.vcpu.toUInt64 ++ u64BE slot.regId.toUInt64 ++ updateLenPrefixed slot.bytes) head

private def encodeInterruptSummary (irq : InterruptModel.State) : ByteArray :=
  u64BE irq.raisedCount.toUInt64
    ++ u64BE irq.routedCount.toUInt64
    ++ u64BE irq.deliveredCount.toUInt64
    ++ u64BE irq.droppedCount.toUInt64
    ++ u64BE irq.rependedLevelCount.toUInt64
    ++ u64BE irq.stormEmitted.toUInt64
    ++ u64BE irq.exceptionsInjected.toUInt64
    ++ u64BE irq.lines.length.toUInt64

private def encodeInstructionSummary (ins : InstructionBoundary.State) : ByteArray :=
  u64BE ins.currentPc
    ++ u64BE ins.currentIcount.toUInt64
    ++ u64BE ins.armedRules.length.toUInt64
    ++ u64BE ins.skipsApplied.toUInt64
    ++ u64BE ins.replaysApplied.toUInt64
    ++ u64BE ins.resultCorruptsApplied.toUInt64
    ++ u64BE ins.missedTransforms.toUInt64
    ++ u64BE ins.evidenceLog.length.toUInt64

private def encodeAcceleratorSummary (acc : AcceleratorExec.State) : ByteArray :=
  let head :=
    ByteArray.mk #[if acc.devicePresent then 1 else 0]
      ++ u64BE acc.servicer.pending.length.toUInt64
      ++ u64BE acc.servicer.completedCount.toUInt64
      ++ u64BE acc.servicer.cancelledCount.toUInt64
      ++ u64BE acc.resultTransforms.length.toUInt64
      ++ u64BE acc.memoryEvents.length.toUInt64
      ++ u64BE acc.lifecycleTransitions.toUInt64
      ++ u64BE acc.exclusivityViolations.toUInt64
      ++ u64BE acc.servicer.completions.length.toUInt64
  acc.servicer.completions.foldl (fun b entry =>
    b ++ (AcceleratorExec.durableEntryDigest entry).bytes) head

private def encodeSortedMap {β : Type} (enc : β → ByteArray) (entries : List (String × β)) :
    ByteArray :=
  let sorted := sortUniqueBy (fun (kv : String × β) => kv.1) entries
  sorted.foldl (fun acc (k, v) =>
    acc ++ updateLenPrefixed k.toUTF8 ++ updateLenPrefixed (enc v))
    (u64BE sorted.length.toUInt64)

private def encodeSignalOutputs (outs : List (String × SignalValue)) : ByteArray :=
  let sorted := sortUniqueBy (fun (kv : String × SignalValue) => kv.1) outs
  sorted.foldl (fun acc (k, v) =>
    acc ++ updateLenPrefixed k.toUTF8 ++ updateLenPrefixed (canonicalSignalValueStr v).toUTF8)
    (u64BE sorted.length.toUInt64)

/-- Computes the canonical 32-byte BLAKE3 submachine state digest covering
`FaultEngine`, `RrMachine`, `ClockModel`, `MemoryFaultBus` (including every
live 4 KiB RAM Merkle page digest), `RegisterFile`, `InterruptModel`,
`InstructionBoundary`, `AcceleratorExec`, and `lastSignalOutputs`. -/
def closedWorldSubmachineDigest (st : ClosedWorldState) : Blake3Digest :=
  hash (
    CLOSED_WORLD_SUBMACHINE_DIGEST_DOMAIN
      ++ encodeSortedMap encodeFaultEngineSummary st.faultEngines
      ++ encodeSortedMap encodeRrMachineSummary st.rrMachines
      ++ encodeSortedMap encodeClockSummary st.clocks
      ++ encodeSortedMap encodeMemoryBusSummary st.memoryBuses
      ++ encodeSortedMap encodeRegisterFileSummary st.registerFiles
      ++ encodeSortedMap encodeInterruptSummary st.interruptModels
      ++ encodeSortedMap encodeInstructionSummary st.instructionBoundaries
      ++ encodeSortedMap encodeAcceleratorSummary st.accelerators
      ++ encodeSignalOutputs st.lastSignalOutputs
  )

private def evalExportedSignalOutputs
    (prog : SignalProgram)
    (artifacts : SignalArtifactBundle)
    (w : WorldState)
    (step : GuestStepRecord)
    (st : SignalEvaluatorState)
    (accRev : List (String × SignalValue)) :
    List String → Except DivergenceReport (SignalEvaluatorState × List (String × SignalValue))
  | [] => .ok (st, accRev.reverse)
  | outId :: rest =>
    let req : SignalEvaluationRequest :=
      { output := outId
        coordinate := coordinateForSignalOutput prog outId w step
        sameCoordinateSequence := step.quantumIndex.toNat
        choice :=
          { scenarioSeed := w.rng.worldKey.bytes
            consumer := step.nodeId } }
    match SignalEvaluatorState.evaluate prog artifacts st req with
    | .ok (.value v, nextSt) =>
      evalExportedSignalOutputs prog artifacts w step nextSt ((outId, v) :: accRev) rest
    | .ok (.inactive, nextSt) =>
      evalExportedSignalOutputs prog artifacts w step nextSt accRev rest
    | .error err =>
      .error
        { quantumIndex := step.quantumIndex
          subsystem := "signal_evaluator"
          field := outId
          expected := "valid signal evaluation"
          actual := err.code
          icount := some step.reachedIcount
          phase := some "signal_eval" }

/-- Steps the inline exact-rational `SignalEvaluator` when `st.signalProgram?`
is configured, injecting `step.signalInputs` into delayed boundary telemetry,
evaluating every exported output fail-closed, and retaining the evaluated
`(outputId, SignalValue)` pairs. -/
def stepSignalProgram
    (st : ClosedWorldState)
    (step : ClosedWorldStep) :
    Except DivergenceReport (SignalEvaluatorState × List (String × SignalValue)) :=
  match st.signalProgram? with
  | none => .ok (st.signalState, [])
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
      stWithInputs [] prog.exportedOutputs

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

/-- Attaches the canonical `closedWorldSubmachineDigest` and retained
`lastSignalOutputs` onto a `QuantumDigestSnapshot`. -/
def enrichClosedWorldSnapshot (st : ClosedWorldState) (snap : QuantumDigestSnapshot) :
    QuantumDigestSnapshot :=
  { snap with
    submachineDigestHex := some (closedWorldSubmachineDigest st).toHex
    signalOutputs := some (st.lastSignalOutputs.map fun (k, v) => (k, canonicalSignalValueStr v)) }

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
  let ic := step.base.reachedIcount
  match resolution with
  | .event => do
    let (world', snap0) ← evalTapeStep st.stateRootConfig st.world step.base
    let activeCfg := step.base.stateRootOverride.getD st.stateRootConfig
    let nextState : ClosedWorldState :=
      { st with world := world', stateRootConfig := activeCfg }
    let snap := enrichClosedWorldSnapshot nextState snap0
    checkOptionalCheckpoint q snap step.base.expectedCheckpoint
    return (nextState, snap)
  | .faultBoundary => do
    let (signalState', signalOutputs') ← stepSignalProgram st step
    let faultEngines' ←
      stepNodeSubmachine FaultEngine.machine q "fault_engine" "fault_engine_events"
        nodeId st.faultEngines step.faultEngineEvents faultEngineEventCoords
    let rrMachines' ←
      stepNodeSubmachine RrMachine.machine q "rr_machine" "rr_events"
        nodeId st.rrMachines step.rrEvents rrEventCoords
    let clocks' ←
      stepNodeSubmachine ClockModel.machine q "clock_model" "clock_events"
        nodeId st.clocks step.clockEvents clockEventCoords
    let memoryBuses' ←
      stepNodeSubmachine MemoryFaultBus.machine q "memory_fault_bus" "memory_events"
        nodeId st.memoryBuses step.memoryEvents (memoryEventCoords ic)
    let registerFiles' ←
      stepNodeSubmachine RegisterFile.machine q "register_file" "register_events"
        nodeId st.registerFiles step.registerEvents (registerEventCoords ic)
    let interruptModels' ←
      stepNodeSubmachine InterruptModel.machine q "interrupt_model" "interrupt_events"
        nodeId st.interruptModels step.interruptEvents (interruptEventCoords ic)
    let instructionBoundaries' ←
      stepNodeSubmachine InstructionBoundary.machine q "instruction_boundary" "instruction_events"
        nodeId st.instructionBoundaries step.instructionEvents instructionEventCoords
    let accelerators' ←
      stepAcceleratorEvents q st.accelerators step.acceleratorEvents ic
    verifyRamMerkleDigests q nodeId memoryBuses' step.expectedRamMerkleDigests?
    let (world', snap0) ← evalTapeStep st.stateRootConfig st.world step.base
    let activeCfg := step.base.stateRootOverride.getD st.stateRootConfig
    let nextState : ClosedWorldState :=
      { st with
        world := world'
        stateRootConfig := activeCfg
        signalState := signalState'
        lastSignalOutputs := signalOutputs'
        accelerators := accelerators'
        faultEngines := faultEngines'
        rrMachines := rrMachines'
        clocks := clocks'
        memoryBuses := memoryBuses'
        registerFiles := registerFiles'
        interruptModels := interruptModels'
        instructionBoundaries := instructionBoundaries' }
    let snap := enrichClosedWorldSnapshot nextState snap0
    checkOptionalCheckpoint q snap step.base.expectedCheckpoint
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
        | [] => enrichClosedWorldSnapshot finalSt (snapshotOfWorld finalSt.stateRootConfig finalSt.world 0 none)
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
    {extractCoords : σ → ε → Option UInt64 × Option UInt64 × Option String}
    (hinv : MapInv inv entries)
    (hok : stepNodeSubmachine m q sub fld nodeId entries events extractCoords = .ok entries') :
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
      cases hrun : stepMachineEvents m q sub fld cur (e :: rest) extractCoords with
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
    {fallbackIcount : UInt64}
    (hinv : MapInv AcceleratorExec.Inv accels)
    (hok : stepAcceleratorEvents q accels events fallbackIcount = .ok accels') :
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

/-- `closedWorldSubmachineDigest` always produces an exact 32-byte BLAKE3 digest. -/
theorem closedWorldSubmachineDigest_size (st : ClosedWorldState) :
    (closedWorldSubmachineDigest st).bytes.size = 32 :=
  hash_size _

/-- `closedWorldSubmachineDigest` is strictly deterministic in `ClosedWorldState`. -/
theorem closedWorldSubmachineDigest_deterministic
    (s₁ s₂ : ClosedWorldState) (hs : s₁ = s₂) :
    closedWorldSubmachineDigest s₁ = closedWorldSubmachineDigest s₂ := by
  subst hs; rfl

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
exact `DivergenceReport` naming `subsystem = "fault_engine"` and its
sub-quantum `(commandSequence, icount, phase)` coordinates. -/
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
          actual := reprStr why
          commandSequence := (faultEngineEventCoords fe ev).1
          icount := (faultEngineEventCoords fe ev).2.1
          phase := (faultEngineEventCoords fe ev).2.2 } := by
  unfold stepClosedWorld
  simp only [stepSignalProgram, hnoSig, hevs, stepNodeSubmachine, hfe, stepMachineEvents,
    StepMachine.attempt, href, bind, Except.bind]

/-- **Fail-closed `FaultEngine` guard refusal**: in `.faultBoundary` resolution,
any `FaultEngine` guard refusal on the leading step causes `diffClosedWorld` to
fail closed and report the exact refused command and sub-quantum coordinates at
quantum 0. -/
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
          lastMatchingQuantum := none
          commandSequence := (faultEngineEventCoords fe ev).1
          icount := (faultEngineEventCoords fe ev).2.1
          phase := (faultEngineEventCoords fe ev).2.2 }
        0 := by
  let d : DivergenceReport :=
    { quantumIndex := step.base.quantumIndex
      subsystem := "fault_engine"
      field := "fault_engine_events"
      expected := "guard accepted"
      actual := reprStr why
      commandSequence := (faultEngineEventCoords fe ev).1
      icount := (faultEngineEventCoords fe ev).2.1
      phase := (faultEngineEventCoords fe ev).2.2 }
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
      cases hck : checkOptionalCheckpoint step.base.quantumIndex
          (enrichClosedWorldSnapshot { st with world := world', stateRootConfig := step.base.stateRootOverride.getD st.stateRootConfig } s0)
          step.base.expectedCheckpoint with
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
    | ok sigPair =>
      rcases sigPair with ⟨sig', outs'⟩
      simp only [hsig] at hok
      cases hfe : stepNodeSubmachine FaultEngine.machine step.base.quantumIndex
          "fault_engine" "fault_engine_events" step.base.nodeId st.faultEngines
          step.faultEngineEvents faultEngineEventCoords with
      | error _ => simp [hfe] at hok
      | ok fe' =>
        simp only [hfe] at hok
        cases hrr : stepNodeSubmachine RrMachine.machine step.base.quantumIndex
            "rr_machine" "rr_events" step.base.nodeId st.rrMachines step.rrEvents rrEventCoords with
        | error _ => simp [hrr] at hok
        | ok rr' =>
          simp only [hrr] at hok
          cases hclk : stepNodeSubmachine ClockModel.machine step.base.quantumIndex
              "clock_model" "clock_events" step.base.nodeId st.clocks step.clockEvents clockEventCoords with
          | error _ => simp [hclk] at hok
          | ok clk' =>
            simp only [hclk] at hok
            cases hmem : stepNodeSubmachine MemoryFaultBus.machine step.base.quantumIndex
                "memory_fault_bus" "memory_events" step.base.nodeId st.memoryBuses
                step.memoryEvents (memoryEventCoords step.base.reachedIcount) with
            | error _ => simp [hmem] at hok
            | ok mem' =>
              simp only [hmem] at hok
              cases hreg : stepNodeSubmachine RegisterFile.machine step.base.quantumIndex
                  "register_file" "register_events" step.base.nodeId st.registerFiles
                  step.registerEvents (registerEventCoords step.base.reachedIcount) with
              | error _ => simp [hreg] at hok
              | ok reg' =>
                simp only [hreg] at hok
                cases hirq : stepNodeSubmachine InterruptModel.machine step.base.quantumIndex
                    "interrupt_model" "interrupt_events" step.base.nodeId st.interruptModels
                    step.interruptEvents (interruptEventCoords step.base.reachedIcount) with
                | error _ => simp [hirq] at hok
                | ok irq' =>
                  simp only [hirq] at hok
                  cases hins : stepNodeSubmachine InstructionBoundary.machine
                      step.base.quantumIndex "instruction_boundary" "instruction_events"
                      step.base.nodeId st.instructionBoundaries step.instructionEvents instructionEventCoords with
                  | error _ => simp [hins] at hok
                  | ok ins' =>
                    simp only [hins] at hok
                    cases hacc : stepAcceleratorEvents step.base.quantumIndex
                        st.accelerators step.acceleratorEvents step.base.reachedIcount with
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
                          let nextSt : ClosedWorldState :=
                            { st with
                              world := world'
                              stateRootConfig := step.base.stateRootOverride.getD st.stateRootConfig
                              signalState := sig'
                              lastSignalOutputs := outs'
                              accelerators := acc'
                              faultEngines := fe'
                              rrMachines := rr'
                              clocks := clk'
                              memoryBuses := mem'
                              registerFiles := reg'
                              interruptModels := irq'
                              instructionBoundaries := ins' }
                          cases hck : checkOptionalCheckpoint step.base.quantumIndex
                              (enrichClosedWorldSnapshot nextSt s0)
                              step.base.expectedCheckpoint with
                          | error _ =>
                            rw [hck] at hok
                            cases hok
                          | ok u2 =>
                            cases u2
                            rw [hck] at hok
                            simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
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
