import Reference.Accelerator
import Reference.Authority
import Reference.AutonomousWorld
import Reference.Campaign
import Reference.Control
import Reference.Core
import Reference.CpuFaultSlices
import Reference.CryptoCodecs
import Reference.DeviceExec
import Reference.Devices
import Reference.DiffCampaign
import Reference.DiffRun
import Reference.FaultAdaptersAbi
import Reference.FaultEngine
import Reference.FaultSignal
import Reference.NodeContract
import Reference.Programs
import Reference.Protocol
import Reference.ProtocolRam
import Reference.RamPaging
import Reference.RrBoundary
import Reference.RrClock
import Reference.Run
import Reference.Scheduler
import Reference.Shmem
import Reference.SignalEval
import Reference.Store
import Reference.TemporalGraph
import Reference.Topology
import Reference.Triggers
import Reference.VmLifecycle
import Reference.Workload
import Reference.WorldReducer

/-!
# `crucible-model`

Executable reference model and `crucible.formal-oracle.v1` oracle server for
Crucible. Every command evaluates the exact `Crucible.*` definitions that the
Lean theorems are proved about.

| Reference module | Area | Model namespace |
| --- | --- | --- |
| `Reference.Core` | Time grids, RNG domains, delivery keys, digests, trace profiles | `Crucible.Core.*` |
| `Reference.CryptoCodecs` | Pure Lean BLAKE3, StableHasher, concrete DecisionRng, JCS, CBOR, CRUCOBJE, RAM Merkle | `Crucible.Crypto.*`, `Crucible.Codec.*`, `Crucible.Core.RngExec`, `Crucible.Ram.MerkleExec` |
| `Reference.NodeContract` | Whole-world activation barrier | `Crucible.NodeContract` |
| `Reference.Shmem` | `NodeSlot` rendezvous, SPSC ring, `ControlLifecycle`, `"shmem-rr"` oracle | `Crucible.Protocol.*` |
| `Reference.RrBoundary` | QEMU 8-state RR control boundary & fault active mask | `Crucible.Vm.RrBoundary` |
| `Reference.RrClock` | Multi-vCPU RR machine, preemption mailbox, IPI boundaries, guest virtual clocks, `"rr-clock"` oracle | `Crucible.Vm.RrMachine`, `Crucible.Vm.ClockModel` |
| `Reference.CpuFaultSlices` | Fault-interacting memory bus, register file (`CRUCREG1`), interrupt/exception model (`CRUCEEV1`), instruction-boundary TB split (`CRUCIEV1`/`CRUCIOP1`), `"cpu-fault-slices"` oracle | `Crucible.Cpu.{MemoryFaultBus,RegisterFile,InterruptModel,InstructionBoundary}` |
| `Reference.VmLifecycle` | Registration, IdlePlan, Checkpoint, HotFork, Guest, `"hot-fork"` oracle | `Crucible.Vm.*` |
| `Reference.RamPaging` | Paused-only RAM paging & `MemoryBudgetPermit`, `"ram-paging"` oracle | `Crucible.Vm.RamPaging` |
| `Reference.Devices` | Deterministic `IoCore`, `Block`, `Ninep`, `NetLink` | `Crucible.Device.*` |
| `Reference.DeviceExec` | Byte-exact `NetLinkExec`, `BlockExec`, `NinepExec` device reference engines | `Crucible.Device.*Exec` |
| `Reference.Accelerator` | Bit-exact 4,736 B `AcceleratorEntry` codec, GPU/TPU/FPGA servicer, `ClosedWorld` 71-effect composition & dual-resolution replay, `"accelerator"` oracle | `Crucible.Device.AcceleratorExec`, `Crucible.Engine.ClosedWorld` |
| `Reference.AutonomousWorld` | Autonomous closed-world simulator (`"autonomous-world"` & `run-autonomous`), `AutomatonGuest`, internal `SignalEvaluator → FaultEngine` feedback, and replay verification | `Crucible.Engine.AutonomousWorld` |
| `Reference.ProtocolRam` | `FaultArena`, CNP/1 & `PeerCredPolicy`, RAM `DirtyTracker`/Merkle, `"cnp-session"` oracle | `Crucible.Protocol.*`, `Crucible.Ram` |
| `Reference.Scheduler` | Horizon, concurrent confluence, admission, held stop, 8 MiB Run Journal | `Crucible.Engine.Scheduler.*` |
| `Reference.Topology` | Dynamic `TopologyEpoch` transitions, route validity, frame queueing | `Crucible.Engine.Topology` |
| `Reference.FaultAdaptersAbi` | 71-effect catalog, Network/Storage adapters, `x86_64`/`aarch64` QEMU Fault ABI v1 | `Crucible.Engine.FaultSignal.{Catalog,NetworkAdapter,StorageAdapter}`, `Crucible.Protocol.FaultCommandAbi` |
| `Reference.FaultEngine` | Pure Lean SHA-256, `CRUC*` node/memory/event/manifest codecs, QEMU `FaultEngine`, `"fault-engine"` oracle | `Crucible.Crypto.Sha256`, `Crucible.Protocol.NodeFaultCodec`, `Crucible.Vm.FaultEngine` |
| `Reference.FaultSignal` | Signal DAG evaluator, 2PC binding, mirrored sink, replay mode, `"fault-signal"` oracle | `Crucible.Engine.FaultSignal.*` |
| `Reference.SignalEval` | Bit-exact 21-source / 36-pure / 9-stateful signal DAG, 3D spatial & binding evaluator | `Crucible.Engine.FaultSignal.{Values,Spatial,SourcesAndPure,Stateful}` |
| `Reference.Triggers` | 5 quantifiers, deadlines, online/offline bisim, caches, `"triggers"` oracle | `Crucible.Engine.Trigger.*` |
| `Reference.TemporalGraph` | Acyclic DAG, replay oracle, POR, symmetry, minimization, bisection, `"temporal-graph"` oracle | `Crucible.Engine.TemporalGraph.*` |
| `Reference.Store` | CoW B-tree compaction, write-back journal, physical repair, RAM manifest, `"storage-gc"` oracle | `Crucible.Store`, `Crucible.Authority` |
| `Reference.Authority` | 5-class `RunArena`, authority reap, attempt CAS, 9-phase hot-fork, 7-tier GC, transfer, `"authority"` oracle | `Crucible.Authority` |
| `Reference.Campaign` | 19-fact CAS, `Strict` fleet equivalence, budget ledger, widening/PUCT/SMC, `"campaign"` oracle | `Crucible.Campaign` |
| `Reference.Control` | `SessionLifecycle`, debug leases, `ReadOnlyGdbFilter`, `DebugGateway` swap, `"control-session"` oracle | `Crucible.Control`, `Crucible.DebugGateway` |
| `Reference.Programs` | Nine-program boundary table | `Crucible.Programs` |
| `Reference.Workload` | Workload User SDK, `DurableLog`, and `"spatial-pacing"` oracle | `Crucible.Workload.*` |
| `Reference.WorldReducer` | Closed 56-kind `EventKind` / 17-`Condition` catalog, `CRUCIBLE-ELOGSEG` v6, `RunJournal`, and authoritative `WorldReducer` | `Crucible.Engine.Trigger.ConditionsExec`, `Crucible.Engine.Scheduler.{EventCodec,WorldReducer}` |
| `Reference.DiffRun` | Exact 10-part BLAKE3 `StateRootV0`, closed-world `crucible.guest-tape.v1`, and `diff-run` CLI driver | `Crucible.Engine.StateRootV0` |
| `Reference.DiffCampaign` | Campaign lineage/selection/finding/hot-fork/fat-thin & `StoreGraph` `CRUCOBJE` closure verifier and `diff-campaign` CLI driver | `Crucible.Campaign.Exec`, `Crucible.Store.Exec` |
| `Reference.Protocol` | `crucible.formal-oracle.v1` `serve` / `check-trace` | `Crucible.Core.Machine` |
-/

open Reference

/-- Every vector command of `crucible-model`. -/
def commands : List Command :=
  Core.commands ++ CryptoCodecs.commands ++ NodeContract.commands ++ Shmem.commands ++
    RrBoundary.commands ++ RrClock.commands ++ CpuFaultSlices.commands ++ VmLifecycle.commands ++
    RamPaging.commands ++ Devices.commands ++ DeviceExec.commands ++ Accelerator.commands ++
    AutonomousWorld.commands ++
    ProtocolRam.commands ++ Scheduler.commands ++ Topology.commands ++
    FaultAdaptersAbi.commands ++ FaultEngine.commands ++
    FaultSignal.commands ++ SignalEval.commands ++ Triggers.commands ++
    TemporalGraph.commands ++ Store.commands ++ Authority.commands ++ Campaign.commands ++
    Control.commands ++ Workload.commands ++ WorldReducer.commands ++ DiffRun.commands ++
    DiffCampaign.commands ++ Programs.commands

/-- Every stateful oracle model exposed by `serve` and `check-trace`. -/
def oracles : List Protocol.OracleModel :=
  [NodeContract.oracleModel, Shmem.oracleModel, RrBoundary.oracleModel, RrClock.rrClockOracle,
   CpuFaultSlices.cpuFaultSlicesOracle, Accelerator.acceleratorOracle, RamPaging.oracleModel,
   VmLifecycle.hotForkOracleModel, ProtocolRam.cnpOracleModel, Scheduler.oracleModel,
   FaultEngine.faultEngineOracle, FaultSignal.oracleModel, Triggers.oracleModel,
   TemporalGraph.oracleModel, Store.oracleModel, Authority.oracleModel, Campaign.oracleModel,
   Control.oracleModel, Workload.oracleModel]

def main (args : List String) : IO UInt32 :=
  match args with
  | "diff-run" :: rest => Reference.DiffRun.runDiffRunCli rest
  | "diff-campaign" :: rest => Reference.DiffCampaign.runDiffCampaignCli rest
  | "run-autonomous" :: rest => Reference.AutonomousWorld.runAutonomousCli rest
  | _ => runMain "crucible-model" commands oracles args
