/-!
# The Crucible programs

Crucible is structured as nine cooperating programs across strict process,
license, determinism, and authority boundaries. This module defines the table
(`programs`): for each program, its role, the formal model modules that specify
it, the `crucible-model` vector commands it must reproduce, and the
capabilities it must never hold.

Two complementary mechanisms keep this table complete:

* Inside Lean, the theorems below verify that every program name and command
  name is distinct, every model command is covered by at least one program,
  every program has at least one module and vector command, shared modules stay
  disjoint from per-program modules, and the license, determinism, observer,
  and run-authority boundaries hold.
* Outside Lean, `crucible-model programs` prints `modules` (`allModules`
  sorted) and `commands` (`allCommands` sorted), and `tests/formal/default.nix`
  fails the build unless they match the exact `.lean` files under `Crucible/`
  and the `.json` files under `vectors/`.

## Theorems

* `programs_distinct`, `modelCommands_distinct`, `allCommands_distinct`: no
  program name or command name is listed twice.
* `vectors_known`, `vectors_distinct`: programs reference only known model
  commands, each at most once.
* `every_command_covered`: every model command is reproduced by some program.
* `every_program_specified`: every program lists at least one module and at
  least one vector command.
* `shared_distinct`, `shared_apart`, `modules_distinct`: shared modules never
  duplicate or overlap with per-program module lists.
* `license_boundary_isolated`: only `qemu-crucible` and `crucible-qemu-plugin`
  may link GPL QEMU code; every Apache-side program is isolated across the
  process boundary.
* `determinism_core_pure`: no simulation, engine, store, provider, or QEMU
  program may read the host wall clock inside deterministic core logic.
* `observers_read_only`: observer programs (`crucible-cli` and
  `crucible-guest`) can neither mutate canonical state nor write committed
  store objects.
* `one_run_authority`: exactly one program (`crucible-daemon`) holds run
  authority.
* `no_ceiling_bypass`: no program may exceed a published virtual-time ceiling.
-/

namespace Crucible.Programs

/-- A privileged or hazardous capability a program can be denied. -/
inductive Capability where
  /-- Linking against or dynamically loading into GPL-2.0-only QEMU. -/
  | linkGplQemu
  /-- Reading host wall-clock time inside deterministic simulation core paths. -/
  | readHostClockInCore
  /-- Mutating canonical simulation state in the authoritative reducer. -/
  | mutateCanonicalState
  /-- Holding the authoritative run-authority lease/journal lock. -/
  | holdRunAuthority
  /-- Writing committed immutable objects into `crucible-store`. -/
  | writeCommittedObject
  /-- Advancing a node past its coordinator-published virtual-time ceiling. -/
  | exceedPublishedCeiling
  deriving DecidableEq, Repr

/-- One program in a Crucible deployment. -/
structure Program where
  /-- Canonical program name. -/
  name : String
  /-- Architectural role. -/
  role : String
  /-- Model modules specifying this program. -/
  modules : List String
  /-- `crucible-model` vector commands this program must reproduce. -/
  vectors : List String
  /-- Capabilities this program must never hold. -/
  denied : List Capability
  deriving DecidableEq, Repr

/-- Every model command an implementation must reproduce, named after its file
under `vectors/`. -/
def modelCommands : List String :=
  ["accelerator-exec", "authority", "autonomous-world", "campaign", "clock-model", "closed-world",
   "cnp", "codecs-exec", "control", "control-lifecycle",
   "crypto-blake3", "crypto-sha256", "debug-gateway", "device-exec", "devices",
   "diff-campaign", "fault-adapters-abi", "fault-arena", "fault-engine",
   "fault-signal", "formal-oracle-v2", "future-overrides", "guidance", "instruction-boundary", "interrupt-model",
   "memory-fault-bus", "node-contract", "node-fault-codec", "order-key",
   "ram-merkle-exec", "ram-paging", "ram-tracker", "register-file", "rng-domain", "rng-exec",
   "rr-boundary", "rr-machine", "scheduler", "shmem", "signal-eval", "spsc-ring",
   "state-root-diff-run", "store", "temporal-graph", "time-grid", "topology",
   "trace-profile", "triggers", "vm-lifecycle", "workload", "world-reducer"]

/-- The command that prints this table for the Nix tree-completeness check. -/
def tableCommand : String := "programs"

/-- Every command of `crucible-model`. -/
def allCommands : List String :=
  modelCommands ++ [tableCommand]

/-- Shared foundation modules every program builds on. -/
def shared : List String :=
  ["Crucible.Core.Machine", "Crucible.Core.Relation", "Crucible.Programs"]

/-- The patched QEMU TCG emulator process (GPL-2.0-only). -/
def qemuCrucible : Program where
  name := "qemu-crucible"
  role := "Patched QEMU TCG emulator executing unmodified guest kernels under " ++
    "instruction-count virtual time with deterministic stop ceilings."
  modules :=
    ["Crucible.Core.Time", "Crucible.Core.Trace",
     "Crucible.Cpu.InstructionBoundary", "Crucible.Cpu.InterruptModel",
     "Crucible.Cpu.MemoryFaultBus", "Crucible.Cpu.RegisterFile",
     "Crucible.Crypto.Sha256",
     "Crucible.DebugGateway", "Crucible.Device.AcceleratorExec",
     "Crucible.Protocol.BlockFifoWake", "Crucible.Protocol.NodeFaultCodec",
     "Crucible.Vm.Checkpoint", "Crucible.Vm.ClockModel", "Crucible.Vm.FaultEngine",
     "Crucible.Vm.HotFork", "Crucible.Vm.RrBoundary", "Crucible.Vm.RrMachine",
     "Crucible.Vm.RrQuantumWake"]
  vectors :=
    ["accelerator-exec", "clock-model", "crypto-sha256", "debug-gateway", "fault-engine",
     "instruction-boundary", "interrupt-model", "memory-fault-bus", "node-fault-codec",
     "register-file", "rr-boundary", "rr-machine", "time-grid", "trace-profile", "vm-lifecycle"]
  denied :=
    [.readHostClockInCore, .mutateCanonicalState, .holdRunAuthority,
     .writeCommittedObject, .exceedPublishedCeiling]

/-- The in-QEMU TCG plugin loaded by `qemu-crucible` (GPL-2.0-only). -/
def crucibleQemuPlugin : Program where
  name := "crucible-qemu-plugin"
  role := "In-QEMU TCG plugin enforcing virtual-time ceilings, idle parking, " ++
    "shared-memory ring I/O, and white-box marker capture across the GPL boundary."
  modules :=
    ["Crucible.Core.Order", "Crucible.Core.Time", "Crucible.Core.Trace",
     "Crucible.Cpu.InstructionBoundary", "Crucible.Cpu.InterruptModel",
     "Crucible.Cpu.MemoryFaultBus", "Crucible.Cpu.RegisterFile",
     "Crucible.Crypto.Sha256", "Crucible.Device.AcceleratorExec",
     "Crucible.Protocol.BlockFifoWake", "Crucible.Protocol.BlockRendezvous",
     "Crucible.Protocol.Control",
     "Crucible.Protocol.FaultArena", "Crucible.Protocol.FaultCommandAbi",
     "Crucible.Protocol.NodeFaultCodec", "Crucible.Protocol.Shmem",
     "Crucible.Protocol.SpscRing", "Crucible.Vm.ClockModel", "Crucible.Vm.Guest",
     "Crucible.Vm.IdlePlan", "Crucible.Vm.Registration", "Crucible.Vm.RrBoundary",
     "Crucible.Vm.RrMachine", "Crucible.Vm.RrQuantumWake"]
  vectors :=
    ["accelerator-exec", "clock-model", "control-lifecycle", "crypto-sha256", "fault-adapters-abi",
     "fault-arena", "instruction-boundary", "interrupt-model", "memory-fault-bus",
     "node-fault-codec", "order-key", "register-file", "rr-boundary", "rr-machine", "shmem",
     "spsc-ring", "time-grid", "trace-profile", "vm-lifecycle"]
  denied :=
    [.readHostClockInCore, .mutateCanonicalState, .holdRunAuthority,
     .writeCommittedObject, .exceedPublishedCeiling]

/-- The in-guest helper and doorbell agent. -/
def crucibleGuest : Program where
  name := "crucible-guest"
  role := "Optional guest-side helper emitting structured white-box doorbell " ++
    "markers without host clock access or canonical state mutation."
  modules := ["Crucible.Core.Time", "Crucible.Core.Trace", "Crucible.Vm.Guest"]
  vectors := ["time-grid", "trace-profile", "vm-lifecycle"]
  denied :=
    [.linkGplQemu, .readHostClockInCore, .mutateCanonicalState, .holdRunAuthority,
     .writeCommittedObject, .exceedPublishedCeiling]

/-- The Apache-licensed host-side QEMU supervisor and transport bridge. -/
def crucibleQemuHost : Program where
  name := "crucible-qemu-host"
  role := "Apache-licensed host process supervising qemu-crucible over the " ++
    "versioned control socket and shared-memory ABI without linking QEMU."
  modules :=
    ["Crucible.Codec.Cbor", "Crucible.Core.Order", "Crucible.Core.Time", "Crucible.Core.Trace",
     "Crucible.Cpu.InstructionBoundary", "Crucible.Cpu.InterruptModel",
     "Crucible.Cpu.MemoryFaultBus", "Crucible.Cpu.RegisterFile",
     "Crucible.Crypto.Blake3", "Crucible.Crypto.Sha256",
     "Crucible.Device.AcceleratorExec", "Crucible.Device.Block", "Crucible.Device.BlockExec",
     "Crucible.Device.IoCore",
     "Crucible.Device.NetLink", "Crucible.Device.NetLinkExec", "Crucible.Device.Ninep",
     "Crucible.Device.NinepExec", "Crucible.Engine.FaultSignal.BudgetsAndCoupledReset",
     "Crucible.Engine.FaultSignal.Catalog",
     "Crucible.Engine.FaultSignal.HazardSingleDraw",
     "Crucible.Engine.FaultSignal.StorageAdapter", "Crucible.NodeContract",
     "Crucible.Protocol.BlockFifoWake", "Crucible.Protocol.BlockRendezvous",
     "Crucible.Protocol.Control", "Crucible.Protocol.FaultArena",
     "Crucible.Protocol.FaultCommandAbi", "Crucible.Protocol.NodeFaultCodec",
     "Crucible.Protocol.Shmem", "Crucible.Protocol.SpscRing", "Crucible.Ram",
     "Crucible.Ram.MerkleExec", "Crucible.Vm.Checkpoint", "Crucible.Vm.ClockModel",
     "Crucible.Vm.FaultEngine", "Crucible.Vm.HotFork", "Crucible.Vm.IdlePlan",
     "Crucible.Vm.RamPaging", "Crucible.Vm.Registration", "Crucible.Vm.RrBoundary",
     "Crucible.Vm.RrMachine", "Crucible.Vm.RrQuantumWake"]
  vectors :=
    ["accelerator-exec", "clock-model", "control-lifecycle", "crypto-sha256", "device-exec",
     "devices", "fault-adapters-abi", "fault-arena", "fault-engine",
     "instruction-boundary", "interrupt-model", "memory-fault-bus", "node-contract",
     "node-fault-codec", "order-key", "ram-merkle-exec", "ram-paging", "ram-tracker",
     "register-file", "rr-boundary", "rr-machine", "shmem", "spsc-ring", "time-grid",
     "trace-profile", "vm-lifecycle"]
  denied :=
    [.linkGplQemu, .readHostClockInCore, .mutateCanonicalState, .holdRunAuthority,
     .writeCommittedObject, .exceedPublishedCeiling]

/-- The authoritative deterministic simulation engine. -/
def crucibleEngine : Program where
  name := "crucible-engine"
  role := "Single authoritative scheduler, scenario reducer, decision-RNG " ++
    "coordinator, fault engine, and whole-world activation barrier."
  modules :=
    ["Crucible.Campaign", "Crucible.Campaign.Exec", "Crucible.Codec.Cbor", "Crucible.Codec.Jcs",
     "Crucible.Core.Digest", "Crucible.Core.Order", "Crucible.Core.Rng",
     "Crucible.Core.RngExec", "Crucible.Core.Time", "Crucible.Core.Trace",
     "Crucible.Cpu.InstructionBoundary", "Crucible.Cpu.InterruptModel",
     "Crucible.Cpu.MemoryFaultBus", "Crucible.Cpu.RegisterFile",
     "Crucible.Crypto.Blake3", "Crucible.Crypto.Sha256", "Crucible.Crypto.StableHasher",
     "Crucible.Device.AcceleratorExec", "Crucible.Device.Block", "Crucible.Device.BlockExec",
     "Crucible.Device.IoCore",
     "Crucible.Device.NetLink", "Crucible.Device.NetLinkExec", "Crucible.Device.Ninep",
     "Crucible.Device.NinepExec",
     "Crucible.Engine.AutonomousWorld", "Crucible.Engine.ClosedWorld",
     "Crucible.Engine.FaultSignal.Binding2PC",
     "Crucible.Engine.FaultSignal.BudgetsAndCoupledReset",
     "Crucible.Engine.FaultSignal.Catalog",
     "Crucible.Engine.FaultSignal.Evaluator", "Crucible.Engine.FaultSignal.FutureOverrides",
     "Crucible.Engine.FaultSignal.HazardSingleDraw",
     "Crucible.Engine.FaultSignal.MidQuantumCutpoints",
     "Crucible.Engine.FaultSignal.MirroredSink",
     "Crucible.Engine.FaultSignal.NetworkAdapter", "Crucible.Engine.FaultSignal.ReplayMode",
     "Crucible.Engine.FaultSignal.SourcesAndPure", "Crucible.Engine.FaultSignal.Spatial",
     "Crucible.Engine.FaultSignal.Stateful", "Crucible.Engine.FaultSignal.StorageAdapter",
     "Crucible.Engine.FaultSignal.Values",
     "Crucible.Engine.Minimization.CausalDdmin",
     "Crucible.Engine.Scheduler.Admission", "Crucible.Engine.Scheduler.Concurrent",
     "Crucible.Engine.Scheduler.EventCodec", "Crucible.Engine.Scheduler.HeldStop",
     "Crucible.Engine.Scheduler.Horizon", "Crucible.Engine.Scheduler.RunJournal",
     "Crucible.Engine.Scheduler.WorldReducer",
     "Crucible.Engine.StateRootV0",
     "Crucible.Engine.TemporalGraph.Bisection", "Crucible.Engine.TemporalGraph.Dag",
     "Crucible.Engine.TemporalGraph.Minimization", "Crucible.Engine.TemporalGraph.Por",
     "Crucible.Engine.TemporalGraph.ReplayOracle", "Crucible.Engine.TemporalGraph.Symmetry",
     "Crucible.Engine.Topology",
     "Crucible.Engine.Trigger.Caches", "Crucible.Engine.Trigger.ConditionsExec",
     "Crucible.Engine.Trigger.Deadlines",
     "Crucible.Engine.Trigger.OfflineBisim", "Crucible.Engine.Trigger.Quantifiers",
     "Crucible.NodeContract", "Crucible.Protocol.FaultCommandAbi",
     "Crucible.Protocol.NodeFaultCodec", "Crucible.Ram.MerkleExec",
     "Crucible.Vm.ClockModel", "Crucible.Vm.RrMachine",
     "Crucible.Workload.Env", "Crucible.Workload.Guidance",
     "Crucible.Workload.HotForkGuidancePool", "Crucible.Workload.OracleV2"]
  vectors :=
    ["accelerator-exec", "autonomous-world", "campaign", "clock-model", "closed-world",
     "codecs-exec", "crypto-blake3",
     "crypto-sha256", "device-exec",
     "devices", "diff-campaign", "fault-adapters-abi", "fault-signal", "formal-oracle-v2",
     "future-overrides", "guidance",
     "instruction-boundary", "interrupt-model", "memory-fault-bus", "node-contract",
     "node-fault-codec", "order-key", "ram-merkle-exec", "register-file", "rng-domain",
     "rng-exec", "rr-machine", "scheduler", "signal-eval", "state-root-diff-run",
     "temporal-graph", "time-grid", "topology", "trace-profile", "triggers",
     "workload", "world-reducer"]
  denied :=
    [.linkGplQemu, .readHostClockInCore, .holdRunAuthority,
     .writeCommittedObject, .exceedPublishedCeiling]

/-- The content-addressed checkpoint and campaign object store. -/
def crucibleStore : Program where
  name := "crucible-store"
  role := "Content-addressed store persisting domain-separated scenarios, " ++
    "checkpoints, extents, observations, findings, and campaign facts."
  modules :=
    ["Crucible.Codec.Cbor", "Crucible.Codec.ContentEnvelope", "Crucible.Core.Digest",
     "Crucible.Core.Rng", "Crucible.Core.RngExec", "Crucible.Core.Trace",
     "Crucible.Crypto.Blake3", "Crucible.Ram", "Crucible.Ram.MerkleExec",
     "Crucible.Store", "Crucible.Store.Exec"]
  vectors :=
    ["codecs-exec", "crypto-blake3", "diff-campaign", "ram-merkle-exec", "ram-tracker",
     "rng-domain", "rng-exec", "store", "trace-profile"]
  denied :=
    [.linkGplQemu, .readHostClockInCore, .mutateCanonicalState,
     .holdRunAuthority, .exceedPublishedCeiling]

/-- The control-plane daemon owning run authority. -/
def crucibleDaemon : Program where
  name := "crucible-daemon"
  role := "Control-plane daemon serving the RPC API, owning the single run " ++
    "authority journal, and coordinating host execution sessions."
  modules :=
    ["Crucible.Authority", "Crucible.Campaign", "Crucible.Campaign.Exec", "Crucible.Codec.Cbor",
     "Crucible.Codec.ContentEnvelope", "Crucible.Codec.Jcs", "Crucible.Control",
     "Crucible.Core.Trace", "Crucible.Crypto.Blake3", "Crucible.DebugGateway",
     "Crucible.Engine.AutonomousWorld", "Crucible.Engine.ClosedWorld",
     "Crucible.Engine.FaultSignal.BudgetsAndCoupledReset",
     "Crucible.Engine.FaultSignal.Catalog", "Crucible.Engine.FaultSignal.FutureOverrides",
     "Crucible.Engine.FaultSignal.HazardSingleDraw",
     "Crucible.Engine.FaultSignal.MidQuantumCutpoints",
     "Crucible.Engine.FaultSignal.NetworkAdapter",
     "Crucible.Engine.FaultSignal.StorageAdapter", "Crucible.Engine.StateRootV0",
     "Crucible.NodeContract",
     "Crucible.Protocol.BlockRendezvous", "Crucible.Protocol.Cnp", "Crucible.Ram", "Crucible.Ram.MerkleExec",
     "Crucible.Store.Exec",
     "Crucible.Vm.Checkpoint", "Crucible.Vm.HotFork", "Crucible.Vm.RamPaging",
     "Crucible.Workload.HotForkGuidancePool"]
  vectors :=
    ["authority", "autonomous-world", "campaign", "closed-world", "cnp", "codecs-exec", "control",
     "crypto-blake3",
     "debug-gateway", "diff-campaign", "fault-adapters-abi", "future-overrides", "node-contract", "ram-merkle-exec",
     "ram-paging", "ram-tracker", "state-root-diff-run", "trace-profile", "vm-lifecycle"]
  denied :=
    [.linkGplQemu, .mutateCanonicalState, .writeCommittedObject, .exceedPublishedCeiling]

/-- The operator CLI client (`crucible`). -/
def crucibleCli : Program where
  name := "crucible-cli"
  role := "Operator command-line interface issuing control-plane RPCs and " ++
    "rendering read-only observations, traces, and campaign status."
  modules :=
    ["Crucible.Control", "Crucible.Core.Trace", "Crucible.Workload", "Crucible.Workload.Env",
     "Crucible.Workload.Guidance", "Crucible.Workload.HotForkGuidancePool",
     "Crucible.Workload.Main",
     "Crucible.Workload.NetQueue", "Crucible.Workload.OracleV2",
     "Crucible.Workload.SpatialPacing",
     "Crucible.Workload.Spec", "Crucible.Workload.Storage"]
  vectors := ["control", "formal-oracle-v2", "guidance", "trace-profile", "workload"]
  denied :=
    [.linkGplQemu, .mutateCanonicalState, .holdRunAuthority,
     .writeCommittedObject, .exceedPublishedCeiling]

/-- Universal simulation node contract (CNP/1) provider process. -/
def cnpProvider : Program where
  name := "cnp-provider"
  role := "Pluggable CNP/1 simulation node provider (QEMU-SIM, gem5 + DMTCP, " ++
    "or opt-in quantized KVM) obeying activation barriers and ceiling checks."
  modules :=
    ["Crucible.Codec.Jcs", "Crucible.Core.Time", "Crucible.Crypto.Blake3",
     "Crucible.NodeContract", "Crucible.Protocol.Cnp"]
  vectors := ["cnp", "codecs-exec", "crypto-blake3", "node-contract", "time-grid"]
  denied :=
    [.linkGplQemu, .readHostClockInCore, .mutateCanonicalState, .holdRunAuthority,
     .writeCommittedObject, .exceedPublishedCeiling]

/-- All nine Crucible programs. -/
def programs : List Program :=
  [qemuCrucible, crucibleQemuPlugin, crucibleGuest, crucibleQemuHost,
   crucibleEngine, crucibleStore, crucibleDaemon, crucibleCli, cnpProvider]

/-- Every module of the `Crucible` library without duplicates. -/
def allModules : List String :=
  (shared ++ programs.flatMap (·.modules)).eraseDups

/-- Whether a program is permitted to hold a capability. -/
def Program.mayHold (p : Program) (c : Capability) : Bool :=
  !p.denied.contains c

/-- Names of all programs permitted to hold a capability. -/
def holders (c : Capability) : List String :=
  (programs.filter (·.mayHold c)).map (·.name)

/-! ## Table well-formedness theorems -/

/-- No program name is listed twice. -/
theorem programs_distinct : (programs.map (·.name)).Nodup := by decide +kernel

/-- No model command is listed twice. -/
theorem modelCommands_distinct : modelCommands.Nodup := by decide +kernel

/-- No command of `crucible-model` is listed twice. -/
theorem allCommands_distinct : allCommands.Nodup := by decide +kernel

/-- Every program lists only known model commands. -/
theorem vectors_known :
    programs.all (fun p => p.vectors.all (fun c => modelCommands.contains c)) = true := by
  decide +kernel

/-- No program lists the same command twice. -/
theorem vectors_distinct : programs.all (fun p => decide p.vectors.Nodup) = true := by
  decide +kernel

/-- Every model command is reproduced by at least one program. -/
theorem every_command_covered :
    modelCommands.all (fun c => programs.any (fun p => p.vectors.contains c)) = true := by
  decide +kernel

/-- Every program names at least one module and at least one vector command. -/
theorem every_program_specified :
    programs.all (fun p => !p.modules.isEmpty && !p.vectors.isEmpty) = true := by
  decide +kernel

/-- No shared module is listed twice. -/
theorem shared_distinct : shared.Nodup := by decide +kernel

/-- Shared modules never appear in a program's module list. -/
theorem shared_apart :
    programs.all (fun p => p.modules.all (fun m => !shared.contains m)) = true := by
  decide +kernel

/-- No program lists the same module twice. -/
theorem modules_distinct : programs.all (fun p => decide p.modules.Nodup) = true := by
  decide +kernel

/-! ## Architectural boundary theorems -/

/-- Only `qemu-crucible` and `crucible-qemu-plugin` may link GPL QEMU; every
Apache-licensed host, engine, store, daemon, CLI, guest, and CNP provider
remains strictly separated across the process boundary. -/
theorem license_boundary_isolated :
    holders .linkGplQemu = ["qemu-crucible", "crucible-qemu-plugin"] := by
  decide +kernel

/-- Only control-plane / UI outer programs (`crucible-daemon`, `crucible-cli`)
may read host wall-clock time; every deterministic simulation, engine, store,
QEMU, and CNP provider program is pure of host wall clocks. -/
theorem determinism_core_pure :
    holders .readHostClockInCore = ["crucible-daemon", "crucible-cli"] := by
  decide +kernel

/-- Observer programs (`crucible-cli` and `crucible-guest`) can neither mutate
canonical simulation state nor write committed store objects. -/
theorem observers_read_only :
    crucibleCli.mayHold .mutateCanonicalState = false ∧
      crucibleCli.mayHold .writeCommittedObject = false ∧
      crucibleGuest.mayHold .mutateCanonicalState = false ∧
      crucibleGuest.mayHold .writeCommittedObject = false := by
  decide +kernel

/-- Exactly one program (`crucible-daemon`) holds run authority. -/
theorem one_run_authority : holders .holdRunAuthority = ["crucible-daemon"] := by
  decide +kernel

/-- No program may ever exceed a coordinator-published virtual-time ceiling. -/
theorem no_ceiling_bypass : holders .exceedPublishedCeiling = [] := by
  decide +kernel

end Crucible.Programs
