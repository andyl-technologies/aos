import Crucible.Crypto.Blake3
import Crucible.Crypto.StableHasher
import Crucible.Engine.FaultSignal.Stateful

/-!
# Closed 71-effect fault catalog and canonical `FaultOpportunity` identity

Bit-for-bit Lean 4 specification of Crucible's closed executable fault
vocabulary and opportunity content-addressing:

* `crates/crucible/crucible-engine/src/model/fault_signal/effect_registry/vocabulary.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/effect_registry.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/opportunity.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/opportunity/target_canonical.rs`

This module defines:

* All 3 `FaultAdapter`s (`network`, `storage`, `node`) with strict host-owned
  (`network`, `storage`) vs QEMU-owned (`node`) separation.
* All 20 `FaultTargetKind`s, 37 `FaultPhase`s, 4 `EffectLifetime`s, 6
  `FaultDirection`s, and 67 `FaultOperation`s with exact canonical schema keys.
* All **71 `EffectKind`s** (31 Network + 20 Storage/9p + 20 Node/QEMU) with
  complete `EffectDescriptor` admission metadata (semantic version `1`, owning
  adapter, legal targets, legal phases, legal lifetimes, `CompositionAlgebra`,
  capability identifier, and replay evidence keys).
* `ResolvedFaultTarget` (20 typed variants) with validation and byte-exact
  `canonicalMaterial` matching `target_canonical.rs`.
* `OpportunityPayload` (9 variants) and `FaultOpportunity.create` computing
  the bit-identical `MaterialHash` (`"crucible.fault-opportunity.v2"`), plus
  `networkFrameKey` (`"crucible.network-frame-key.v1"`) and
  `networkProducerDirectionKey` (`"crucible.network-producer-direction-sequence.v1"`).

## Theorems

* `effectKind_all_length`, `effectKind_all_nodup`, `effectKind_all_complete`:
  exact 71-element closed catalog with no duplicates or omissions.
* `effectKind_fromKey_roundtrip`, `effectKind_canonicalKey_injective`:
  canonical effect keys are bijective with `EffectKind`.
* `network_storage_node_partition`: exact `31 + 20 + 20 = 71` adapter partition.
* `targetKind_all_length`, `targetKind_all_nodup`, `targetKind_canonicalKey_injective`:
  exact 20-element target catalog.
* `phase_all_length`, `phase_all_nodup`, `operation_all_length`,
  `operation_all_nodup`: exact 37-phase and 67-operation closed catalogs.
* `host_vs_qemu_disjoint`: host-owned (`network` ∪ `storage`) and QEMU-owned
  (`node`) effect sets are strictly disjoint and partition all 71 effects.
* `descriptors_self_consistent`: every effect descriptor's target kinds belong
  to its owning adapter and all metadata lists are non-empty.
* `opportunityId_size`, `opportunityId_deterministic`: canonical opportunity
  digests are 32-byte deterministic `MaterialHash` values.
-/

namespace Crucible.Engine.FaultSignal.Catalog

open Crucible.Crypto.Blake3 (bytesToHex)
open Crucible.Crypto.StableHasher (MaterialHash contentHashFromCanonicalMaterial)
open Crucible.Engine.FaultSignal.Stateful (CompositionAlgebra)

/-! ## Constants -/

/-- Semantic version shared by every initial effect contract (`EFFECT_SEMANTIC_VERSION`). -/
def EFFECT_SEMANTIC_VERSION : UInt16 := 1

/-- Maximum byte length of a canonical `FaultObjectId` (`FAULT_ID_MAX_BYTES`). -/
def FAULT_ID_MAX_BYTES : Nat := 96

/-- Maximum byte length of a canonical `FaultCapabilityId`. -/
def FAULT_CAPABILITY_MAX_BYTES : Nat := 160

/-- Maximum nested scheduler-owned protocol expansions for one network frame. -/
def HARD_NETWORK_PROTOCOL_EXPANSION_DEPTH : Nat := 256

/-- Maximum nested scheduler-generated reverse-path responses. -/
def HARD_NETWORK_RESPONSE_DEPTH : UInt8 := 8

/-- Maximum policy-authorized forwarding mutations in one frame ancestry. -/
def HARD_NETWORK_FORWARDING_MUTATION_DEPTH : Nat := 64

/-- Maximum `UInt64` value (`2^64 - 1`). -/
def U64_MAX_NAT : Nat := (1 <<< 64) - 1

/-- Maximum `UInt64` value as `UInt64`. -/
def U64_MAX : UInt64 := UInt64.ofNat U64_MAX_NAT

/-- Maximum `UInt16` value (`2^16 - 1`). -/
def U16_MAX_NAT : Nat := (1 <<< 16) - 1

/-! ## Identifier validators -/

private def isAsciiLowerChar (c : Char) : Bool :=
  'a' <= c && c <= 'z'

private def isAsciiDigitChar (c : Char) : Bool :=
  '0' <= c && c <= '9'

private def isAsciiLowerOrDigitChar (c : Char) : Bool :=
  isAsciiLowerChar c || isAsciiDigitChar c

private def checkObjectIdChars : List Char → Bool → Bool
  | [], _ => true
  | c :: rest, prevHyphen =>
    let hyphen := c == '-'
    if !(isAsciiLowerOrDigitChar c || hyphen) || (hyphen && prevHyphen) then
      false
    else
      checkObjectIdChars rest hyphen

/-- Validates a lower-case, hyphen-separated `FaultObjectId` matching
`opportunity.rs::valid_id`. -/
def validFaultObjectId (value : String) : Bool :=
  let cs := value.toList
  match cs with
  | [] => false
  | first :: _ =>
    if cs.length > FAULT_ID_MAX_BYTES then
      false
    else
      match cs.getLast? with
      | none => false
      | some last =>
        isAsciiLowerChar first && isAsciiLowerOrDigitChar last &&
          checkObjectIdChars cs false

private def checkCapComponent : List Char → Bool
  | [] => false
  | first :: rest =>
    match (first :: rest).getLast? with
    | none => false
    | some last =>
      isAsciiLowerChar first && isAsciiLowerOrDigitChar last &&
        (first :: rest).all fun c => isAsciiLowerOrDigitChar c || c == '-'

private def splitCharList (sep : Char) (cs : List Char) : List (List Char) :=
  let rec go (cur : List Char) (acc : List (List Char)) : List Char → List (List Char)
    | [] => (cur.reverse :: acc).reverse
    | c :: rest =>
      if c == sep then
        go [] (cur.reverse :: acc) rest
      else
        go (c :: cur) acc rest
  go [] [] cs

/-- Validates a dot-separated lower-case `FaultCapabilityId` matching
`vocabulary.rs::FaultCapabilityId::parse`. -/
def validFaultCapabilityId (value : String) : Bool :=
  let cs := value.toList
  !cs.isEmpty && cs.length <= FAULT_CAPABILITY_MAX_BYTES &&
    (splitCharList '.' cs).all checkCapComponent

/-! ## Closed vocabulary enumerations -/

/-- Production adapter family that owns an executable fault effect.
Matches `FaultAdapter` in `effect_registry/vocabulary.rs`. -/
inductive FaultAdapter where
  /-- Host-side network links, queues, forwarding state, radio media, and contacts. -/
  | network
  /-- Host-side block, flash, controller, array, and 9p storage behavior. -/
  | storage
  /-- QEMU-side node, CPU, memory, interrupt, clock, and accelerator behavior. -/
  | node
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultAdapter

/-- All 3 production adapters in canonical order. -/
def all : List FaultAdapter :=
  [.network, .storage, .node]

/-- Canonical schema spelling (`snake_case`). -/
def asStr : FaultAdapter → String
  | .network => "network"
  | .storage => "storage"
  | .node => "node"

/-- Parses a canonical adapter name. -/
def fromStr? : String → Option FaultAdapter
  | "network" => some .network
  | "storage" => some .storage
  | "node" => some .node
  | _ => none

/-- Whether this adapter executes inside the Apache-2.0 host process. -/
def isHostOwned : FaultAdapter → Bool
  | .network | .storage => true
  | .node => false

/-- Whether this adapter crosses the QEMU shared-memory fault command ABI. -/
def isQemuOwned : FaultAdapter → Bool
  | .node => true
  | .network | .storage => false

end FaultAdapter

/-- Closed 20-element set of target kinds to which an executable fault may bind.
Matches `FaultTargetKind` in `effect_registry/vocabulary.rs`. -/
inductive FaultTargetKind where
  | networkInterface
  | networkSegment
  | networkMedium
  | networkQueue
  | networkForwarder
  | networkPath
  | networkAttachment
  | networkContact
  | blockDevice
  | blockRange
  | storageController
  | storageArray
  | ninePDevice
  | node
  | vcpu
  | register
  | memoryRange
  | interrupt
  | clockSource
  | accelerator
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultTargetKind

/-- All 20 target kinds in canonical reference order. -/
def all : List FaultTargetKind :=
  [ .networkInterface, .networkSegment, .networkMedium, .networkQueue,
    .networkForwarder, .networkPath, .networkAttachment, .networkContact,
    .blockDevice, .blockRange, .storageController, .storageArray, .ninePDevice,
    .node, .vcpu, .register, .memoryRange, .interrupt, .clockSource, .accelerator ]

/-- Owning production adapter for this target kind. -/
def adapter : FaultTargetKind → FaultAdapter
  | .networkInterface | .networkSegment | .networkMedium | .networkQueue
  | .networkForwarder | .networkPath | .networkAttachment | .networkContact => .network
  | .blockDevice | .blockRange | .storageController | .storageArray | .ninePDevice => .storage
  | .node | .vcpu | .register | .memoryRange | .interrupt | .clockSource | .accelerator => .node

/-- Canonical schema spelling (`snake_case`). -/
def asStr : FaultTargetKind → String
  | .networkInterface => "network_interface"
  | .networkSegment => "network_segment"
  | .networkMedium => "network_medium"
  | .networkQueue => "network_queue"
  | .networkForwarder => "network_forwarder"
  | .networkPath => "network_path"
  | .networkAttachment => "network_attachment"
  | .networkContact => "network_contact"
  | .blockDevice => "block_device"
  | .blockRange => "block_range"
  | .storageController => "storage_controller"
  | .storageArray => "storage_array"
  | .ninePDevice => "ninep_device"
  | .node => "node"
  | .vcpu => "vcpu"
  | .register => "register"
  | .memoryRange => "memory_range"
  | .interrupt => "interrupt"
  | .clockSource => "clock_source"
  | .accelerator => "accelerator"

/-- Exact reverse lookup from canonical target-kind spelling. -/
def fromStr? : String → Option FaultTargetKind
  | "network_interface" => some .networkInterface
  | "network_segment" => some .networkSegment
  | "network_medium" => some .networkMedium
  | "network_queue" => some .networkQueue
  | "network_forwarder" => some .networkForwarder
  | "network_path" => some .networkPath
  | "network_attachment" => some .networkAttachment
  | "network_contact" => some .networkContact
  | "block_device" => some .blockDevice
  | "block_range" => some .blockRange
  | "storage_controller" => some .storageController
  | "storage_array" => some .storageArray
  | "ninep_device" => some .ninePDevice
  | "node" => some .node
  | "vcpu" => some .vcpu
  | "register" => some .register
  | "memory_range" => some .memoryRange
  | "interrupt" => some .interrupt
  | "clock_source" => some .clockSource
  | "accelerator" => some .accelerator
  | _ => none

end FaultTargetKind

/-- Closed 37-element set of stable adapter phases at which an effect may apply.
Matches `FaultPhase` in `effect_registry/vocabulary.rs`. -/
inductive FaultPhase where
  | produce
  | admit
  | queue
  | resolve
  | persist
  | visibility
  | deliver
  | transition
  | boundary
  | run
  | beforeInstruction
  | afterInstruction
  | beforeRead
  | afterRead
  | beforeWrite
  | afterWrite
  | fetch
  | load
  | store
  | dmaRead
  | dmaWrite
  | pageTableWalk
  | refresh
  | raise
  | route
  | acknowledge
  | interruptDeliver
  | returnPhase
  | clockRead
  | arm
  | fire
  | synchronize
  | sourceSwitch
  | submit
  | execute
  | complete
  | acceleratorMemoryAccess
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultPhase

/-- All 37 phases in canonical definition order. -/
def all : List FaultPhase :=
  [ .produce, .admit, .queue, .resolve, .persist, .visibility, .deliver,
    .transition, .boundary, .run, .beforeInstruction, .afterInstruction,
    .beforeRead, .afterRead, .beforeWrite, .afterWrite, .fetch, .load, .store,
    .dmaRead, .dmaWrite, .pageTableWalk, .refresh, .raise, .route, .acknowledge,
    .interruptDeliver, .returnPhase, .clockRead, .arm, .fire, .synchronize,
    .sourceSwitch, .submit, .execute, .complete, .acceleratorMemoryAccess ]

/-- Canonical schema spelling matching Rust `FaultPhase::as_str`. -/
def asStr : FaultPhase → String
  | .produce => "produce"
  | .admit => "admit"
  | .queue => "queue"
  | .resolve => "resolve"
  | .persist => "persist"
  | .visibility => "visibility"
  | .deliver => "deliver"
  | .transition => "transition"
  | .boundary => "boundary"
  | .run => "run"
  | .beforeInstruction => "before_instruction"
  | .afterInstruction => "after_instruction"
  | .beforeRead => "before_read"
  | .afterRead => "after_read"
  | .beforeWrite => "before_write"
  | .afterWrite => "after_write"
  | .fetch => "fetch"
  | .load => "load"
  | .store => "store"
  | .dmaRead => "dma_read"
  | .dmaWrite => "dma_write"
  | .pageTableWalk => "page_table_walk"
  | .refresh => "refresh"
  | .raise => "raise"
  | .route => "route"
  | .acknowledge => "acknowledge"
  | .interruptDeliver => "interrupt_deliver"
  | .returnPhase => "return"
  | .clockRead => "clock_read"
  | .arm => "arm"
  | .fire => "fire"
  | .synchronize => "synchronize"
  | .sourceSwitch => "source_switch"
  | .submit => "submit"
  | .execute => "execute"
  | .complete => "complete"
  | .acceleratorMemoryAccess => "accelerator_memory_access"

/-- Exact reverse lookup from canonical phase spelling. -/
def fromStr? : String → Option FaultPhase
  | "produce" => some .produce
  | "admit" => some .admit
  | "queue" => some .queue
  | "resolve" => some .resolve
  | "persist" => some .persist
  | "visibility" => some .visibility
  | "deliver" => some .deliver
  | "transition" => some .transition
  | "boundary" => some .boundary
  | "run" => some .run
  | "before_instruction" => some .beforeInstruction
  | "after_instruction" => some .afterInstruction
  | "before_read" => some .beforeRead
  | "after_read" => some .afterRead
  | "before_write" => some .beforeWrite
  | "after_write" => some .afterWrite
  | "fetch" => some .fetch
  | "load" => some .load
  | "store" => some .store
  | "dma_read" => some .dmaRead
  | "dma_write" => some .dmaWrite
  | "page_table_walk" => some .pageTableWalk
  | "refresh" => some .refresh
  | "raise" => some .raise
  | "route" => some .route
  | "acknowledge" => some .acknowledge
  | "interrupt_deliver" => some .interruptDeliver
  | "return" => some .returnPhase
  | "clock_read" => some .clockRead
  | "arm" => some .arm
  | "fire" => some .fire
  | "synchronize" => some .synchronize
  | "source_switch" => some .sourceSwitch
  | "submit" => some .submit
  | "execute" => some .execute
  | "complete" => some .complete
  | "accelerator_memory_access" => some .acceleratorMemoryAccess
  | _ => none

/-- Zero-based ordinal (`0..36`) matching `FAULT_MODEL_PHASES_V1_MASK`. -/
def ordinal : FaultPhase → Nat
  | .produce => 0 | .admit => 1 | .queue => 2 | .resolve => 3
  | .persist => 4 | .visibility => 5 | .deliver => 6 | .transition => 7
  | .boundary => 8 | .run => 9 | .beforeInstruction => 10 | .afterInstruction => 11
  | .beforeRead => 12 | .afterRead => 13 | .beforeWrite => 14 | .afterWrite => 15
  | .fetch => 16 | .load => 17 | .store => 18 | .dmaRead => 19
  | .dmaWrite => 20 | .pageTableWalk => 21 | .refresh => 22 | .raise => 23
  | .route => 24 | .acknowledge => 25 | .interruptDeliver => 26 | .returnPhase => 27
  | .clockRead => 28 | .arm => 29 | .fire => 30 | .synchronize => 31
  | .sourceSwitch => 32 | .submit => 33 | .execute => 34 | .complete => 35
  | .acceleratorMemoryAccess => 36

/-- Bit mask position in `model_phase_mask` (`1 << ordinal`). -/
def modelPhaseBit (p : FaultPhase) : UInt64 :=
  (1 : UInt64) <<< p.ordinal.toUInt64

end FaultPhase

/-- How long an applied effect contribution remains meaningful.
Matches `EffectLifetime` in `effect_registry/vocabulary.rs`. -/
inductive EffectLifetime where
  | persistent
  | opportunity
  | impulse
  | stateMachine
  deriving BEq, DecidableEq, Repr, Ord

namespace EffectLifetime

/-- All 4 lifetime classes in canonical order. -/
def all : List EffectLifetime :=
  [.persistent, .opportunity, .impulse, .stateMachine]

/-- Canonical schema spelling (`snake_case`). -/
def asStr : EffectLifetime → String
  | .persistent => "persistent"
  | .opportunity => "opportunity"
  | .impulse => "impulse"
  | .stateMachine => "state_machine"

end EffectLifetime

/-- Direction attached to an opportunity when the operation is directional.
Matches `FaultDirection` in `opportunity.rs`. -/
inductive FaultDirection where
  | aToB
  | bToA
  | ingress
  | egress
  | read
  | write
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultDirection

/-- All 6 directions in canonical order. -/
def all : List FaultDirection :=
  [.aToB, .bToA, .ingress, .egress, .read, .write]

/-- Canonical schema spelling matching Rust `FaultDirection::as_str`. -/
def asStr : FaultDirection → String
  | .aToB => "a_to_b"
  | .bToA => "b_to_a"
  | .ingress => "ingress"
  | .egress => "egress"
  | .read => "read"
  | .write => "write"

/-- Parses a canonical direction string. -/
def fromStr? : String → Option FaultDirection
  | "a_to_b" => some .aToB
  | "b_to_a" => some .bToA
  | "ingress" => some .ingress
  | "egress" => some .egress
  | "read" => some .read
  | "write" => some .write
  | _ => none

end FaultDirection

/-! ## Closed 71-effect catalog (`EffectKind` and `EffectDescriptor`) -/

/-- Closed 71-element set of executable network (31), storage/9p (20), and
node/QEMU (20) fault effects. Matches `EffectKind` in `effect_registry.rs`. -/
inductive EffectKind where
  -- 31 Network effects
  | networkAvailability
  | networkFlap
  | networkNegotiatedMode
  | networkProfileDelta
  | networkPropagationDelay
  | networkAccessDelay
  | networkJitter
  | networkServiceCurve
  | networkTokenBucket
  | networkQueuePolicy
  | networkFrameLoss
  | networkBurstErrorState
  | networkDuplicate
  | networkReorder
  | networkPayloadTransform
  | networkDetectedFrameError
  | networkMtu
  | networkPauseBackpressure
  | networkRecipientSubset
  | networkForwarderLifecycle
  | networkForwardingMutation
  | networkRouteTransition
  | networkControlPlaneService
  | networkFirewallDisposition
  | networkConnectionState
  | networkSharedMedium
  | networkRfChannel
  | networkAssociation
  | networkControlResultTransform
  | networkContact
  | networkCustodyQueue
  -- 20 Storage / 9p effects
  | storageAvailability
  | storageReportedCapacity
  | storageLatency
  | storageService
  | storageOperationFailure
  | storageStallTimeout
  | storageCompletionReorder
  | storageDuplicateCompletion
  | storageReadTransform
  | storageWriteDisposition
  | storagePersistenceOrder
  | storageVolatileCache
  | storageVolatileCacheLoss
  | storageFlushDisposition
  | storageMediaRange
  | storageFlashState
  | storageControllerLifecycle
  | storageArrayState
  | ninePResult
  | ninePVisibility
  -- 20 Node / QEMU effects
  | nodeLifecycle
  | nodeHang
  | cpuService
  | cpuVcpuState
  | cpuRegisterTransform
  | cpuInstructionTransform
  | cpuException
  | interruptDisposition
  | interruptStorm
  | memoryMutation
  | memoryAccessTransform
  | memoryEccEvent
  | memoryRegionState
  | memoryService
  | clockTransform
  | clockSourceState
  | acceleratorLifecycle
  | acceleratorResultTransform
  | acceleratorMemoryEvent
  | acceleratorService
  deriving BEq, DecidableEq, Repr, Ord

/-- Immutable admission descriptor for one executable effect kind.
Matches `EffectDescriptor` in `effect_registry/vocabulary.rs`. -/
structure EffectDescriptor where
  key : EffectKind
  semanticVersion : UInt16
  adapter : FaultAdapter
  targets : List FaultTargetKind
  phases : List FaultPhase
  lifetimes : List EffectLifetime
  composition : CompositionAlgebra
  capability : String
  replayEvidence : List String
  deriving BEq, DecidableEq, Repr

private def NETWORK_TARGETS : List FaultTargetKind :=
  [ .networkInterface, .networkSegment, .networkMedium, .networkQueue,
    .networkForwarder, .networkPath, .networkAttachment, .networkContact ]

private def NETWORK_MEDIUM_TARGETS : List FaultTargetKind :=
  [.networkMedium]

private def NETWORK_ATTACHMENT_TARGETS : List FaultTargetKind :=
  [.networkAttachment]

private def NETWORK_CONTROL_TARGETS : List FaultTargetKind :=
  [.networkForwarder, .networkPath, .networkAttachment, .networkContact]

private def STORAGE_TARGETS : List FaultTargetKind :=
  [.blockDevice, .blockRange, .storageController, .storageArray]

private def BLOCK_TARGETS : List FaultTargetKind :=
  [.blockDevice, .blockRange]

private def NINEP_TARGETS : List FaultTargetKind :=
  [.ninePDevice]

private def NODE_TARGETS : List FaultTargetKind :=
  [.node]

private def NODE_HANG_TARGETS : List FaultTargetKind :=
  [.node, .vcpu, .accelerator]

private def CPU_SERVICE_TARGETS : List FaultTargetKind :=
  [.node, .vcpu]

private def VCPU_TARGETS : List FaultTargetKind :=
  [.vcpu]

private def REGISTER_TARGETS : List FaultTargetKind :=
  [.register]

private def MEMORY_TARGETS : List FaultTargetKind :=
  [.memoryRange]

private def INTERRUPT_TARGETS : List FaultTargetKind :=
  [.interrupt]

private def CLOCK_TARGETS : List FaultTargetKind :=
  [.clockSource]

private def ACCELERATOR_TARGETS : List FaultTargetKind :=
  [.accelerator]

namespace EffectKind

/-- All 31 host-owned network effects (`PRODUCTION_NETWORK_EFFECTS`). -/
def networkEffects : List EffectKind :=
  [ .networkAvailability, .networkFlap, .networkNegotiatedMode, .networkProfileDelta,
    .networkPropagationDelay, .networkAccessDelay, .networkJitter, .networkServiceCurve,
    .networkTokenBucket, .networkQueuePolicy, .networkFrameLoss, .networkBurstErrorState,
    .networkDuplicate, .networkReorder, .networkPayloadTransform, .networkDetectedFrameError,
    .networkMtu, .networkPauseBackpressure, .networkRecipientSubset, .networkForwarderLifecycle,
    .networkForwardingMutation, .networkRouteTransition, .networkControlPlaneService,
    .networkFirewallDisposition, .networkConnectionState, .networkSharedMedium,
    .networkRfChannel, .networkAssociation, .networkControlResultTransform,
    .networkContact, .networkCustodyQueue ]

/-- All 20 host-owned storage and 9p effects (`PRODUCTION_STORAGE_EFFECTS`). -/
def storageEffects : List EffectKind :=
  [ .storageAvailability, .storageReportedCapacity, .storageLatency, .storageService,
    .storageOperationFailure, .storageStallTimeout, .storageCompletionReorder,
    .storageDuplicateCompletion, .storageReadTransform, .storageWriteDisposition,
    .storagePersistenceOrder, .storageVolatileCache, .storageVolatileCacheLoss,
    .storageFlushDisposition, .storageMediaRange, .storageFlashState,
    .storageControllerLifecycle, .storageArrayState, .ninePResult, .ninePVisibility ]

/-- All 20 QEMU-owned node effects. -/
def nodeEffects : List EffectKind :=
  [ .nodeLifecycle, .nodeHang, .cpuService, .cpuVcpuState, .cpuRegisterTransform,
    .cpuInstructionTransform, .cpuException, .interruptDisposition, .interruptStorm,
    .memoryMutation, .memoryAccessTransform, .memoryEccEvent, .memoryRegionState,
    .memoryService, .clockTransform, .clockSourceState, .acceleratorLifecycle,
    .acceleratorResultTransform, .acceleratorMemoryEvent, .acceleratorService ]

/-- All 71 executable effect kinds in exact Rust `EffectKind::all()` order. -/
def all : List EffectKind :=
  networkEffects ++ storageEffects ++ nodeEffects

/-- Exact canonical schema key matching Rust `EffectKind::as_str`. -/
def asStr : EffectKind → String
  | .networkAvailability => "network.availability"
  | .networkFlap => "network.flap"
  | .networkNegotiatedMode => "network.negotiated_mode"
  | .networkProfileDelta => "network.profile_delta"
  | .networkPropagationDelay => "network.propagation_delay"
  | .networkAccessDelay => "network.access_delay"
  | .networkJitter => "network.jitter"
  | .networkServiceCurve => "network.service_curve"
  | .networkTokenBucket => "network.token_bucket"
  | .networkQueuePolicy => "network.queue_policy"
  | .networkFrameLoss => "network.frame_loss"
  | .networkBurstErrorState => "network.burst_error_state"
  | .networkDuplicate => "network.duplicate"
  | .networkReorder => "network.reorder"
  | .networkPayloadTransform => "network.payload_transform"
  | .networkDetectedFrameError => "network.detected_frame_error"
  | .networkMtu => "network.mtu"
  | .networkPauseBackpressure => "network.pause_backpressure"
  | .networkRecipientSubset => "network.recipient_subset"
  | .networkForwarderLifecycle => "network.forwarder_lifecycle"
  | .networkForwardingMutation => "network.forwarding_mutation"
  | .networkRouteTransition => "network.route_transition"
  | .networkControlPlaneService => "network.control_plane_service"
  | .networkFirewallDisposition => "network.firewall_disposition"
  | .networkConnectionState => "network.connection_state"
  | .networkSharedMedium => "network.shared_medium"
  | .networkRfChannel => "network.rf_channel"
  | .networkAssociation => "network.association"
  | .networkControlResultTransform => "network.control_result_transform"
  | .networkContact => "network.contact"
  | .networkCustodyQueue => "network.custody_queue"
  | .storageAvailability => "storage.availability"
  | .storageReportedCapacity => "storage.reported_capacity"
  | .storageLatency => "storage.latency"
  | .storageService => "storage.service"
  | .storageOperationFailure => "storage.operation_failure"
  | .storageStallTimeout => "storage.stall_timeout"
  | .storageCompletionReorder => "storage.completion_reorder"
  | .storageDuplicateCompletion => "storage.duplicate_completion"
  | .storageReadTransform => "storage.read_transform"
  | .storageWriteDisposition => "storage.write_disposition"
  | .storagePersistenceOrder => "storage.persistence_order"
  | .storageVolatileCache => "storage.volatile_cache"
  | .storageVolatileCacheLoss => "storage.volatile_cache_loss"
  | .storageFlushDisposition => "storage.flush_disposition"
  | .storageMediaRange => "storage.media_range"
  | .storageFlashState => "storage.flash_state"
  | .storageControllerLifecycle => "storage.controller_lifecycle"
  | .storageArrayState => "storage.array_state"
  | .ninePResult => "ninep.result"
  | .ninePVisibility => "ninep.visibility"
  | .nodeLifecycle => "node.lifecycle"
  | .nodeHang => "node.hang"
  | .cpuService => "cpu.service"
  | .cpuVcpuState => "cpu.vcpu_state"
  | .cpuRegisterTransform => "cpu.register_transform"
  | .cpuInstructionTransform => "cpu.instruction_transform"
  | .cpuException => "cpu.exception"
  | .interruptDisposition => "interrupt.disposition"
  | .interruptStorm => "interrupt.storm"
  | .memoryMutation => "memory.mutation"
  | .memoryAccessTransform => "memory.access_transform"
  | .memoryEccEvent => "memory.ecc_event"
  | .memoryRegionState => "memory.region_state"
  | .memoryService => "memory.service"
  | .clockTransform => "clock.transform"
  | .clockSourceState => "clock.source_state"
  | .acceleratorLifecycle => "accelerator.lifecycle"
  | .acceleratorResultTransform => "accelerator.result_transform"
  | .acceleratorMemoryEvent => "accelerator.memory_event"
  | .acceleratorService => "accelerator.service"

/-- Exact lookup by canonical schema key matching Rust `EffectKind::from_key`. -/
def fromKey? : String → Option EffectKind
  | "network.availability" => some .networkAvailability
  | "network.flap" => some .networkFlap
  | "network.negotiated_mode" => some .networkNegotiatedMode
  | "network.profile_delta" => some .networkProfileDelta
  | "network.propagation_delay" => some .networkPropagationDelay
  | "network.access_delay" => some .networkAccessDelay
  | "network.jitter" => some .networkJitter
  | "network.service_curve" => some .networkServiceCurve
  | "network.token_bucket" => some .networkTokenBucket
  | "network.queue_policy" => some .networkQueuePolicy
  | "network.frame_loss" => some .networkFrameLoss
  | "network.burst_error_state" => some .networkBurstErrorState
  | "network.duplicate" => some .networkDuplicate
  | "network.reorder" => some .networkReorder
  | "network.payload_transform" => some .networkPayloadTransform
  | "network.detected_frame_error" => some .networkDetectedFrameError
  | "network.mtu" => some .networkMtu
  | "network.pause_backpressure" => some .networkPauseBackpressure
  | "network.recipient_subset" => some .networkRecipientSubset
  | "network.forwarder_lifecycle" => some .networkForwarderLifecycle
  | "network.forwarding_mutation" => some .networkForwardingMutation
  | "network.route_transition" => some .networkRouteTransition
  | "network.control_plane_service" => some .networkControlPlaneService
  | "network.firewall_disposition" => some .networkFirewallDisposition
  | "network.connection_state" => some .networkConnectionState
  | "network.shared_medium" => some .networkSharedMedium
  | "network.rf_channel" => some .networkRfChannel
  | "network.association" => some .networkAssociation
  | "network.control_result_transform" => some .networkControlResultTransform
  | "network.contact" => some .networkContact
  | "network.custody_queue" => some .networkCustodyQueue
  | "storage.availability" => some .storageAvailability
  | "storage.reported_capacity" => some .storageReportedCapacity
  | "storage.latency" => some .storageLatency
  | "storage.service" => some .storageService
  | "storage.operation_failure" => some .storageOperationFailure
  | "storage.stall_timeout" => some .storageStallTimeout
  | "storage.completion_reorder" => some .storageCompletionReorder
  | "storage.duplicate_completion" => some .storageDuplicateCompletion
  | "storage.read_transform" => some .storageReadTransform
  | "storage.write_disposition" => some .storageWriteDisposition
  | "storage.persistence_order" => some .storagePersistenceOrder
  | "storage.volatile_cache" => some .storageVolatileCache
  | "storage.volatile_cache_loss" => some .storageVolatileCacheLoss
  | "storage.flush_disposition" => some .storageFlushDisposition
  | "storage.media_range" => some .storageMediaRange
  | "storage.flash_state" => some .storageFlashState
  | "storage.controller_lifecycle" => some .storageControllerLifecycle
  | "storage.array_state" => some .storageArrayState
  | "ninep.result" => some .ninePResult
  | "ninep.visibility" => some .ninePVisibility
  | "node.lifecycle" => some .nodeLifecycle
  | "node.hang" => some .nodeHang
  | "cpu.service" => some .cpuService
  | "cpu.vcpu_state" => some .cpuVcpuState
  | "cpu.register_transform" => some .cpuRegisterTransform
  | "cpu.instruction_transform" => some .cpuInstructionTransform
  | "cpu.exception" => some .cpuException
  | "interrupt.disposition" => some .interruptDisposition
  | "interrupt.storm" => some .interruptStorm
  | "memory.mutation" => some .memoryMutation
  | "memory.access_transform" => some .memoryAccessTransform
  | "memory.ecc_event" => some .memoryEccEvent
  | "memory.region_state" => some .memoryRegionState
  | "memory.service" => some .memoryService
  | "clock.transform" => some .clockTransform
  | "clock.source_state" => some .clockSourceState
  | "accelerator.lifecycle" => some .acceleratorLifecycle
  | "accelerator.result_transform" => some .acceleratorResultTransform
  | "accelerator.memory_event" => some .acceleratorMemoryEvent
  | "accelerator.service" => some .acceleratorService
  | _ => none

/-- Complete executable admission descriptor matching Rust `EffectKind::descriptor`. -/
def descriptor : EffectKind → EffectDescriptor
  | .networkAvailability =>
    { key := .networkAvailability, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.admit, .resolve], lifetimes := [.persistent],
      composition := .outageOr, capability := "network.availability.v1",
      replayEvidence := ["old_state", "new_state", "direction", "queued_policy", "in_flight_policy"] }
  | .networkFlap =>
    { key := .networkFlap, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.boundary], lifetimes := [.stateMachine],
      composition := .stateMachine, capability := "network.flap.v1",
      replayEvidence := ["transition_sequence", "timer_state"] }
  | .networkNegotiatedMode =>
    { key := .networkNegotiatedMode, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.boundary], lifetimes := [.stateMachine],
      composition := .composite, capability := "network.negotiation.v1",
      replayEvidence := ["old_mode", "new_mode", "training_outcome"] }
  | .networkProfileDelta =>
    { key := .networkProfileDelta, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve], lifetimes := [.persistent],
      composition := .composite, capability := "network.profile.v1",
      replayEvidence := ["input_profile", "contributors", "resolved_profile_digest"] }
  | .networkPropagationDelay =>
    { key := .networkPropagationDelay, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve], lifetimes := [.persistent, .opportunity],
      composition := .checkedSum, capability := "network.propagation.v1",
      replayEvidence := ["range_input", "delay_nanos"] }
  | .networkAccessDelay =>
    { key := .networkAccessDelay, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve], lifetimes := [.opportunity],
      composition := .checkedSum, capability := "network.access-delay.v1",
      replayEvidence := ["delay_nanos", "cause"] }
  | .networkJitter =>
    { key := .networkJitter, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve], lifetimes := [.opportunity],
      composition := .checkedSum, capability := "network.jitter.v1",
      replayEvidence := ["draw_key", "draw_value"] }
  | .networkServiceCurve =>
    { key := .networkServiceCurve, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.queue], lifetimes := [.persistent],
      composition := .minimum, capability := "network.service-curve.v1",
      replayEvidence := ["service_intervals", "integration_ledger"] }
  | .networkTokenBucket =>
    { key := .networkTokenBucket, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.queue], lifetimes := [.persistent, .stateMachine],
      composition := .minimum, capability := "network.token-bucket.v1",
      replayEvidence := ["tokens_before", "tokens_after", "refill_coordinate"] }
  | .networkQueuePolicy =>
    { key := .networkQueuePolicy, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.admit, .queue], lifetimes := [.persistent, .stateMachine],
      composition := .conflict, capability := "network.queue.v1",
      replayEvidence := ["occupancy", "selected_class", "overflow_decision"] }
  | .networkFrameLoss =>
    { key := .networkFrameLoss, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve, .deliver], lifetimes := [.opportunity],
      composition := .independentHazards, capability := "network.frame-loss.v1",
      replayEvidence := ["frame_id", "decisions", "loss_cause"] }
  | .networkBurstErrorState =>
    { key := .networkBurstErrorState, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve], lifetimes := [.stateMachine],
      composition := .conflict, capability := "network.burst-errors.v1",
      replayEvidence := ["prior_state", "new_state", "decision_keys"] }
  | .networkDuplicate =>
    { key := .networkDuplicate, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.deliver], lifetimes := [.opportunity],
      composition := .checkedSum, capability := "network.duplicate.v1",
      replayEvidence := ["copy_ids", "delivery_coordinates"] }
  | .networkReorder =>
    { key := .networkReorder, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.deliver], lifetimes := [.opportunity],
      composition := .composite, capability := "network.reorder.v1",
      replayEvidence := ["original_order", "resolved_order", "shifts"] }
  | .networkPayloadTransform =>
    { key := .networkPayloadTransform, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve], lifetimes := [.opportunity],
      composition := .orderedTransform, capability := "network.payload-transform.v1",
      replayEvidence := ["selectors", "before_digest", "after_digest"] }
  | .networkDetectedFrameError =>
    { key := .networkDetectedFrameError, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve], lifetimes := [.opportunity],
      composition := .severity, capability := "network.detected-error.v1",
      replayEvidence := ["syndrome", "error_class", "receiver_action"] }
  | .networkMtu =>
    { key := .networkMtu, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.admit], lifetimes := [.persistent],
      composition := .composite, capability := "network.mtu.v1",
      replayEvidence := ["original_size", "disposition"] }
  | .networkPauseBackpressure =>
    { key := .networkPauseBackpressure, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.queue], lifetimes := [.persistent, .stateMachine],
      composition := .stateMachine, capability := "network.backpressure.v1",
      replayEvidence := ["queue", "service_suspension_ledger"] }
  | .networkRecipientSubset =>
    { key := .networkRecipientSubset, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.deliver], lifetimes := [.opportunity],
      composition := .orderedTransform, capability := "network.recipient-subset.v1",
      replayEvidence := ["candidate_ids", "delivered_ids"] }
  | .networkForwarderLifecycle =>
    { key := .networkForwarderLifecycle, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.boundary], lifetimes := [.impulse, .stateMachine],
      composition := .severity, capability := "network.forwarder-lifecycle.v1",
      replayEvidence := ["old_state", "new_state", "lost_data", "preserved_data"] }
  | .networkForwardingMutation =>
    { key := .networkForwardingMutation, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve], lifetimes := [.persistent, .impulse],
      composition := .orderedTransform, capability := "network.forwarding-mutation.v1",
      replayEvidence := ["lookup_inputs", "entry_before", "entry_after", "chosen_hop"] }
  | .networkRouteTransition =>
    { key := .networkRouteTransition, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.boundary, .resolve], lifetimes := [.stateMachine],
      composition := .stateMachine, capability := "network.route-transition.v1",
      replayEvidence := ["old_path", "new_path", "cause", "convergence", "traffic_treatment"] }
  | .networkControlPlaneService =>
    { key := .networkControlPlaneService, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_CONTROL_TARGETS, phases := [.boundary], lifetimes := [.persistent, .stateMachine],
      composition := .minimum, capability := "network.control-plane.v1",
      replayEvidence := ["queued_events", "applied_transitions"] }
  | .networkFirewallDisposition =>
    { key := .networkFirewallDisposition, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.admit], lifetimes := [.opportunity, .stateMachine],
      composition := .severity, capability := "network.firewall.v1",
      replayEvidence := ["rule_trace", "state_transition"] }
  | .networkConnectionState =>
    { key := .networkConnectionState, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve], lifetimes := [.stateMachine],
      composition := .stateMachine, capability := "network.connection-state.v1",
      replayEvidence := ["entry_before", "entry_after", "resolved_result"] }
  | .networkSharedMedium =>
    { key := .networkSharedMedium, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_MEDIUM_TARGETS, phases := [.admit, .queue, .resolve], lifetimes := [.persistent, .stateMachine],
      composition := .conflict, capability := "network.shared-medium.v1",
      replayEvidence := ["contenders", "allocation", "collision", "capture", "service"] }
  | .networkRfChannel =>
    { key := .networkRfChannel, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.resolve], lifetimes := [.persistent, .opportunity],
      composition := .composite, capability := "network.rf-channel.v1",
      replayEvidence := ["geometry", "fields", "power", "resolved_profile"] }
  | .networkAssociation =>
    { key := .networkAssociation, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_ATTACHMENT_TARGETS, phases := [.boundary], lifetimes := [.stateMachine],
      composition := .conflict, capability := "network.association.v1",
      replayEvidence := ["candidates", "timers", "old_attachment", "new_attachment", "traffic_policy"] }
  | .networkControlResultTransform =>
    { key := .networkControlResultTransform, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_CONTROL_TARGETS, phases := [.resolve], lifetimes := [.opportunity],
      composition := .orderedTransform, capability := "network.control-result-transform.v1",
      replayEvidence := ["request", "result_before", "result_after"] }
  | .networkContact =>
    { key := .networkContact, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.boundary, .resolve], lifetimes := [.stateMachine],
      composition := .outageOr, capability := "network.contact.v1",
      replayEvidence := ["contact_interval", "range", "beam", "gateway"] }
  | .networkCustodyQueue =>
    { key := .networkCustodyQueue, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .network,
      targets := NETWORK_TARGETS, phases := [.queue], lifetimes := [.persistent, .stateMachine],
      composition := .conflict, capability := "network.custody.v1",
      replayEvidence := ["bundle_id", "custody_transitions", "drops", "next_contact"] }
  | .storageAvailability =>
    { key := .storageAvailability, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.admit], lifetimes := [.persistent, .stateMachine],
      composition := .severity, capability := "storage.availability.v1",
      replayEvidence := ["old_state", "new_state", "rejected_operation"] }
  | .storageReportedCapacity =>
    { key := .storageReportedCapacity, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.produce, .admit], lifetimes := [.persistent],
      composition := .composite, capability := "storage.capacity.v1",
      replayEvidence := ["old_length", "new_length", "affected_ranges"] }
  | .storageLatency =>
    { key := .storageLatency, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.resolve, .deliver], lifetimes := [.opportunity],
      composition := .checkedSum, capability := "storage.latency.v1",
      replayEvidence := ["component_delays", "jitter_draw"] }
  | .storageService =>
    { key := .storageService, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.queue], lifetimes := [.persistent, .stateMachine],
      composition := .minimum, capability := "storage.service.v1",
      replayEvidence := ["service_ledger", "queue_ledger"] }
  | .storageOperationFailure =>
    { key := .storageOperationFailure, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.resolve, .persist], lifetimes := [.opportunity],
      composition := .severity, capability := "storage.failure.v1",
      replayEvidence := ["decision", "status"] }
  | .storageStallTimeout =>
    { key := .storageStallTimeout, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.resolve], lifetimes := [.opportunity, .stateMachine],
      composition := .composite, capability := "storage.stall.v1",
      replayEvidence := ["wait_coordinate", "recovery_coordinate", "timeout_coordinate"] }
  | .storageCompletionReorder =>
    { key := .storageCompletionReorder, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.deliver], lifetimes := [.opportunity],
      composition := .composite, capability := "storage.reorder.v1",
      replayEvidence := ["original_order", "resolved_order"] }
  | .storageDuplicateCompletion =>
    { key := .storageDuplicateCompletion, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.deliver], lifetimes := [.opportunity],
      composition := .checkedSum, capability := "storage.duplicate.v1",
      replayEvidence := ["duplicate_ids", "guest_disposition"] }
  | .storageReadTransform =>
    { key := .storageReadTransform, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.resolve], lifetimes := [.opportunity],
      composition := .orderedTransform, capability := "storage.read-transform.v1",
      replayEvidence := ["source_version", "source_range", "before_digest", "after_digest"] }
  | .storageWriteDisposition =>
    { key := .storageWriteDisposition, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.persist], lifetimes := [.opportunity],
      composition := .conflict, capability := "storage.write-disposition.v1",
      replayEvidence := ["intended_range", "applied_range", "bytes", "durability"] }
  | .storagePersistenceOrder =>
    { key := .storagePersistenceOrder, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.persist], lifetimes := [.persistent, .opportunity],
      composition := .composite, capability := "storage.persistence-order.v1",
      replayEvidence := ["volatile_sequence", "durable_sequence"] }
  | .storageVolatileCache =>
    { key := .storageVolatileCache, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := BLOCK_TARGETS, phases := [.persist], lifetimes := [.persistent],
      composition := .conflict, capability := "storage.volatile-cache.v1",
      replayEvidence := ["cache_entries", "evicted_entries", "durable_frontier_before", "durable_frontier_after"] }
  | .storageVolatileCacheLoss =>
    { key := .storageVolatileCacheLoss, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := BLOCK_TARGETS, phases := [.boundary], lifetimes := [.impulse],
      composition := .orderedTransform, capability := "storage.volatile-cache-loss.v1",
      replayEvidence := ["entry_set_digest", "eligible_entries", "selected_entries", "protected_entries", "durable_frontier_before", "durable_frontier_after"] }
  | .storageFlushDisposition =>
    { key := .storageFlushDisposition, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.persist], lifetimes := [.opportunity],
      composition := .severity, capability := "storage.flush.v1",
      replayEvidence := ["requested_barrier", "reported_status", "actual_durable_frontier"] }
  | .storageMediaRange =>
    { key := .storageMediaRange, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.resolve, .persist], lifetimes := [.persistent, .stateMachine],
      composition := .orderedTransform, capability := "storage.media-range.v1",
      replayEvidence := ["resolved_range", "range_state", "thresholds"] }
  | .storageFlashState =>
    { key := .storageFlashState, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.persist], lifetimes := [.persistent, .stateMachine],
      composition := .stateMachine, capability := "storage.flash.v1",
      replayEvidence := ["counters", "environment_inputs", "changed_cells"] }
  | .storageControllerLifecycle =>
    { key := .storageControllerLifecycle, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.boundary], lifetimes := [.stateMachine],
      composition := .severity, capability := "storage.controller.v1",
      replayEvidence := ["old_controller", "new_controller", "queues", "namespaces", "paths"] }
  | .storageArrayState =>
    { key := .storageArrayState, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := STORAGE_TARGETS, phases := [.resolve, .persist], lifetimes := [.stateMachine],
      composition := .composite, capability := "storage.array.v1",
      replayEvidence := ["selected_members", "degraded_state", "rebuild_state", "durability"] }
  | .ninePResult =>
    { key := .ninePResult, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := NINEP_TARGETS, phases := [.resolve], lifetimes := [.opportunity],
      composition := .severity, capability := "ninep.result.v1",
      replayEvidence := ["request", "response", "error"] }
  | .ninePVisibility =>
    { key := .ninePVisibility, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .storage,
      targets := NINEP_TARGETS, phases := [.persist, .visibility, .deliver], lifetimes := [.stateMachine],
      composition := .composite, capability := "ninep.visibility.v1",
      replayEvidence := ["committed_frontier", "visible_frontier", "lookup_result"] }
  | .nodeLifecycle =>
    { key := .nodeLifecycle, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := NODE_TARGETS, phases := [.boundary], lifetimes := [.impulse, .stateMachine],
      composition := .severity, capability := "qemu.node.lifecycle.v1",
      replayEvidence := ["backend_acknowledgement", "old_run_state", "new_run_state", "state_loss"] }
  | .nodeHang =>
    { key := .nodeHang, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := NODE_HANG_TARGETS, phases := [.boundary, .run], lifetimes := [.persistent],
      composition := .outageOr, capability := "qemu.node.hang.v1",
      replayEvidence := ["progress_counters", "recovery"] }
  | .cpuService =>
    { key := .cpuService, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := CPU_SERVICE_TARGETS, phases := [.run], lifetimes := [.persistent, .stateMachine],
      composition := .minimum, capability := "qemu.cpu.service.v1",
      replayEvidence := ["retired_budget", "service_ledger", "vcpu_schedule"] }
  | .cpuVcpuState =>
    { key := .cpuVcpuState, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := VCPU_TARGETS, phases := [.boundary], lifetimes := [.stateMachine],
      composition := .severity, capability := "qemu.cpu.vcpu-state.v1",
      replayEvidence := ["round_robin_cursor", "topology", "run_state"] }
  | .cpuRegisterTransform =>
    { key := .cpuRegisterTransform, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := REGISTER_TARGETS, phases := [.beforeInstruction, .afterInstruction, .boundary],
      lifetimes := [.persistent, .opportunity, .impulse],
      composition := .orderedTransform, capability := "qemu.register.mutate.v1",
      replayEvidence := ["manifest_digest", "cpu_model_digest", "resolved_register", "vcpu_rr_cursor", "before_value", "after_value", "performed_side_effects", "execution_fingerprint", "icount"] }
  | .cpuInstructionTransform =>
    { key := .cpuInstructionTransform, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := VCPU_TARGETS, phases := [.beforeInstruction, .afterInstruction], lifetimes := [.opportunity],
      composition := .conflict, capability := "qemu.cpu.instruction-transform.v1",
      replayEvidence := ["instruction", "operands", "results", "pc", "state_digest"] }
  | .cpuException =>
    { key := .cpuException, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := VCPU_TARGETS, phases := [.beforeInstruction, .afterInstruction, .boundary], lifetimes := [.impulse],
      composition := .severity, capability := "qemu.cpu.exception.v1",
      replayEvidence := ["exception", "architecture_acknowledgement"] }
  | .interruptDisposition =>
    { key := .interruptDisposition, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := INTERRUPT_TARGETS, phases := [.raise, .route, .interruptDeliver],
      lifetimes := [.opportunity, .stateMachine],
      composition := .orderedTransform, capability := "qemu.interrupt.control.v1",
      replayEvidence := ["source", "target", "vector", "original_deliveries", "final_deliveries"] }
  | .interruptStorm =>
    { key := .interruptStorm, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := INTERRUPT_TARGETS, phases := [.raise], lifetimes := [.stateMachine],
      composition := .composite, capability := "qemu.interrupt.storm.v1",
      replayEvidence := ["event_sequence", "acknowledgements"] }
  | .memoryMutation =>
    { key := .memoryMutation, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := MEMORY_TARGETS, phases := [.boundary], lifetimes := [.impulse],
      composition := .orderedTransform, capability := "qemu.memory.mutate.v1",
      replayEvidence := ["translation", "before_bytes", "after_bytes", "dirty_tracking", "icount"] }
  | .memoryAccessTransform =>
    { key := .memoryAccessTransform, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := MEMORY_TARGETS, phases := [.fetch, .load, .store, .dmaRead, .dmaWrite, .pageTableWalk],
      lifetimes := [.persistent, .opportunity],
      composition := .orderedTransform, capability := "qemu.memory.access-transform.v1",
      replayEvidence := ["access", "before_bytes", "after_bytes", "outcome", "range_state", "page_table_walk"] }
  | .memoryEccEvent =>
    { key := .memoryEccEvent, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := MEMORY_TARGETS, phases := [.fetch, .load, .store, .dmaRead, .dmaWrite, .pageTableWalk, .boundary],
      lifetimes := [.impulse, .opportunity],
      composition := .severity, capability := "qemu.memory.ecc-event.v1",
      replayEvidence := ["platform_record", "exception", "acknowledgement"] }
  | .memoryRegionState =>
    { key := .memoryRegionState, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := MEMORY_TARGETS, phases := [.fetch, .load, .store, .dmaRead, .dmaWrite, .pageTableWalk, .refresh],
      lifetimes := [.persistent, .stateMachine],
      composition := .orderedTransform, capability := "qemu.memory.region-state.v1",
      replayEvidence := ["counters", "aggressor_rows", "victim_rows", "changed_bits", "outcomes"] }
  | .memoryService =>
    { key := .memoryService, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := MEMORY_TARGETS, phases := [.fetch, .load, .store, .dmaRead, .dmaWrite, .pageTableWalk, .queue],
      lifetimes := [.persistent, .stateMachine],
      composition := .composite, capability := "qemu.memory.service.v3",
      replayEvidence := ["access_service_ledger", "page_table_walk"] }
  | .clockTransform =>
    { key := .clockTransform, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := CLOCK_TARGETS, phases := [.clockRead, .arm, .fire], lifetimes := [.persistent, .impulse],
      composition := .composite, capability := "qemu.clock.transform.v1",
      replayEvidence := ["raw_value", "transformed_value", "timer_consequences", "state"] }
  | .clockSourceState =>
    { key := .clockSourceState, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := CLOCK_TARGETS, phases := [.sourceSwitch, .synchronize], lifetimes := [.stateMachine],
      composition := .conflict, capability := "qemu.clock.source-state.v1",
      replayEvidence := ["old_source", "new_source", "offset", "rate", "timer_rearm"] }
  | .acceleratorLifecycle =>
    { key := .acceleratorLifecycle, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := ACCELERATOR_TARGETS, phases := [.boundary, .submit], lifetimes := [.stateMachine],
      composition := .severity, capability := "qemu.accelerator.lifecycle.v1",
      replayEvidence := ["enumeration_state", "run_state", "queue_treatment"] }
  | .acceleratorResultTransform =>
    { key := .acceleratorResultTransform, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := ACCELERATOR_TARGETS, phases := [.execute, .complete], lifetimes := [.opportunity],
      composition := .orderedTransform, capability := "qemu.accelerator.result-transform.v1",
      replayEvidence := ["job_id", "before_digest", "after_digest"] }
  | .acceleratorMemoryEvent =>
    { key := .acceleratorMemoryEvent, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := ACCELERATOR_TARGETS, phases := [.acceleratorMemoryAccess, .boundary], lifetimes := [.opportunity, .impulse],
      composition := .severity, capability := "qemu.accelerator.memory-event.v1",
      replayEvidence := ["device_memory", "guest_driver_outcome"] }
  | .acceleratorService =>
    { key := .acceleratorService, semanticVersion := EFFECT_SEMANTIC_VERSION, adapter := .node,
      targets := ACCELERATOR_TARGETS, phases := [.execute, .queue], lifetimes := [.persistent, .stateMachine],
      composition := .minimum, capability := "qemu.accelerator.service.v1",
      replayEvidence := ["queue_ledger", "job_service_ledger"] }

/-- Reports whether `target` and `phase` are legal for this effect. -/
def accepts (k : EffectKind) (target : FaultTargetKind) (phase : FaultPhase) : Bool :=
  let d := k.descriptor
  d.targets.contains target && d.phases.contains phase

end EffectKind

/-! ## Closed 67-element `FaultOperation` catalog -/

/-- Closed set of adapter operations that expose fault opportunities.
Matches `FaultOperation` in `opportunity.rs`. -/
inductive FaultOperation where
  -- 22 Network operations
  | networkTransmit
  | networkReceive
  | networkContend
  | networkAllocate
  | networkEnqueue
  | networkServe
  | networkDequeue
  | networkLearn
  | networkLookup
  | networkRoute
  | networkTranslate
  | networkEncapsulate
  | networkSelect
  | networkTraverse
  | networkChange
  | networkDiscover
  | networkAuthenticate
  | networkAssociate
  | networkHandoff
  | networkAcquire
  | networkCustody
  | networkTeardown
  -- 13 Storage operations
  | storageRead
  | storageWrite
  | storageFlush
  | storageDiscard
  | storageGetLength
  | storageReset
  | storageErase
  | storageRefresh
  | storageAdmit
  | storageSubmit
  | storageComplete
  | storageEnumerate
  | storageRebuild
  -- 32 Node / QEMU operations
  | nodeBoot
  | nodeRun
  | nodePause
  | nodeReset
  | nodeStop
  | nodeResume
  | cpuInstruction
  | cpuException
  | cpuHalt
  | registerAccess
  | memoryFetch
  | memoryLoad
  | memoryStore
  | memoryDmaRead
  | memoryDmaWrite
  | memoryPageTableWalk
  | memoryRefresh
  | interruptRaise
  | interruptRoute
  | interruptAcknowledge
  | interruptDeliver
  | interruptReturn
  | clockRead
  | clockArm
  | clockFire
  | clockSynchronize
  | clockSourceSwitch
  | acceleratorSubmit
  | acceleratorExecute
  | acceleratorComplete
  | acceleratorMemoryAccess
  | acceleratorReset
  deriving BEq, DecidableEq, Repr, Ord

namespace FaultOperation

/-- All 67 registered operations in canonical adapter order. -/
def all : List FaultOperation :=
  [ .networkTransmit, .networkReceive, .networkContend, .networkAllocate,
    .networkEnqueue, .networkServe, .networkDequeue, .networkLearn,
    .networkLookup, .networkRoute, .networkTranslate, .networkEncapsulate,
    .networkSelect, .networkTraverse, .networkChange, .networkDiscover,
    .networkAuthenticate, .networkAssociate, .networkHandoff, .networkAcquire,
    .networkCustody, .networkTeardown,
    .storageRead, .storageWrite, .storageFlush, .storageDiscard,
    .storageGetLength, .storageReset, .storageErase, .storageRefresh,
    .storageAdmit, .storageSubmit, .storageComplete, .storageEnumerate,
    .storageRebuild,
    .nodeBoot, .nodeRun, .nodePause, .nodeReset, .nodeStop, .nodeResume,
    .cpuInstruction, .cpuException, .cpuHalt, .registerAccess,
    .memoryFetch, .memoryLoad, .memoryStore, .memoryDmaRead, .memoryDmaWrite,
    .memoryPageTableWalk, .memoryRefresh,
    .interruptRaise, .interruptRoute, .interruptAcknowledge, .interruptDeliver,
    .interruptReturn,
    .clockRead, .clockArm, .clockFire, .clockSynchronize, .clockSourceSwitch,
    .acceleratorSubmit, .acceleratorExecute, .acceleratorComplete,
    .acceleratorMemoryAccess, .acceleratorReset ]

/-- Owning production adapter for this operation. -/
def adapter : FaultOperation → FaultAdapter
  | .networkTransmit | .networkReceive | .networkContend | .networkAllocate
  | .networkEnqueue | .networkServe | .networkDequeue | .networkLearn
  | .networkLookup | .networkRoute | .networkTranslate | .networkEncapsulate
  | .networkSelect | .networkTraverse | .networkChange | .networkDiscover
  | .networkAuthenticate | .networkAssociate | .networkHandoff | .networkAcquire
  | .networkCustody | .networkTeardown => .network
  | .storageRead | .storageWrite | .storageFlush | .storageDiscard
  | .storageGetLength | .storageReset | .storageErase | .storageRefresh
  | .storageAdmit | .storageSubmit | .storageComplete | .storageEnumerate
  | .storageRebuild => .storage
  | .nodeBoot | .nodeRun | .nodePause | .nodeReset | .nodeStop | .nodeResume
  | .cpuInstruction | .cpuException | .cpuHalt | .registerAccess
  | .memoryFetch | .memoryLoad | .memoryStore | .memoryDmaRead | .memoryDmaWrite
  | .memoryPageTableWalk | .memoryRefresh
  | .interruptRaise | .interruptRoute | .interruptAcknowledge | .interruptDeliver
  | .interruptReturn
  | .clockRead | .clockArm | .clockFire | .clockSynchronize | .clockSourceSwitch
  | .acceleratorSubmit | .acceleratorExecute | .acceleratorComplete
  | .acceleratorMemoryAccess | .acceleratorReset => .node

/-- Exact canonical schema spelling matching Rust `FaultOperation::as_str`. -/
def asStr : FaultOperation → String
  | .networkTransmit => "network_transmit"
  | .networkReceive => "network_receive"
  | .networkContend => "network_contend"
  | .networkAllocate => "network_allocate"
  | .networkEnqueue => "network_enqueue"
  | .networkServe => "network_serve"
  | .networkDequeue => "network_dequeue"
  | .networkLearn => "network_learn"
  | .networkLookup => "network_lookup"
  | .networkRoute => "network_route"
  | .networkTranslate => "network_translate"
  | .networkEncapsulate => "network_encapsulate"
  | .networkSelect => "network_select"
  | .networkTraverse => "network_traverse"
  | .networkChange => "network_change"
  | .networkDiscover => "network_discover"
  | .networkAuthenticate => "network_authenticate"
  | .networkAssociate => "network_associate"
  | .networkHandoff => "network_handoff"
  | .networkAcquire => "network_acquire"
  | .networkCustody => "network_custody"
  | .networkTeardown => "network_teardown"
  | .storageRead => "storage_read"
  | .storageWrite => "storage_write"
  | .storageFlush => "storage_flush"
  | .storageDiscard => "storage_discard"
  | .storageGetLength => "storage_get_length"
  | .storageReset => "storage_reset"
  | .storageErase => "storage_erase"
  | .storageRefresh => "storage_refresh"
  | .storageAdmit => "storage_admit"
  | .storageSubmit => "storage_submit"
  | .storageComplete => "storage_complete"
  | .storageEnumerate => "storage_enumerate"
  | .storageRebuild => "storage_rebuild"
  | .nodeBoot => "node_boot"
  | .nodeRun => "node_run"
  | .nodePause => "node_pause"
  | .nodeReset => "node_reset"
  | .nodeStop => "node_stop"
  | .nodeResume => "node_resume"
  | .cpuInstruction => "cpu_instruction"
  | .cpuException => "cpu_exception"
  | .cpuHalt => "cpu_halt"
  | .registerAccess => "register_access"
  | .memoryFetch => "memory_fetch"
  | .memoryLoad => "memory_load"
  | .memoryStore => "memory_store"
  | .memoryDmaRead => "memory_dma_read"
  | .memoryDmaWrite => "memory_dma_write"
  | .memoryPageTableWalk => "memory_page_table_walk"
  | .memoryRefresh => "memory_refresh"
  | .interruptRaise => "interrupt_raise"
  | .interruptRoute => "interrupt_route"
  | .interruptAcknowledge => "interrupt_acknowledge"
  | .interruptDeliver => "interrupt_deliver"
  | .interruptReturn => "interrupt_return"
  | .clockRead => "clock_read"
  | .clockArm => "clock_arm"
  | .clockFire => "clock_fire"
  | .clockSynchronize => "clock_synchronize"
  | .clockSourceSwitch => "clock_source_switch"
  | .acceleratorSubmit => "accelerator_submit"
  | .acceleratorExecute => "accelerator_execute"
  | .acceleratorComplete => "accelerator_complete"
  | .acceleratorMemoryAccess => "accelerator_memory_access"
  | .acceleratorReset => "accelerator_reset"

/-- Exact reverse lookup from canonical operation spelling. -/
def fromStr? : String → Option FaultOperation
  | "network_transmit" => some .networkTransmit
  | "network_receive" => some .networkReceive
  | "network_contend" => some .networkContend
  | "network_allocate" => some .networkAllocate
  | "network_enqueue" => some .networkEnqueue
  | "network_serve" => some .networkServe
  | "network_dequeue" => some .networkDequeue
  | "network_learn" => some .networkLearn
  | "network_lookup" => some .networkLookup
  | "network_route" => some .networkRoute
  | "network_translate" => some .networkTranslate
  | "network_encapsulate" => some .networkEncapsulate
  | "network_select" => some .networkSelect
  | "network_traverse" => some .networkTraverse
  | "network_change" => some .networkChange
  | "network_discover" => some .networkDiscover
  | "network_authenticate" => some .networkAuthenticate
  | "network_associate" => some .networkAssociate
  | "network_handoff" => some .networkHandoff
  | "network_acquire" => some .networkAcquire
  | "network_custody" => some .networkCustody
  | "network_teardown" => some .networkTeardown
  | "storage_read" => some .storageRead
  | "storage_write" => some .storageWrite
  | "storage_flush" => some .storageFlush
  | "storage_discard" => some .storageDiscard
  | "storage_get_length" => some .storageGetLength
  | "storage_reset" => some .storageReset
  | "storage_erase" => some .storageErase
  | "storage_refresh" => some .storageRefresh
  | "storage_admit" => some .storageAdmit
  | "storage_submit" => some .storageSubmit
  | "storage_complete" => some .storageComplete
  | "storage_enumerate" => some .storageEnumerate
  | "storage_rebuild" => some .storageRebuild
  | "node_boot" => some .nodeBoot
  | "node_run" => some .nodeRun
  | "node_pause" => some .nodePause
  | "node_reset" => some .nodeReset
  | "node_stop" => some .nodeStop
  | "node_resume" => some .nodeResume
  | "cpu_instruction" => some .cpuInstruction
  | "cpu_exception" => some .cpuException
  | "cpu_halt" => some .cpuHalt
  | "register_access" => some .registerAccess
  | "memory_fetch" => some .memoryFetch
  | "memory_load" => some .memoryLoad
  | "memory_store" => some .memoryStore
  | "memory_dma_read" => some .memoryDmaRead
  | "memory_dma_write" => some .memoryDmaWrite
  | "memory_page_table_walk" => some .memoryPageTableWalk
  | "memory_refresh" => some .memoryRefresh
  | "interrupt_raise" => some .interruptRaise
  | "interrupt_route" => some .interruptRoute
  | "interrupt_acknowledge" => some .interruptAcknowledge
  | "interrupt_deliver" => some .interruptDeliver
  | "interrupt_return" => some .interruptReturn
  | "clock_read" => some .clockRead
  | "clock_arm" => some .clockArm
  | "clock_fire" => some .clockFire
  | "clock_synchronize" => some .clockSynchronize
  | "clock_source_switch" => some .clockSourceSwitch
  | "accelerator_submit" => some .acceleratorSubmit
  | "accelerator_execute" => some .acceleratorExecute
  | "accelerator_complete" => some .acceleratorComplete
  | "accelerator_memory_access" => some .acceleratorMemoryAccess
  | "accelerator_reset" => some .acceleratorReset
  | _ => none

end FaultOperation

/-! ## `ResolvedFaultTarget`, `FaultCoordinate`, `OpportunityPayload`, and `FaultOpportunity` -/

/-- Canonical length-prefixed text fragment matching `opportunity.rs::push_text`. -/
def pushText (material value : String) : String :=
  material ++ toString value.toUTF8.size ++ ":" ++ value ++ ";"

/-- Canonical decimal `u64` fragment matching `opportunity.rs::push_u64`. -/
def pushU64 (material : String) (value : UInt64) : String :=
  material ++ toString value.toNat ++ ";"

/-- Canonical optional `u64` fragment matching `opportunity.rs::push_optional_u64`. -/
def pushOptionalU64 (material : String) : Option UInt64 → String
  | some v => pushU64 (material ++ "some;") v
  | none => material ++ "none;"

/-- Canonical 32-byte hash fragment (`64:<hex>;`). -/
def pushHash (material : String) (hash : MaterialHash) : String :=
  pushText material hash.toHex

/-- Fully resolved, capability-checked target identity (all 20 kinds).
Matches `ResolvedFaultTarget` in `opportunity.rs`. -/
inductive ResolvedFaultTarget where
  | networkInterface (endpoint interface : String)
  | networkSegment (segment : String) (direction : FaultDirection)
  | networkMedium (medium resource : String)
  | networkQueue (owner queue : String)
  | networkForwarder (forwarder : String)
  | networkPath (pathVersion : String) (direction : FaultDirection)
  | networkAttachment (endpoint interface attachment : String)
  | networkContact (plan endpointA endpointB contact : String)
  | blockDevice (device : MaterialHash)
  | blockRange (device : MaterialHash) (startByte lengthBytes : UInt64)
  | storageController (controller namespaceOrPath : String)
  | storageArray (array memberOrPath : String)
  | ninePDevice (device : MaterialHash)
  | node (node : String)
  | vcpu (node : String) (vcpu : UInt32)
  | register (node : String) (vcpu : UInt32) (architecture register : String)
      (firstBit bitCount : UInt16)
  | memoryRange (node addressSpace : String) (guestAddress : UInt64)
      (vcpu : Option UInt32) (lengthBytes : UInt64)
  | interrupt (node controller source : String) (targetVcpu vector : UInt32)
  | clockSource (node source : String)
  | accelerator (node device : String)
  deriving BEq, DecidableEq, Repr

/-- Validation error for targets and opportunities. -/
inductive OpportunityError where
  | invalidId (value : String)
  | invalidTarget (kind : FaultTargetKind)
  | adapterMismatch (target operation : FaultAdapter)
  | invalidPayload
  deriving BEq, DecidableEq, Repr

namespace ResolvedFaultTarget

/-- Returns the registered target kind. -/
def kind : ResolvedFaultTarget → FaultTargetKind
  | .networkInterface .. => .networkInterface
  | .networkSegment .. => .networkSegment
  | .networkMedium .. => .networkMedium
  | .networkQueue .. => .networkQueue
  | .networkForwarder .. => .networkForwarder
  | .networkPath .. => .networkPath
  | .networkAttachment .. => .networkAttachment
  | .networkContact .. => .networkContact
  | .blockDevice .. => .blockDevice
  | .blockRange .. => .blockRange
  | .storageController .. => .storageController
  | .storageArray .. => .storageArray
  | .ninePDevice .. => .ninePDevice
  | .node .. => .node
  | .vcpu .. => .vcpu
  | .register .. => .register
  | .memoryRange .. => .memoryRange
  | .interrupt .. => .interrupt
  | .clockSource .. => .clockSource
  | .accelerator .. => .accelerator

private def checkIds (ids : List String) : Except OpportunityError Unit :=
  ids.forM fun s =>
    if validFaultObjectId s then .ok () else .error (.invalidId s)

/-- Validates identifier, range, direction, and ordering invariants matching
`ResolvedFaultTarget::validate` in `opportunity.rs`. -/
def validate (t : ResolvedFaultTarget) : Except OpportunityError Unit :=
  match t with
  | .networkInterface e i => checkIds [e, i]
  | .networkSegment seg dir => do
    checkIds [seg]
    if dir != .aToB && dir != .bToA then
      throw (.invalidTarget .networkSegment)
  | .networkMedium m r => checkIds [m, r]
  | .networkQueue o q => checkIds [o, q]
  | .networkForwarder f => checkIds [f]
  | .networkPath p dir => do
    checkIds [p]
    if dir != .aToB && dir != .bToA then
      throw (.invalidTarget .networkPath)
  | .networkAttachment e i a => checkIds [e, i, a]
  | .networkContact plan a b c => do
    checkIds [plan, a, b, c]
    if !(a < b) then
      throw (.invalidTarget .networkContact)
  | .blockDevice dev =>
    if dev.bytes.size == 32 then .ok () else .error (.invalidTarget .blockDevice)
  | .blockRange dev start len =>
    if dev.bytes.size != 32 || len == 0 || start.toNat + len.toNat > U64_MAX_NAT then
      .error (.invalidTarget .blockRange)
    else
      .ok ()
  | .storageController c n => checkIds [c, n]
  | .storageArray a m => checkIds [a, m]
  | .ninePDevice dev =>
    if dev.bytes.size == 32 then .ok () else .error (.invalidTarget .ninePDevice)
  | .node n => checkIds [n]
  | .vcpu n _ => checkIds [n]
  | .register n _ arch reg firstBit bitCount => do
    checkIds [n, arch, reg]
    if bitCount == 0 || firstBit.toNat + bitCount.toNat > U16_MAX_NAT then
      throw (.invalidTarget .register)
  | .memoryRange n addrSpace addr vcpuOpt len => do
    checkIds [n, addrSpace]
    if len == 0 || addr.toNat + len.toNat > U64_MAX_NAT then
      throw (.invalidTarget .memoryRange)
    match addrSpace, vcpuOpt with
    | "gpa", none => .ok ()
    | "gva", some _ => .ok ()
    | _, _ => .error (.invalidTarget .memoryRange)
  | .interrupt n c s _ _ => checkIds [n, c, s]
  | .clockSource n s => checkIds [n, s]
  | .accelerator n d => checkIds [n, d]

/-- Exact canonical target material matching `opportunity/target_canonical.rs`. -/
def canonicalMaterial (t : ResolvedFaultTarget) : String :=
  let prefixStr := t.kind.asStr ++ ":"
  match t with
  | .networkInterface e i =>
    pushText (pushText prefixStr e) i
  | .networkSegment seg dir =>
    pushText (pushText prefixStr seg) dir.asStr
  | .networkMedium m r =>
    pushText (pushText prefixStr m) r
  | .networkQueue o q =>
    pushText (pushText prefixStr o) q
  | .networkForwarder f =>
    pushText prefixStr f
  | .networkPath p dir =>
    pushText (pushText prefixStr p) dir.asStr
  | .networkAttachment e i a =>
    pushText (pushText (pushText prefixStr e) i) a
  | .networkContact plan a b c =>
    pushText (pushText (pushText (pushText prefixStr plan) a) b) c
  | .blockDevice dev =>
    pushHash prefixStr dev
  | .blockRange dev start len =>
    pushU64 (pushU64 (pushHash prefixStr dev) start) len
  | .storageController c n =>
    pushText (pushText prefixStr c) n
  | .storageArray a m =>
    pushText (pushText prefixStr a) m
  | .ninePDevice dev =>
    pushHash prefixStr dev
  | .node n =>
    pushText prefixStr n
  | .vcpu n v =>
    pushU64 (pushText prefixStr n) v.toUInt64
  | .register n v arch reg firstBit bitCount =>
    let s := pushText (pushText (pushText prefixStr n) arch) reg
    pushU64 (pushU64 (pushU64 s v.toUInt64) firstBit.toUInt64) bitCount.toUInt64
  | .memoryRange n addrSpace addr vcpuOpt len =>
    let s := pushText (pushText prefixStr n) addrSpace
    let vcpuVal := match vcpuOpt with | some v => v.toUInt64 | none => U64_MAX
    pushU64 (pushU64 (pushU64 s addr) vcpuVal) len
  | .interrupt n c s tv vec =>
    let base := pushText (pushText (pushText prefixStr n) c) s
    pushU64 (pushU64 base tv.toUInt64) vec.toUInt64
  | .clockSource n s =>
    pushText (pushText prefixStr n) s
  | .accelerator n d =>
    pushText (pushText prefixStr n) d

end ResolvedFaultTarget

/-- Scheduler coordinate included in a fault-opportunity identity.
Matches `FaultCoordinate` in `opportunity.rs`. -/
structure FaultCoordinate where
  virtualTicks : UInt64
  retiredInstructions : Option UInt64 := none
  deriving BEq, DecidableEq, Repr

namespace FaultCoordinate

/-- Reports whether `observed` is an exact backend refinement of `self`. -/
def acceptsBackendRefinement (self observed : FaultCoordinate) : Bool :=
  self.virtualTicks == observed.virtualTicks &&
    match self.retiredInstructions with
    | some expected =>
      match observed.retiredInstructions with
      | some actual => actual == expected
      | none => false
    | none => true

end FaultCoordinate

/-- Bounded immutable metadata distinguishing an adapter opportunity.
Matches `OpportunityPayload` in `opportunity.rs`. -/
inductive OpportunityPayload where
  | none
  | networkFrame
      (producer destination : String)
      (producerSequence : UInt64)
      (protocolExpansionPath : List UInt16)
      (generatedResponseDepth : UInt8)
      (generatedResponseCause : Option MaterialHash)
      (forwardingMutationPath : List MaterialHash)
      (lengthBytes : UInt64)
      (payloadDigest : MaterialHash)
  | networkControl
      (technology : String)
      (eventSequence : UInt64)
      (requestDigest : MaterialHash)
      (resultSchema : String)
      (resultDigest : MaterialHash)
  | storageRequest
      (requestSequence : UInt64)
      (startByte : Option UInt64)
      (lengthBytes : Option UInt64)
      (requestDigest : MaterialHash)
  | storageCompletion
      (requestSequence : UInt64)
      (startByte : Option UInt64)
      (lengthBytes : Option UInt64)
      (requestDigest : MaterialHash)
      (responseStatus : UInt8)
      (responseDigest : MaterialHash)
  | instruction
      (programCounter : UInt64)
      (translatedBlock : MaterialHash)
      (instructionDigest : MaterialHash)
  | memoryAccess
      (guestPhysicalAddress : UInt64)
      (widthBytes : UInt32)
  | interrupt
      (source : String)
      (targetVcpu : UInt32)
      (vector : UInt32)
  | acceleratorJob
      (jobSequence : UInt64)
      (jobDigest : MaterialHash)
  deriving BEq, DecidableEq, Repr

namespace OpportunityPayload

private def validOptRange (startOpt lenOpt : Option UInt64) : Bool :=
  match startOpt, lenOpt with
  | Option.none, Option.none => true
  | some s, some l => l > 0 && s.toNat + l.toNat <= U64_MAX_NAT
  | _, _ => false

/-- Validates bounded payload invariants matching `OpportunityPayload::validate`. -/
def validate : OpportunityPayload → Except OpportunityError Unit
  | .none => .ok ()
  | .networkFrame prod dest _ expPath respDepth respCause mutPath _ payDig =>
    if !validFaultObjectId prod then
      .error (.invalidId prod)
    else if !validFaultObjectId dest then
      .error (.invalidId dest)
    else if expPath.length > HARD_NETWORK_PROTOCOL_EXPANSION_DEPTH ||
        respDepth > HARD_NETWORK_RESPONSE_DEPTH ||
        mutPath.length > HARD_NETWORK_FORWARDING_MUTATION_DEPTH ||
        payDig.bytes.size != 32 ||
        (match respCause with | some h => h.bytes.size != 32 | Option.none => false) ||
        mutPath.any (fun h => h.bytes.size != 32) then
      .error .invalidPayload
    else
      .ok ()
  | .networkControl tech _ reqDig resSchema resDig =>
    if !validFaultObjectId tech then
      .error (.invalidId tech)
    else if !validFaultObjectId resSchema then
      .error (.invalidId resSchema)
    else if reqDig.bytes.size != 32 || resDig.bytes.size != 32 then
      .error .invalidPayload
    else
      .ok ()
  | .storageRequest _ s l reqDig =>
    if !validOptRange s l || reqDig.bytes.size != 32 then .error .invalidPayload else .ok ()
  | .storageCompletion _ s l reqDig _ resDig =>
    if !validOptRange s l || reqDig.bytes.size != 32 || resDig.bytes.size != 32 then
      .error .invalidPayload
    else
      .ok ()
  | .instruction _ tb instDig =>
    if tb.bytes.size != 32 || instDig.bytes.size != 32 then .error .invalidPayload else .ok ()
  | .memoryAccess _ width =>
    if width == 0 then .error .invalidPayload else .ok ()
  | .interrupt src _ _ =>
    if !validFaultObjectId src then .error (.invalidId src) else .ok ()
  | .acceleratorJob _ jobDig =>
    if jobDig.bytes.size != 32 then .error .invalidPayload else .ok ()

/-- Appends canonical payload material matching `OpportunityPayload::append_canonical`. -/
def appendCanonical (p : OpportunityPayload) (material : String) : String :=
  match p with
  | .none => material ++ "none;"
  | .networkFrame prod dest seq expPath respDepth respCause mutPath len payDig =>
    let s := material ++ "network_frame;"
    let s := pushText s prod
    let s := pushText s dest
    let s := pushU64 s seq
    let s := pushU64 s expPath.length.toUInt64
    let s := expPath.foldl (fun acc ord => pushU64 acc ord.toUInt64) s
    let s := pushU64 s respDepth.toUInt64
    let s := match respCause with
      | some cause => pushHash s cause
      | Option.none => s ++ "none;"
    let s := pushU64 s mutPath.length.toUInt64
    let s := mutPath.foldl (fun acc cause => pushHash acc cause) s
    let s := pushU64 s len
    pushHash s payDig
  | .storageRequest seq sOpt lOpt reqDig =>
    let s := material ++ "storage_request;"
    let s := pushU64 s seq
    let s := pushOptionalU64 s sOpt
    let s := pushOptionalU64 s lOpt
    pushHash s reqDig
  | .storageCompletion seq sOpt lOpt reqDig status resDig =>
    let s := material ++ "storage_completion;"
    let s := pushU64 s seq
    let s := pushOptionalU64 s sOpt
    let s := pushOptionalU64 s lOpt
    let s := pushHash s reqDig
    let s := pushU64 s status.toUInt64
    pushHash s resDig
  | .networkControl tech seq reqDig resSchema resDig =>
    let s := material ++ "network_control;"
    let s := pushText s tech
    let s := pushU64 s seq
    let s := pushHash s reqDig
    let s := pushText s resSchema
    pushHash s resDig
  | .instruction pc tb instDig =>
    let s := material ++ "instruction;"
    let s := pushU64 s pc
    let s := pushHash s tb
    pushHash s instDig
  | .memoryAccess gpa width =>
    let s := material ++ "memory_access;"
    let s := pushU64 s gpa
    pushU64 s width.toUInt64
  | .interrupt src tv vec =>
    let s := material ++ "interrupt;"
    let s := pushText s src
    let s := pushU64 s tv.toUInt64
    pushU64 s vec.toUInt64
  | .acceleratorJob seq jobDig =>
    let s := material ++ "accelerator_job;"
    let s := pushU64 s seq
    pushHash s jobDig

end OpportunityPayload

/-- Canonical context and content-addressed identity for one fault opportunity.
Matches `FaultOpportunity` in `opportunity.rs`. -/
structure FaultOpportunity where
  adapter : FaultAdapter
  target : ResolvedFaultTarget
  operation : FaultOperation
  phase : FaultPhase
  coordinate : FaultCoordinate
  sequence : UInt64
  direction : Option FaultDirection
  payload : OpportunityPayload
  id : MaterialHash
  deriving BEq, DecidableEq, Repr

/-- Domain tag used by `FaultOpportunity::new`. -/
def OPPORTUNITY_DOMAIN_V2 : String := "crucible.fault-opportunity.v2"

/-- Domain tag used by `FaultOpportunity::network_frame_key`. -/
def NETWORK_FRAME_KEY_DOMAIN_V1 : String := "crucible.network-frame-key.v1"

/-- Domain tag used by `FaultOpportunity::network_producer_direction_key`. -/
def NETWORK_PRODUCER_DIRECTION_DOMAIN_V1 : String :=
  "crucible.network-producer-direction-sequence.v1"

namespace FaultOpportunity

/-- Builds the exact canonical pre-hash string for a `FaultOpportunity`. -/
def canonicalMaterial
    (adapter : FaultAdapter)
    (target : ResolvedFaultTarget)
    (operation : FaultOperation)
    (phase : FaultPhase)
    (coordinate : FaultCoordinate)
    (sequence : UInt64)
    (direction : Option FaultDirection)
    (payload : OpportunityPayload) : String :=
  let s := "adapter:" ++ adapter.asStr ++ ";"
  let s := s ++ target.canonicalMaterial
  let s := pushText s operation.asStr
  let s := pushText s phase.asStr
  let s := pushU64 s coordinate.virtualTicks
  let s := pushOptionalU64 s coordinate.retiredInstructions
  let s := pushU64 s sequence
  let s := match direction with
    | some d => pushText s d.asStr
    | none => s ++ "no_direction;"
  payload.appendCanonical s

/-- Computes the exact `MaterialHash` for a `FaultOpportunity` matching
Rust `FaultOpportunity::new`. -/
def computeId
    (adapter : FaultAdapter)
    (target : ResolvedFaultTarget)
    (operation : FaultOperation)
    (phase : FaultPhase)
    (coordinate : FaultCoordinate)
    (sequence : UInt64)
    (direction : Option FaultDirection)
    (payload : OpportunityPayload) : MaterialHash :=
  let material :=
    canonicalMaterial adapter target operation phase coordinate sequence direction payload
  contentHashFromCanonicalMaterial OPPORTUNITY_DOMAIN_V2 material.toUTF8

/-- Validates and content-addresses an adapter opportunity matching
Rust `FaultOpportunity::new`. -/
def create
    (target : ResolvedFaultTarget)
    (operation : FaultOperation)
    (phase : FaultPhase)
    (coordinate : FaultCoordinate)
    (sequence : UInt64)
    (direction : Option FaultDirection)
    (payload : OpportunityPayload) : Except OpportunityError FaultOpportunity := do
  target.validate
  payload.validate
  let adapter := target.kind.adapter
  if operation.adapter != adapter then
    throw (.adapterMismatch adapter operation.adapter)
  let id := computeId adapter target operation phase coordinate sequence direction payload
  return { adapter, target, operation, phase, coordinate, sequence, direction, payload, id }

/-- Coordinate-independent identity of a network frame matching
Rust `FaultOpportunity::network_frame_key`. -/
def networkFrameKey (opp : FaultOpportunity) : Option MaterialHash :=
  match opp.payload with
  | .networkFrame prod dest seq expPath respDepth respCause mutPath len payDig =>
    let s := pushText "" prod
    let s := pushText s dest
    let s := pushU64 s seq
    let s := pushU64 s expPath.length.toUInt64
    let s := expPath.foldl (fun acc ord => pushU64 acc ord.toUInt64) s
    let s := pushU64 s respDepth.toUInt64
    let s := match respCause with
      | some cause => pushHash s cause
      | Option.none => s ++ "no_generated_cause;"
    let s := pushU64 s mutPath.length.toUInt64
    let s := mutPath.foldl (fun acc m => pushHash acc m) s
    let s := pushU64 s len
    let s := pushHash s payDig
    some (contentHashFromCanonicalMaterial NETWORK_FRAME_KEY_DOMAIN_V1 s.toUTF8)
  | _ => none

/-- Stable producer/direction sequence alignment key for a frame matching
Rust `FaultOpportunity::network_producer_direction_key`. -/
def networkProducerDirectionKey (opp : FaultOpportunity) : Option MaterialHash :=
  match opp.payload with
  | .networkFrame prod _ seq _ _ _ _ _ _ =>
    let dirStr := match opp.direction with | some d => d.asStr | Option.none => "none"
    let s := pushU64 (pushText (pushText "" prod) dirStr) seq
    some (contentHashFromCanonicalMaterial NETWORK_PRODUCER_DIRECTION_DOMAIN_V1 s.toUTF8)
  | _ => none

end FaultOpportunity

/-! ## Closed-world completeness and boundary theorems -/

/-- Exact 71-effect catalog count (`EffectKind.all.length = 71`). -/
theorem effectKind_all_length : EffectKind.all.length = 71 := by decide +kernel

/-- Every entry in `EffectKind.all` is distinct (`Nodup`). -/
theorem effectKind_all_nodup : EffectKind.all.Nodup := by decide +kernel

/-- Every constructor of `EffectKind` appears in `EffectKind.all`. -/
theorem effectKind_all_complete (k : EffectKind) : k ∈ EffectKind.all := by
  cases k <;> simp [EffectKind.all, EffectKind.networkEffects, EffectKind.storageEffects, EffectKind.nodeEffects]

/-- `EffectKind.fromKey?` is a left inverse of `EffectKind.asStr`. -/
theorem effectKind_fromKey_roundtrip (k : EffectKind) :
    EffectKind.fromKey? k.asStr = some k := by
  cases k <;> rfl

/-- Canonical effect keys are strictly injective across all 71 `EffectKind`s. -/
theorem effectKind_canonicalKey_injective (a b : EffectKind)
    (h : a.asStr = b.asStr) : a = b := by
  have ha := effectKind_fromKey_roundtrip a
  have hb := effectKind_fromKey_roundtrip b
  rw [h] at ha
  rw [ha] at hb
  exact Option.some.inj hb

/-- Exact `31 + 20 + 20` adapter partition of the 71-effect catalog. -/
theorem network_storage_node_partition :
    EffectKind.networkEffects.length = 31 ∧
      EffectKind.storageEffects.length = 20 ∧
      EffectKind.nodeEffects.length = 20 := by
  decide +kernel

/-- Exact 20-element `FaultTargetKind` catalog count. -/
theorem targetKind_all_length : FaultTargetKind.all.length = 20 := by decide +kernel

/-- Every entry in `FaultTargetKind.all` is distinct. -/
theorem targetKind_all_nodup : FaultTargetKind.all.Nodup := by decide +kernel

/-- Every `FaultTargetKind` appears in `FaultTargetKind.all`. -/
theorem targetKind_all_complete (t : FaultTargetKind) : t ∈ FaultTargetKind.all := by
  cases t <;> simp [FaultTargetKind.all]

/-- `FaultTargetKind.fromStr?` is a left inverse of `FaultTargetKind.asStr`. -/
theorem targetKind_fromStr_roundtrip (t : FaultTargetKind) :
    FaultTargetKind.fromStr? t.asStr = some t := by
  cases t <;> rfl

/-- Canonical target-kind names are strictly injective across all 20 kinds. -/
theorem targetKind_canonicalKey_injective (a b : FaultTargetKind)
    (h : a.asStr = b.asStr) : a = b := by
  have ha := targetKind_fromStr_roundtrip a
  have hb := targetKind_fromStr_roundtrip b
  rw [h] at ha
  rw [ha] at hb
  exact Option.some.inj hb

/-- Exact 37-element `FaultPhase` catalog count and uniqueness. -/
theorem phase_all_length_and_nodup :
    FaultPhase.all.length = 37 ∧ FaultPhase.all.Nodup := by
  decide +kernel

/-- `FaultPhase.fromStr?` is a left inverse of `FaultPhase.asStr`. -/
theorem phase_fromStr_roundtrip (p : FaultPhase) :
    FaultPhase.fromStr? p.asStr = some p := by
  cases p <;> rfl

/-- Exact 67-element `FaultOperation` catalog count and uniqueness. -/
theorem operation_all_length_and_nodup :
    FaultOperation.all.length = 67 ∧ FaultOperation.all.Nodup := by
  decide +kernel

/-- `FaultOperation.fromStr?` is a left inverse of `FaultOperation.asStr`. -/
theorem operation_fromStr_roundtrip (op : FaultOperation) :
    FaultOperation.fromStr? op.asStr = some op := by
  cases op <;> rfl

/-- Host-owned (`network` ∪ `storage`, 51 effects) and QEMU-owned (`node`,
20 effects) partitions are strictly disjoint and exhaustive. -/
theorem host_vs_qemu_disjoint :
    (∀ k : EffectKind,
      (k.descriptor.adapter.isHostOwned = true ↔ k.descriptor.adapter.isQemuOwned = false)) ∧
    EffectKind.all.all (fun k =>
      (k.descriptor.adapter == .network) == (EffectKind.networkEffects.contains k) &&
      (k.descriptor.adapter == .storage) == (EffectKind.storageEffects.contains k) &&
      (k.descriptor.adapter == .node) == (EffectKind.nodeEffects.contains k)) = true := by
  constructor
  · intro k
    cases h : k.descriptor.adapter <;> simp [FaultAdapter.isHostOwned, FaultAdapter.isQemuOwned]
  · decide +kernel

/-- Every effect descriptor in the 71-effect catalog is closed and
self-consistent: valid semantic version `1`, non-empty targets/phases/lifetimes/
evidence, valid capability ID, and every legal target owned by the effect's
adapter. -/
theorem descriptors_self_consistent :
    EffectKind.all.all (fun k =>
      let d := k.descriptor
      d.key == k &&
      d.semanticVersion == EFFECT_SEMANTIC_VERSION &&
      !d.targets.isEmpty &&
      !d.phases.isEmpty &&
      !d.lifetimes.isEmpty &&
      !d.replayEvidence.isEmpty &&
      validFaultCapabilityId d.capability &&
      d.targets.all (fun t => t.adapter == d.adapter)) = true := by
  decide +kernel

/-- Every computed `FaultOpportunity` identity is an exact 32-byte `MaterialHash`. -/
theorem opportunityId_size
    (adapter : FaultAdapter) (target : ResolvedFaultTarget)
    (operation : FaultOperation) (phase : FaultPhase)
    (coordinate : FaultCoordinate) (sequence : UInt64)
    (direction : Option FaultDirection) (payload : OpportunityPayload) :
    (FaultOpportunity.computeId adapter target operation phase coordinate sequence direction payload).bytes.size = 32 :=
  Crucible.Crypto.StableHasher.finishMaterial_size _

/-- `FaultOpportunity.create` is pure and deterministic. -/
theorem opportunityId_deterministic
    (t₁ t₂ : ResolvedFaultTarget) (op₁ op₂ : FaultOperation)
    (ph₁ ph₂ : FaultPhase) (c₁ c₂ : FaultCoordinate)
    (seq₁ seq₂ : UInt64) (d₁ d₂ : Option FaultDirection)
    (p₁ p₂ : OpportunityPayload)
    (ht : t₁ = t₂) (hop : op₁ = op₂) (hph : ph₁ = ph₂) (hc : c₁ = c₂)
    (hseq : seq₁ = seq₂) (hd : d₁ = d₂) (hp : p₁ = p₂) :
    FaultOpportunity.create t₁ op₁ ph₁ c₁ seq₁ d₁ p₁ =
      FaultOpportunity.create t₂ op₂ ph₂ c₂ seq₂ d₂ p₂ := by
  subst ht; subst hop; subst hph; subst hc; subst hseq; subst hd; subst hp; rfl

end Crucible.Engine.FaultSignal.Catalog
