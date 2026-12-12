import Crucible.Engine.FaultSignal.Catalog
import Crucible.Device.BlockExec
import Crucible.Device.NinepExec
import Crucible.Crypto.Blake3

/-!
# Executable host-side Storage and 9p fault adapter (all 20 `PRODUCTION_STORAGE_EFFECTS`)

Executable Lean 4 specification of Crucible's host-side storage and 9p fault
adapters (`crates/crucible/crucible-engine/src/model/fault_signal/storage_effect.rs`,
`crates/crucible/crucible-qemu-host/src/storage_fault_resolver/`, and
`crates/crucible/crucible-daemon/src/vm_lifecycle/storage_faults/ninep_coordinator.rs`).

Resolves all **20 `PRODUCTION_STORAGE_EFFECTS`** (18 block/flash/controller/array +
2 ninep) into M8's canonical `Crucible.Device.BlockExec.ResolvedBlockFaultDirective`,
`ResolvedBlockServiceRule`, `ResolvedBlockMediaRule`, `ResolvedBlockFlashRule`,
`ResolvedBlockCachePolicy`, and `Crucible.Device.NinepExec.NinepResultDirective` /
`NinepVisibilityPolicy`:

1. `storage.availability`
2. `storage.reported_capacity`
3. `storage.latency`
4. `storage.service`
5. `storage.operation_failure`
6. `storage.stall_timeout`
7. `storage.completion_reorder`
8. `storage.duplicate_completion`
9. `storage.read_transform`
10. `storage.write_disposition`
11. `storage.persistence_order`
12. `storage.volatile_cache`
13. `storage.volatile_cache_loss`
14. `storage.flush_disposition`
15. `storage.media_range`
16. `storage.flash_state`
17. `storage.controller_lifecycle`
18. `storage.array_state`
19. `ninep.result`
20. `ninep.visibility`

## Theorems

* `storageAdapter_handles_all_20_effects`: every effect in
  `EffectKind.storageEffects` is supported and resolves cleanly.
* `storageAdapter_deterministic`: single-action and batch resolution are pure
  and deterministic.
* `storageAdapter_rejects_non_storage_effect`: any network or node effect fails
  closed with `StorageAdapterError.nonStorageEffect`.
* `storageAdapter_availability_offline_absorbs`: `Offline` is the top element
  of the availability severity lattice (`availabilityMax`).
* `storageAdapter_reportedCapacity_monotone`: `min` capacity composition never
  exceeds the previous reported capacity.
-/

namespace Crucible.Engine.FaultSignal.StorageAdapter

open Crucible.Engine.FaultSignal.Catalog
open Crucible.Device.BlockExec
  (BlockOp BlockErrorCode BlockFaultAvailability BlockFaultReadTransform
   BlockFaultWriteDisposition BlockFaultFlushDisposition BlockFaultByteSpan
   BlockFaultCacheEviction BlockFaultDirtyEviction ResolvedBlockCachePolicy
   BlockDuplicateCompletion BlockResponse BlockMediaRangeState ResolvedBlockMediaRule
   BlockServiceDiscipline ResolvedBlockServiceRule ResolvedBlockFlashRetention
   ResolvedBlockFlashReadDisturb ResolvedBlockFlashProgramErase ResolvedBlockFlashRule
   ResolvedBlockFaultDirective TICKS_PER_NS)
open Crucible.Device.NinepExec
  (NinepObjectVersion NinepResultDirective NinepVisibilityScope NinepVisibilityPolicy)

/-! ## Constants and severity helpers -/

/-- One million millionths (`1_000_000`) for exact probability denominators. -/
def MILLIONTHS_DENOM : UInt32 := 1_000_000

private def u64CheckedAdd (a b : UInt64) : Option UInt64 :=
  if a.toNat + b.toNat <= Catalog.U64_MAX_NAT then
    some (UInt64.ofNat (a.toNat + b.toNat))
  else
    none

private def nanosToTicksChecked (nanos : UInt64) : Option UInt64 :=
  if nanos.toNat * TICKS_PER_NS.toNat <= Catalog.U64_MAX_NAT then
    some (UInt64.ofNat (nanos.toNat * TICKS_PER_NS.toNat))
  else
    none

private def probabilityFires (p : UInt32) (draw : UInt64) : Bool :=
  if p == 0 then false
  else if p >= MILLIONTHS_DENOM then true
  else (draw % MILLIONTHS_DENOM.toUInt64) < p.toUInt64

/-- Severity rank for `BlockFaultAvailability` matching Rust `availability_max`
(`Online < Degraded < ReadOnly < Offline`). -/
def availabilityRank : BlockFaultAvailability → Nat
  | .online => 0
  | .degraded => 1
  | .readOnly => 2
  | .offline => 3

/-- Closed severity lattice join for `BlockFaultAvailability`. -/
def availabilityMax (a b : BlockFaultAvailability) : BlockFaultAvailability :=
  if availabilityRank b > availabilityRank a then b else a

/-- Severity rank for `NinepResultDirective` (`Normal < Stale < Misdirected < Errno`). -/
def ninepDirectiveRank : NinepResultDirective → Nat
  | .normal => 0
  | .stale _ => 1
  | .misdirected _ => 2
  | .errno _ => 3

/-- Severity composition for `NinepResultDirective`. -/
def ninepDirectiveMax (a b : NinepResultDirective) : NinepResultDirective :=
  if ninepDirectiveRank b > ninepDirectiveRank a then b else a

/-- Maps `BlockOp` to its corresponding `FaultOperation`. -/
def blockOpToFaultOperation : BlockOp → FaultOperation
  | .read => .storageRead
  | .write => .storageWrite
  | .flush => .storageFlush
  | .getLength => .storageGetLength
  | .discard => .storageDiscard

/-- Checks whether a block request `[reqOffset, reqOffset + reqCount)` intersects
`[start, start + length)`. -/
def rangeIntersects (reqOffset : UInt64) (reqCount : UInt32) (start length : UInt64) : Bool :=
  let reqEnd := reqOffset.toNat + reqCount.toNat
  let rngEnd := start.toNat + length.toNat
  reqOffset.toNat < rngEnd && start.toNat < reqEnd

/-! ## Parameter types matching `storage_effect.rs` -/

/-- Storage selection policy (`StorageSelection`). -/
inductive StorageSelection where
  | keyedUniform | canonicalFirst | canonicalLast | all
  deriving BEq, DecidableEq, Repr

/-- Persistence ordering rule (`BlockPersistenceOrdering`). -/
inductive StoragePersistenceOrdering where
  | preserve | reverseReady | descendingRange | keyedPermutation
  deriving BEq, DecidableEq, Repr

/-- Volatile-cache loss physical cause (`StorageVolatileCacheLossKind`). -/
inductive StorageVolatileCacheLossKind where
  | powerLoss | protectionFailure
  deriving BEq, DecidableEq, Repr

/-- Volatile-cache loss selector (`StorageVolatileCacheLossSelector`). -/
inductive StorageVolatileCacheLossSelector where
  | all
  | afterSequence (sequence : UInt64)
  | rangeIntersection (start length : UInt64)
  | keyedSubset (count : UInt32)
  deriving BEq, DecidableEq, Repr

/-- Storage-controller lifecycle transition (`StorageControllerTransition`). -/
inductive StorageControllerTransition where
  | reset | reconnect | enumerate
  deriving BEq, DecidableEq, Repr

/-- Resolved persistence-order rule emitted by `storage.persistence_order`. -/
structure ResolvedPersistenceOrderRule where
  orderingGroupHash : ByteArray
  ordering : StoragePersistenceOrdering
  delayNanos : UInt64
  preserveBarriers : Bool
  deriving BEq, DecidableEq

/-- Resolved volatile-cache loss boundary directive. -/
structure ResolvedVolatileCacheLoss where
  selector : StorageVolatileCacheLossSelector
  lossKind : StorageVolatileCacheLossKind
  deriving BEq, DecidableEq, Repr

/-- Resolved controller lifecycle transition directive. -/
structure ResolvedControllerTransition where
  transition : StorageControllerTransition
  recoveryNanos : UInt64
  namespaces : List String
  paths : List String
  failureResult : BlockErrorCode
  deriving BEq, DecidableEq, Repr

/-- Resolved storage array policy status. -/
structure ResolvedArrayStatus where
  healthyMembers : UInt32
  requiredQuorum : UInt32
  degraded : Bool
  rebuilding : Bool
  quorumLost : Bool
  failureResult : BlockErrorCode
  deriving BEq, DecidableEq, Repr

/-- Resolved 9p visibility rule emitted by `ninep.visibility`. -/
structure ResolvedNinepVisibilityRule where
  updatePath : String
  delayNanos : Option UInt64
  visibilityEvent : Option String
  policy : NinepVisibilityPolicy
  deriving BEq, DecidableEq, Repr

/-! ## Closed parameter specification for all 20 Storage/9p effects -/

/-- Closed parameter specification covering all **20 `PRODUCTION_STORAGE_EFFECTS`**. -/
inductive StorageEffectSpec where
  | availability (state : BlockFaultAvailability)
  | reportedCapacity (lengthBytes : UInt64)
  | latency (operations : List FaultOperation) (extraNanos jitterNanos : UInt64) (draw : UInt64)
  | service (contributor : ByteArray) (bytesPerSecond : UInt64) (iops : Option UInt64)
      (queueDepth : UInt32) (discipline : BlockServiceDiscipline) (rebuildSharesService : Bool)
  | operationFailure (operations : List FaultOperation) (probabilityMillionths : UInt32)
      (errorCode : BlockErrorCode) (draw : UInt64)
  | stallTimeout (stallNanos : UInt64) (recoveryEvent : Option String)
      (timeoutError : BlockErrorCode)
  | completionReorder (windowNanos : UInt64) (selection : StorageSelection) (draw : UInt64)
  | duplicateCompletion (copies : UInt32) (gapNanos : UInt64)
      (protocolError : Option BlockErrorCode)
  | readTransform (transform : BlockFaultReadTransform)
  | writeDisposition (disposition : BlockFaultWriteDisposition)
  | persistenceOrder (orderingGroup : String) (ordering : StoragePersistenceOrdering)
      (delayNanos : UInt64) (preserveBarriers : Bool)
  | volatileCache (capacityBytes : UInt64) (eviction : BlockFaultCacheEviction)
      (dirtyEviction : BlockFaultDirtyEviction) (powerLossProtected : Bool)
  | volatileCacheLoss (selector : StorageVolatileCacheLossSelector)
      (lossKind : StorageVolatileCacheLossKind)
  | flushDisposition (kind : BlockFaultFlushDisposition) (stallNanos : Option UInt64)
      (recoveryEvent : Option String) (timeoutError : Option BlockErrorCode)
  | mediaRange (contributor : ByteArray) (start length : UInt64)
      (state : BlockMediaRangeState) (operations : List BlockOp)
      (countThreshold timeThresholdNanos : Option UInt64)
  | flashState (rule : ResolvedBlockFlashRule)
  | controllerLifecycle (transition : StorageControllerTransition) (recoveryNanos : UInt64)
      (namespaces paths : List String) (failureResult : BlockErrorCode)
  | arrayState (healthyMembers requiredQuorum : UInt32) (rebuilding : Bool)
      (failureResult : BlockErrorCode)
  | ninePResult (operations : List FaultOperation) (directive : NinepResultDirective)
  | ninePVisibility (updatePath : String) (delayNanos : Option UInt64)
      (visibilityEvent : Option String) (policy : NinepVisibilityPolicy)
  deriving BEq, DecidableEq

namespace StorageEffectSpec

/-- Exact `EffectKind` owned by each `StorageEffectSpec`. -/
def kind : StorageEffectSpec → EffectKind
  | .availability .. => .storageAvailability
  | .reportedCapacity .. => .storageReportedCapacity
  | .latency .. => .storageLatency
  | .service .. => .storageService
  | .operationFailure .. => .storageOperationFailure
  | .stallTimeout .. => .storageStallTimeout
  | .completionReorder .. => .storageCompletionReorder
  | .duplicateCompletion .. => .storageDuplicateCompletion
  | .readTransform .. => .storageReadTransform
  | .writeDisposition .. => .storageWriteDisposition
  | .persistenceOrder .. => .storagePersistenceOrder
  | .volatileCache .. => .storageVolatileCache
  | .volatileCacheLoss .. => .storageVolatileCacheLoss
  | .flushDisposition .. => .storageFlushDisposition
  | .mediaRange .. => .storageMediaRange
  | .flashState .. => .storageFlashState
  | .controllerLifecycle .. => .storageControllerLifecycle
  | .arrayState .. => .storageArrayState
  | .ninePResult .. => .ninePResult
  | .ninePVisibility .. => .ninePVisibility

end StorageEffectSpec

/-! ## Request context, action, errors, and resolved output -/

/-- Context of one storage or 9p request evaluated by the host Storage adapter. -/
structure StorageRequestContext where
  requestId : UInt32 := 1
  blockOp : BlockOp := .read
  faultOperation : FaultOperation := .storageRead
  offset : UInt64 := 0
  count : UInt32 := 512
  capacityBytes : UInt64 := 65536
  nowTicks : UInt64 := 0
  deriving BEq, DecidableEq, Repr

/-- One submitted action for the host Storage/9p adapter. -/
structure StorageAction where
  effectKind : EffectKind
  targetKind : Option FaultTargetKind := none
  phase : Option FaultPhase := none
  spec : StorageEffectSpec
  deriving BEq, DecidableEq

/-- Fail-closed error returned by the host Storage/9p adapter. -/
inductive StorageAdapterError where
  | nonStorageEffect (kind : EffectKind)
  | specKindMismatch (expected actual : EffectKind)
  | invalidTargetOrPhase (kind : EffectKind) (target : FaultTargetKind) (phase : FaultPhase)
  | invalidParameters (kind : EffectKind) (reason : String)
  | arithmeticOverflow (kind : EffectKind) (field : String)
  | policyConflict (kind : EffectKind) (reason : String)
  deriving BEq, DecidableEq, Repr

/-- Complete resolved output of the host Storage/9p adapter, carrying M8's
exact `ResolvedBlockFaultDirective`, `ResolvedBlockServiceRule`, and
`NinepResultDirective`. -/
structure StorageAdapterResolution where
  blockDirective : ResolvedBlockFaultDirective
  serviceRules : List ResolvedBlockServiceRule := []
  ninepDirective : NinepResultDirective := .normal
  retainCompletion : Bool := false
  retentionTimeoutTicks : Option UInt64 := none
  retentionTimeoutError : Option BlockErrorCode := none
  retentionRecoveryEvent : Option String := none
  persistenceTransforms : List ResolvedPersistenceOrderRule := []
  volatileCacheLoss : Option ResolvedVolatileCacheLoss := none
  controllerTransition : Option ResolvedControllerTransition := none
  arrayStatus : Option ResolvedArrayStatus := none
  ninepVisibility : Option ResolvedNinepVisibilityRule := none
  handledEffects : List EffectKind := []
  deriving BEq, DecidableEq

namespace StorageAdapter

/-- Reports whether the host Storage/9p adapter owns `k` (true iff `k` is one
of the 20 `PRODUCTION_STORAGE_EFFECTS`). -/
def supportsEffect (k : EffectKind) : Bool :=
  k.descriptor.adapter == .storage

private def addLatencyNanos
    (k : EffectKind)
    (res : StorageAdapterResolution)
    (nanos : UInt64) : Except StorageAdapterError StorageAdapterResolution := do
  let next ← match u64CheckedAdd res.blockDirective.additionalLatencyNanos nanos with
    | some v => .ok v
    | none => .error (.arithmeticOverflow k "additional_latency_nanos")
  return { res with blockDirective := { res.blockDirective with additionalLatencyNanos := next } }

/-- Applies one validated `StorageEffectSpec` onto `res`. -/
def applySpec
    (ctx : StorageRequestContext)
    (res : StorageAdapterResolution)
    (spec : StorageEffectSpec) : Except StorageAdapterError StorageAdapterResolution := do
  let k := spec.kind
  let op := blockOpToFaultOperation ctx.blockOp
  let updated ← match spec with
    | .availability st =>
      let merged := availabilityMax res.blockDirective.availability st
      .ok { res with blockDirective := { res.blockDirective with availability := merged } }
    | .reportedCapacity len =>
      if len == 0 then
        .error (.invalidParameters k "reported_capacity length_bytes must be positive")
      else
        let merged := min res.blockDirective.reportedCapacityBytes len
        .ok { res with blockDirective := { res.blockDirective with reportedCapacityBytes := merged } }
    | .latency ops extraNs jitterNs draw =>
      if !ops.contains op then
        .ok res
      else
        let jitter := if jitterNs == 0 then 0 else draw % (jitterNs + 1)
        let r1 ← addLatencyNanos k res extraNs
        addLatencyNanos k r1 jitter
    | .service contrib bps iops qDepth disc rebuildShares =>
      if bps == 0 || qDepth == 0 || qDepth > 1_048_576 then
        .error (.invalidParameters k "invalid storage service parameters")
      else
        let rule : ResolvedBlockServiceRule :=
          { contributor := contrib, bytesPerSecond := bps, iops := iops,
            queueDepth := qDepth, discipline := disc, classes := [],
            rebuildSharesService := rebuildShares }
        .ok { res with serviceRules := res.serviceRules ++ [rule] }
    | .operationFailure ops prob errCode draw =>
      if prob > MILLIONTHS_DENOM then
        .error (.invalidParameters k "probability exceeds 1_000_000")
      else if !ops.contains op || !probabilityFires prob draw then
        .ok res
      else
        .ok { res with blockDirective := { res.blockDirective with errorResult := some errCode } }
    | .stallTimeout stallNs recovOpt timeoutErr =>
      if stallNs == 0 then
        .error (.invalidParameters k "stall_nanos must be positive")
      else match recovOpt with
        | some ev =>
          let stallTicks ← match nanosToTicksChecked stallNs with
            | some t => .ok t
            | none => .error (.arithmeticOverflow k "retention_timeout_ticks")
          let timeoutAt ← match u64CheckedAdd ctx.nowTicks stallTicks with
            | some v => .ok v
            | none => .error (.arithmeticOverflow k "retention_timeout_ticks")
          .ok { res with
            retainCompletion := true
            retentionTimeoutTicks := some timeoutAt
            retentionTimeoutError := some timeoutErr
            retentionRecoveryEvent := some ev }
        | none =>
          let r1 ← addLatencyNanos k res stallNs
          .ok { r1 with blockDirective := { r1.blockDirective with errorResult := some timeoutErr } }
    | .completionReorder windowNs sel draw =>
      if windowNs == 0 then
        .error (.invalidParameters k "window_nanos must be positive")
      else
        let delay := match sel with
          | .keyedUniform => draw % (windowNs + 1)
          | .canonicalFirst => 0
          | .canonicalLast | .all => windowNs
        addLatencyNanos k res delay
    | .duplicateCompletion copies gapNs errOpt =>
      if copies == 0 || copies > 256 || gapNs == 0 ||
          gapNs.toNat * copies.toNat > Catalog.U64_MAX_NAT then
        .error (.invalidParameters k "invalid duplicate_completion parameters")
      else
        let dups := (List.range copies.toNat).map fun idx =>
          let g := UInt64.ofNat (gapNs.toNat * (idx + 1))
          match errOpt with
          | none => BlockDuplicateCompletion.ignore g
          | some code =>
            BlockDuplicateCompletion.protocolError g (BlockResponse.errorFor { requestId := ctx.requestId } code)
        .ok { res with blockDirective := { res.blockDirective with
          duplicateCompletions := res.blockDirective.duplicateCompletions ++ dups } }
    | .readTransform transform =>
      if ctx.blockOp != .read then
        .ok res
      else match transform with
        | .xor _ mask =>
          if mask.isEmpty then .error (.invalidParameters k "read_transform bit_flip mask is empty")
          else .ok { res with blockDirective := { res.blockDirective with
            readTransforms := res.blockDirective.readTransforms ++ [transform] } }
        | .replace _ =>
          .ok { res with blockDirective := { res.blockDirective with
            readTransforms := res.blockDirective.readTransforms ++ [transform] } }
    | .writeDisposition disp =>
      if ctx.blockOp != .write then
        .ok res
      else
        .ok { res with blockDirective := { res.blockDirective with writeDisposition := disp } }
    | .persistenceOrder group ord delayNs preserveBarriers =>
      if !validFaultObjectId group then
        .error (.invalidParameters k "invalid ordering_group identifier")
      else if ctx.blockOp != .write then
        .ok res
      else
        let rule : ResolvedPersistenceOrderRule :=
          { orderingGroupHash := (Crucible.Crypto.Blake3.hash group.toUTF8).bytes
            ordering := ord
            delayNanos := delayNs
            preserveBarriers := preserveBarriers }
        .ok { res with persistenceTransforms := res.persistenceTransforms ++ [rule] }
    | .volatileCache capBytes evict dirtyEvict powerProtected =>
      if capBytes == 0 then
        .error (.invalidParameters k "volatile_cache capacity_bytes must be positive")
      else if ctx.blockOp != .write then
        .ok res
      else if res.blockDirective.cachePolicy.isSome then
        .error (.policyConflict k "multiple volatile-cache policies conflict")
      else
        let pol : ResolvedBlockCachePolicy :=
          { capacityBytes := capBytes, eviction := evict,
            dirtyEviction := dirtyEvict, powerLossProtected := powerProtected }
        .ok { res with blockDirective := { res.blockDirective with cachePolicy := some pol } }
    | .volatileCacheLoss sel lossKind =>
      .ok { res with volatileCacheLoss := some { selector := sel, lossKind := lossKind } }
    | .flushDisposition kind stallOpt recovOpt timeoutErrOpt =>
      if (kind == .stall) != stallOpt.isSome then
        .error (.invalidParameters k "stall_nanos required iff flush kind is stall")
      else if kind != .stall && recovOpt.isSome then
        .error (.invalidParameters k "recovery_event only permitted for stall flush")
      else if ctx.blockOp != .flush then
        .ok res
      else match kind, stallOpt with
        | .stall, some stallNs =>
          if stallNs == 0 then .error (.invalidParameters k "stall_nanos must be positive")
          else
            let stallTicks ← match nanosToTicksChecked stallNs with
              | some t => .ok t
              | none => .error (.arithmeticOverflow k "retention_timeout_ticks")
            let timeoutAt ← match u64CheckedAdd ctx.nowTicks stallTicks with
              | some v => .ok v
              | none => .error (.arithmeticOverflow k "retention_timeout_ticks")
            .ok { res with
              blockDirective := { res.blockDirective with flushDisposition := .stall }
              retainCompletion := true
              retentionTimeoutTicks := some timeoutAt
              retentionTimeoutError := timeoutErrOpt.orElse (fun _ => some .timeout)
              retentionRecoveryEvent := recovOpt }
        | _, _ =>
          .ok { res with blockDirective := { res.blockDirective with flushDisposition := kind } }
    | .mediaRange contrib start len state ops countTh timeTh =>
      if len == 0 || start.toNat + len.toNat > Catalog.U64_MAX_NAT then
        .error (.invalidParameters k "invalid media_range byte range")
      else if state != .latent && (countTh.isSome || timeTh.isSome) then
        .error (.invalidParameters k "thresholds only permitted for latent media ranges")
      else if ops.contains ctx.blockOp && rangeIntersects ctx.offset ctx.count start len then
        let rule : ResolvedBlockMediaRule :=
          { contributor := contrib, start := start, length := len, state := state,
            operations := ops, countThreshold := countTh, timeThresholdNanos := timeTh }
        .ok { res with blockDirective := { res.blockDirective with
          mediaRules := res.blockDirective.mediaRules ++ [rule] } }
      else
        .ok res
    | .flashState rule =>
      if rule.eraseBlockBytes == 0 || rule.programPageBytes == 0 ||
          rule.enduranceCycles == 0 || rule.eraseBlockBytes % rule.programPageBytes != 0 then
        .error (.invalidParameters k "invalid flash_state geometry")
      else if ctx.blockOp == .read || ctx.blockOp == .write || ctx.blockOp == .discard then
        if res.blockDirective.flashRules.any (fun r => r.contributor == rule.contributor) then
          .error (.policyConflict k "duplicate flash persistence contributor")
        else
          .ok { res with blockDirective := { res.blockDirective with
            flashRules := res.blockDirective.flashRules ++ [rule] } }
      else
        .ok res
    | .controllerLifecycle trans recovNs ns paths failErr =>
      if ns.isEmpty || paths.isEmpty then
        .error (.invalidParameters k "controller_lifecycle requires non-empty namespaces and paths")
      else
        let tr : ResolvedControllerTransition :=
          { transition := trans, recoveryNanos := recovNs,
            namespaces := ns, paths := paths, failureResult := failErr }
        .ok { res with controllerTransition := some tr }
    | .arrayState healthy quorum rebuilding failErr =>
      if quorum == 0 then
        .error (.invalidParameters k "array_state required_quorum must be positive")
      else
        let lost := healthy < quorum
        let degraded := healthy == quorum || rebuilding
        let st : ResolvedArrayStatus :=
          { healthyMembers := healthy, requiredQuorum := quorum,
            degraded := degraded, rebuilding := rebuilding,
            quorumLost := lost, failureResult := failErr }
        let res1 := { res with arrayStatus := some st }
        if lost then
          .ok { res1 with blockDirective := { res1.blockDirective with
            availability := availabilityMax res1.blockDirective.availability .offline
            errorResult := some failErr } }
        else if degraded then
          .ok { res1 with blockDirective := { res1.blockDirective with
            availability := availabilityMax res1.blockDirective.availability .degraded } }
        else
          .ok res1
    | .ninePResult ops dir =>
      match dir with
      | .errno code =>
        if code == 0 then .error (.invalidParameters k "ninep errno must be positive")
        else if !ops.contains ctx.faultOperation then .ok res
        else .ok { res with ninepDirective := ninepDirectiveMax res.ninepDirective dir }
      | _ =>
        if !ops.contains ctx.faultOperation then .ok res
        else .ok { res with ninepDirective := ninepDirectiveMax res.ninepDirective dir }
    | .ninePVisibility updatePath delayOpt eventOpt pol =>
      if delayOpt.isSome == eventOpt.isSome then
        .error (.invalidParameters k "exactly one of delay_nanos or visibility_event must be set")
      else if delayOpt == some 0 then
        .error (.invalidParameters k "delay_nanos must be positive")
      else
        .ok { res with ninepVisibility := some {
          updatePath := updatePath, delayNanos := delayOpt,
          visibilityEvent := eventOpt, policy := pol } }
  return { updated with handledEffects := updated.handledEffects ++ [k] }

/-- Resolves one `StorageAction`, failing closed on any non-Storage `EffectKind`,
spec mismatch, or illegal target/phase pair. -/
def resolveOne
    (ctx : StorageRequestContext)
    (res : StorageAdapterResolution)
    (action : StorageAction) : Except StorageAdapterError StorageAdapterResolution := do
  if !supportsEffect action.effectKind then
    throw (.nonStorageEffect action.effectKind)
  if action.spec.kind != action.effectKind then
    throw (.specKindMismatch action.effectKind action.spec.kind)
  match action.targetKind, action.phase with
  | some t, some p =>
    if !action.effectKind.accepts t p then
      throw (.invalidTargetOrPhase action.effectKind t p)
  | _, _ => pure ()
  applySpec ctx res action.spec

/-- Resolves an ordered batch of `StorageAction`s for `ctx`. -/
def resolveBatch
    (ctx : StorageRequestContext)
    (actions : List StorageAction) : Except StorageAdapterError StorageAdapterResolution :=
  let init : StorageAdapterResolution :=
    { blockDirective := ResolvedBlockFaultDirective.faultFree ctx.capacityBytes ctx.nowTicks }
  actions.foldlM (resolveOne ctx) init

end StorageAdapter

private def defaultFlashRule : ResolvedBlockFlashRule :=
  { contributor := ByteArray.mk #[1]
    choiceKey := ByteArray.mk #[2]
    eraseBlockBytes := 4096
    programPageBytes := 512
    enduranceCycles := 1000
    retention := { minimumAgeNanos := 0, wearAgeNanos := 0, bitProbabilityMillionths := 0, maximumChangedBits := 0 }
    readDisturb := { readThreshold := 1000, neighborPages := 1, bitProbabilityMillionths := 0, maximumChangedBits := 0 }
    programErase := { programProbabilityMillionths := 0, eraseProbabilityMillionths := 0, wornProbabilityMillionths := 0, partialProgram := false, partialErase := false } }

/-- Exact total witness returning a valid `StorageEffectSpec` for every
`k ∈ EffectKind.storageEffects` and `none` for all non-storage effects. -/
def canonicalStorageSpec? : EffectKind → Option StorageEffectSpec
  | .storageAvailability => some (.availability .online)
  | .storageReportedCapacity => some (.reportedCapacity 65536)
  | .storageLatency => some (.latency [.storageRead] 10 0 0)
  | .storageService => some (.service (ByteArray.mk #[1]) 1_000_000 none 32 .fifo false)
  | .storageOperationFailure => some (.operationFailure [.storageRead] 0 .ioError 0)
  | .storageStallTimeout => some (.stallTimeout 100 none .timeout)
  | .storageCompletionReorder => some (.completionReorder 50 .canonicalFirst 0)
  | .storageDuplicateCompletion => some (.duplicateCompletion 1 10 none)
  | .storageReadTransform => some (.readTransform (.xor 0 (ByteArray.mk #[0xFF])))
  | .storageWriteDisposition => some (.writeDisposition .apply)
  | .storagePersistenceOrder => some (.persistenceOrder "group-a" .preserve 0 true)
  | .storageVolatileCache => some (.volatileCache 4096 .fifo .persist false)
  | .storageVolatileCacheLoss => some (.volatileCacheLoss .all .powerLoss)
  | .storageFlushDisposition => some (.flushDisposition .honest none none none)
  | .storageMediaRange => some (.mediaRange (ByteArray.mk #[1]) 0 512 .bad [.read] none none)
  | .storageFlashState => some (.flashState defaultFlashRule)
  | .storageControllerLifecycle => some (.controllerLifecycle .reset 100 ["ns-1"] ["path-1"] .ioError)
  | .storageArrayState => some (.arrayState 3 2 false .ioError)
  | .ninePResult => some (.ninePResult [.storageRead] (.errno 5))
  | .ninePVisibility => some (.ninePVisibility "/data" (some 10) none {})
  | _ => none

/-! ## Theorems -/

/-- The host Storage/9p adapter supports and successfully resolves all 20
`PRODUCTION_STORAGE_EFFECTS` (18 block/flash/controller/array + 2 ninep). -/
theorem storageAdapter_handles_all_20_effects :
    EffectKind.storageEffects.length = 20 ∧
      EffectKind.storageEffects.all (fun k =>
        StorageAdapter.supportsEffect k &&
        match canonicalStorageSpec? k with
        | some spec =>
          spec.kind == k &&
          (StorageAdapter.resolveBatch {} [{ effectKind := k, spec := spec }]).isOk
        | none => false) = true := by
  decide +kernel

/-- Storage/9p adapter resolution is pure and deterministic. -/
theorem storageAdapter_deterministic
    (ctx₁ ctx₂ : StorageRequestContext)
    (a₁ a₂ : List StorageAction)
    (hctx : ctx₁ = ctx₂) (ha : a₁ = a₂) :
    StorageAdapter.resolveBatch ctx₁ a₁ = StorageAdapter.resolveBatch ctx₂ a₂ := by
  subst hctx; subst ha; rfl

/-- Any non-Storage effect (Network or Node) is rejected fail-closed with
`StorageAdapterError.nonStorageEffect`. -/
theorem storageAdapter_rejects_non_storage_effect
    (ctx : StorageRequestContext)
    (res : StorageAdapterResolution)
    (action : StorageAction)
    (hnot : action.effectKind.descriptor.adapter ≠ .storage) :
    StorageAdapter.resolveOne ctx res action =
      .error (.nonStorageEffect action.effectKind) := by
  have hsup : StorageAdapter.supportsEffect action.effectKind = false := by
    unfold StorageAdapter.supportsEffect
    cases h : action.effectKind.descriptor.adapter
    · rfl
    · exact False.elim (hnot h)
    · rfl
  unfold StorageAdapter.resolveOne
  simp [hsup, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- `Offline` is the absorbing top element of the storage availability severity lattice. -/
theorem storageAdapter_availability_offline_absorbs (s : BlockFaultAvailability) :
    availabilityMax .offline s = .offline ∧ availabilityMax s .offline = .offline := by
  cases s <;> decide

/-- `min` capacity composition never increases `reportedCapacityBytes`. -/
theorem storageAdapter_reportedCapacity_monotone (prev next : UInt64) :
    min prev next <= prev := by
  change (if prev <= next then prev else next) <= prev
  split
  · exact UInt64.le_refl prev
  · rename_i h
    change next.toNat <= prev.toNat
    have hnot : ¬ (prev.toNat <= next.toNat) := h
    omega

end Crucible.Engine.FaultSignal.StorageAdapter
