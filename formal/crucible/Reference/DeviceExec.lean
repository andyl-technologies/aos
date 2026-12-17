import Crucible.Crypto.Blake3
import Crucible.Device.BlockExec
import Crucible.Device.NetLinkExec
import Crucible.Device.NinepExec
import Reference.Json
import Reference.Run

/-!
# Reference command `"device-exec"` (`NetLinkExec`, `BlockExec`, `NinepExec`)

Exposes the `"device-exec"` vector command dispatching on `"op"`:

* `"netlink_exec"` — executes a `NetLinkState` transcript using exact
  `Crucible.Core.RngExec` counter/event streams (`LinkFrameDrawKey`),
  `Probability`, `LinkFaults`, `u128` bandwidth serialization delay,
  `LinkCorruptionStrategy::{BitFlip, FieldMutation, Truncation}`,
  `PastDeliveryPolicy`, and canonical `FrameDeliveryKey` ordering.
* `"block_exec"` — executes a `BlockDeviceExec` / `BlockServiceState` / wire
  codec transcript over a 4 KiB `BaseImage` + `CowOverlay`, supporting
  `BlockDurabilityConfig`, volatile/controller caches, `lose_volatile` /
  `lose_controller`, torn writes, discard semantics, FIFO/StrictPriority/WRR
  service queues, media error rules, and little-endian binary wire frames.
* `"ninep_exec"` — executes a `NinepDeviceExec` / 9P2000.L wire codec /
  `FsTree` / `NinepVisibilityState` transcript supporting raw framed 9P
  requests, typed 9P operations, BLAKE3 `qidPath` & `canonicalBytes` hashes,
  visibility commits/frontiers/compaction/lookups, and
  `Normal`/`Errno`/`Stale`/`Misdirected` result directives.
-/

open Lean
open Crucible.Crypto.Blake3

namespace Reference.DeviceExec

/-! ## Shared JSON / byte helpers -/

private def parseHexBytes (j : Json) (key : String) (default : ByteArray := ByteArray.empty) :
    Except String ByteArray := do
  match fieldOpt String j key with
  | none => return default
  | some h =>
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw s!"invalid hex in '{key}'"

private def parseBytesOpt (j : Json) (hexKey textKey : String) : Except String ByteArray := do
  if let some h := fieldOpt String j hexKey then
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw s!"invalid hex in '{hexKey}'"
  else if let some t := fieldOpt String j textKey then
    return t.toUTF8
  else if let some zeroLen := fieldOpt Nat j "zero_len" then
    return ByteArray.mk (Array.replicate zeroLen (0 : UInt8))
  else
    return ByteArray.empty

/-- Normalizes an up-to-32-byte identifier to fixed 32 bytes (right-zero-padded),
matching Rust `[u8; 32]` contributor, class, update, and event identities. -/
private def padBytes32 (bs : ByteArray) (label : String) : Except String ByteArray :=
  if bs.size > 32 then
    .error s!"'{label}' exceeds 32 bytes (got {bs.size})"
  else
    .ok (bs ++ ByteArray.mk (Array.replicate (32 - bs.size) (0 : UInt8)))

private def u64Field (j : Json) (key : String) (default : UInt64 := 0) : UInt64 :=
  UInt64.ofNat (fieldOr Nat j key default.toNat)

private def u32Field (j : Json) (key : String) (default : UInt32 := 0) : UInt32 :=
  UInt32.ofNat (fieldOr Nat j key default.toNat)

private def u16Field (j : Json) (key : String) (default : UInt16 := 0) : UInt16 :=
  UInt16.ofNat (fieldOr Nat j key default.toNat)

private def u8Field (j : Json) (key : String) (default : UInt8 := 0) : UInt8 :=
  UInt8.ofNat (fieldOr Nat j key default.toNat)

private def optObj (j : Json) (key : String) : Option Json :=
  match j.getObjVal? key with
  | .ok .null => none
  | .ok v => some v
  | .error _ => none

/-! ## `"netlink_exec"` (`Crucible.Device.NetLinkExec`) -/

section NetLink

open Crucible.Device.NetLinkExec

private def parseProbability (j : Json) : Probability :=
  { numerator := u64Field j "numerator" 0
    denominator := u64Field j "denominator" 1 }

private def parseCorruptionStrategy (j : Json) : Except String LinkCorruptionStrategy := do
  let kind ← field String j "kind"
  match kind with
  | "bit_flip" => return .bitFlip (u32Field j "max_bits" 1)
  | "field_mutation" => return .fieldMutation
  | "truncation" => return .truncation (u64Field j "max_bytes" 1)
  | other => throw s!"unknown corruption strategy '{other}'"

def parseLinkFaults (j : Json) : Except String LinkFaults := do
  let bw := (fieldOr (List Nat) j "bandwidth_bits_per_sec" []).map UInt64.ofNat
  let addLoss := (items j "additional_loss").map parseProbability
  let strategies ← (items j "corruption_strategies").mapM parseCorruptionStrategy
  let loss :=
    match optObj j "loss" with
    | some lj => parseProbability lj
    | none => Probability.NEVER
  let duplicate :=
    match optObj j "duplicate" with
    | some dj => parseProbability dj
    | none => Probability.NEVER
  let corrupt :=
    match optObj j "corrupt" with
    | some cj => parseProbability cj
    | none => Probability.NEVER
  return {
    partitioned := flag j "partitioned"
    addedLatencyTicks := u64Field j "added_latency_ticks" 0
    jitterWindowTicks := u64Field j "jitter_window_ticks" 0
    reorderWindowTicks := u64Field j "reorder_window_ticks" 0
    bandwidthBitsPerSec := bw
    loss
    additionalLoss := addLoss
    duplicate
    duplicateGapTicks := u64Field j "duplicate_gap_ticks" 0
    corrupt
    corruptionStrategies := strategies
  }

private def parsePastPolicy (s : String) : Except String PastDeliveryPolicy :=
  match s with
  | "fail_loud" => .ok .failLoud
  | "clamp_to_future" => .ok .clampToFuture
  | other => .error s!"unknown past_delivery_policy '{other}'"

private def parseFrameDraws (j : Json) : FrameDraws :=
  { jitter := u64Field j "jitter" 0
    reorder := u64Field j "reorder" 0
    loss := u64Field j "loss" 0
    additionalLoss := ((fieldOr (List Nat) j "additional_loss" []).map UInt64.ofNat).toArray
    duplicate := u64Field j "duplicate" 0
    corrupt := u64Field j "corrupt" 0
    corruptionSelectors := ((fieldOr (List Nat) j "corruption_selectors" []).map UInt64.ofNat).toArray }

private def parseResolvedEffects (j : Json) : ResolvedNetworkFrameEffects :=
  { latencyDeltaTicks := fieldOr Int j "latency_delta_ticks" 0
    additionalDelayTicks := u64Field j "additional_delay_ticks" 0
    serializationRateCapBps := (fieldOpt Nat j "serialization_rate_cap_bps").map UInt64.ofNat
    serializationAccounted := flag j "serialization_accounted"
    drop := flag j "drop"
    duplicateGapsTicks := (fieldOr (List Nat) j "duplicate_gaps_ticks" []).map UInt64.ofNat }

private def parseFrame (j : Json) : Except String Frame := do
  let payload ← parseBytesOpt j "payload_hex" "payload_text"
  let resolvedEffects :=
    match optObj j "resolved_effects" with
    | some ej => parseResolvedEffects ej
    | none => {}
  return {
    emitIcount := u64Field j "emit_icount" 0
    frameId := u32Field j "frame_id" 0
    payload
    resolvedEffects
  }

private def deliveryJson (d : Delivery) : Json :=
  Json.mkObj
    [("delivery_icount", Json.num d.key.deliveryIcount.toNat),
     ("src_node", Json.num d.key.srcNode.toNat),
     ("seq", Json.num d.key.seq.toNat),
     ("frame_id", Json.num d.frameId.toNat),
     ("payload_hex", Json.str (bytesToHex d.payload))]

private def frameDrawsJson (d : FrameDraws) : Json :=
  Json.mkObj
    [("jitter", Json.num d.jitter.toNat),
     ("reorder", Json.num d.reorder.toNat),
     ("loss", Json.num d.loss.toNat),
     ("additional_loss", listJson (fun v => Json.num v.toNat) d.additionalLoss.toList),
     ("duplicate", Json.num d.duplicate.toNat),
     ("corrupt", Json.num d.corrupt.toNat),
     ("corruption_selectors", listJson (fun v => Json.num v.toNat) d.corruptionSelectors.toList)]

private def netLinkErrorJson : NetLinkError → Json
  | .linkLatencyBelowFloor base floor =>
    Json.mkObj [("kind", Json.str "link_latency_below_floor"),
      ("base_latency_ticks", Json.num base.toNat), ("floor_ticks", Json.num floor.toNat)]
  | .tickOverflow base delta =>
    Json.mkObj [("kind", Json.str "tick_overflow"),
      ("base_tick", Json.num base.toNat), ("delta_ticks", Json.num delta.toNat)]
  | .responseSequenceOverflow seq =>
    Json.mkObj [("kind", Json.str "response_sequence_overflow"), ("sequence", Json.num seq.toNat)]
  | .deliveryReorderedIntoPast del frontier =>
    Json.mkObj [("kind", Json.str "delivery_reordered_into_past"),
      ("delivery_icount", Json.num del.toNat), ("consumer_frontier", Json.num frontier.toNat)]
  | .clockRegression cur lim =>
    Json.mkObj [("kind", Json.str "clock_regression"),
      ("current_icount", Json.num cur.toNat), ("limit_icount", Json.num lim.toNat)]

private def runNetLinkExec (input : Json) : Except String Json := do
  let srcNode := u32Field input "src_node" 0
  let baseLatency := u64Field input "base_latency_ticks" 1000
  let floorTicks := u64Field input "floor_ticks" 1
  let initFaults ←
    match optObj input "faults" with
    | some fj => parseLinkFaults fj
    | none => pure LinkFaults.none
  let mut link ←
    match NetLinkState.new srcNode baseLatency floorTicks initFaults with
    | .ok s => pure s
    | .error e =>
      return Json.mkObj [("ok", Json.bool false), ("error", netLinkErrorJson e)]

  let rootSeed := u64Field input "root_seed" 0
  let rngDomain := fieldOr String input "rng_domain" Crucible.Core.Rng.DECISION_RNG_NAME_HASH_DOMAIN
  let rngName := fieldOr String input "rng_name" "netlink"
  let mut stream := forkDeviceRng rootSeed rngDomain rngName

  let mut stepResults : List Json := []
  for step in items input "steps" do
    let kind ← field String step "op"
    match kind with
    | "emit" =>
      let frame ← parseFrame step
      let draws :=
        match optObj step "draws" with
        | some dj => parseFrameDraws dj
        | none => {}
      let policy ← parsePastPolicy (fieldOr String step "policy" "fail_loud")
      match link.emit frame draws policy with
      | .ok (deliveries, nextLink) =>
        link := nextLink
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "emit"),
           ("ok", Json.bool true),
           ("deliveries", listJson deliveryJson deliveries)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "emit"),
           ("ok", Json.bool false),
           ("error", netLinkErrorJson e)]]
    | "emit_from_rng" =>
      let frame ← parseFrame step
      let policy ← parsePastPolicy (fieldOr String step "policy" "fail_loud")
      match link.emitFromRng frame stream policy with
      | .ok (deliveries, draws, nextLink, nextStream) =>
        link := nextLink
        stream := nextStream
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "emit_from_rng"),
           ("ok", Json.bool true),
           ("draws", frameDrawsJson draws),
           ("deliveries", listJson deliveryJson deliveries)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "emit_from_rng"),
           ("ok", Json.bool false),
           ("error", netLinkErrorJson e)]]
    | "emit_with_event_rng" =>
      let frame ← parseFrame step
      let key : LinkFrameDrawKey := {
        direction := u8Field step "direction" 0
        producerSequence := u64Field step "producer_sequence" 0
      }
      let cursor := u64Field step "cursor" link.rngPosition
      let policy ← parsePastPolicy (fieldOr String step "policy" "fail_loud")
      let evStream := eventDeviceRng rootSeed rngDomain rngName key
      match link.emitWithEventRng frame evStream cursor policy with
      | .ok (deliveries, draws, nextLink) =>
        link := nextLink
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "emit_with_event_rng"),
           ("ok", Json.bool true),
           ("draw_key_hex", Json.str (bytesToHex key.encode)),
           ("draws", frameDrawsJson draws),
           ("deliveries", listJson deliveryJson deliveries)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "emit_with_event_rng"),
           ("ok", Json.bool false),
           ("error", netLinkErrorJson e)]]
    | "deliver_due" =>
      let limit := u64Field step "limit" 0
      match link.deliverDue limit with
      | .ok (due, nextLink) =>
        link := nextLink
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "deliver_due"),
           ("ok", Json.bool true),
           ("deliveries", listJson deliveryJson due)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "deliver_due"),
           ("ok", Json.bool false),
           ("error", netLinkErrorJson e)]]
    | "set_faults" =>
      let nextFaults ←
        match optObj step "faults" with
        | some fj => parseLinkFaults fj
        | none => pure LinkFaults.none
      link := link.setFaults nextFaults
      stepResults := stepResults ++ [Json.mkObj
        [("op", Json.str "set_faults"),
         ("ok", Json.bool true),
         ("effective_latency_ticks", Json.num link.effectiveLatencyTicks.toNat),
         ("lookahead_recompute_pending", Json.bool link.lookaheadRecomputePending)]]
    | "drop_inflight" =>
      let (dropped, nextLink) := link.dropInflight
      link := nextLink
      stepResults := stepResults ++ [Json.mkObj
        [("op", Json.str "drop_inflight"),
         ("ok", Json.bool true),
         ("dropped", listJson deliveryJson dropped)]]
    | "serialization_delay" =>
      let lenBytes := u64Field step "len_bytes" 0
      let bps := u64Field step "bits_per_sec" 0
      stepResults := stepResults ++ [Json.mkObj
        [("op", Json.str "serialization_delay"),
         ("checked", optJson (fun v => Json.num v.toNat) (checkedSerializationDelayBitsPerSec lenBytes bps)),
         ("saturating", Json.num (serializationDelayBitsPerSec lenBytes bps).toNat)]]
    | other => throw s!"unknown netlink_exec step op '{other}'"

  return Json.mkObj
    [("ok", Json.bool true),
     ("steps", Json.arr stepResults.toArray),
     ("state", Json.mkObj
       [("current_icount", Json.num link.currentIcount.toNat),
        ("effective_latency_ticks", Json.num link.effectiveLatencyTicks.toNat),
        ("next_seq", Json.num link.nextSeq.toNat),
        ("rng_position", Json.num link.rngPosition.toNat),
        ("tx_free_at", Json.num link.txFreeAt.toNat),
        ("inflight_len", Json.num link.inflight.len),
        ("next_event", optJson (fun v => Json.num v.toNat) link.inflight.nextExactLocalEvent),
        ("lookahead_recompute_pending", Json.bool link.lookaheadRecomputePending)])]

end NetLink

/-! ## `"block_exec"` (`Crucible.Device.BlockExec`) -/

section Block

open Crucible.Device.BlockExec

def parseBlockOp : String → Except String BlockOp
  | "read" => .ok .read
  | "write" => .ok .write
  | "flush" => .ok .flush
  | "get_length" => .ok .getLength
  | "discard" => .ok .discard
  | other => .error s!"unknown block op '{other}'"

private def blockOpName : BlockOp → String
  | .read => "read"
  | .write => "write"
  | .flush => "flush"
  | .getLength => "get_length"
  | .discard => "discard"

private def blockStatusName : BlockStatus → String
  | .ok => "ok"
  | .error => "error"
  | .transportReset => "transport_reset"
  | .duplicateIgnored => "duplicate_ignored"
  | .duplicateProtocolError => "duplicate_protocol_error"
  | .retryPreserveId => "retry_preserve_id"
  | .retryNewId => "retry_new_id"
  | .dropCompletion => "drop_completion"

private def parseBlockStatus : String → Except String BlockStatus
  | "ok" => .ok .ok
  | "error" => .ok .error
  | "transport_reset" => .ok .transportReset
  | "duplicate_ignored" => .ok .duplicateIgnored
  | "duplicate_protocol_error" => .ok .duplicateProtocolError
  | "retry_preserve_id" => .ok .retryPreserveId
  | "retry_new_id" => .ok .retryNewId
  | "drop_completion" => .ok .dropCompletion
  | other => .error s!"unknown block status '{other}'"

private def blockErrorCodeName : BlockErrorCode → String
  | .offline => "offline"
  | .readOnly => "read_only"
  | .invalidRange => "invalid_range"
  | .busy => "busy"
  | .timeout => "timeout"
  | .mediumError => "medium_error"
  | .integrityError => "integrity_error"
  | .ioError => "io_error"
  | .noSpace => "no_space"
  | .notFound => "not_found"
  | .stale => "stale"

private def parseBlockErrorCode : String → Except String BlockErrorCode
  | "offline" => .ok .offline
  | "read_only" => .ok .readOnly
  | "invalid_range" => .ok .invalidRange
  | "busy" => .ok .busy
  | "timeout" => .ok .timeout
  | "medium_error" => .ok .mediumError
  | "integrity_error" => .ok .integrityError
  | "io_error" => .ok .ioError
  | "no_space" => .ok .noSpace
  | "not_found" => .ok .notFound
  | "stale" => .ok .stale
  | other => .error s!"unknown block error code '{other}'"

private def parseCompletionDurability : String → Except String BlockCompletionDurability
  | "controller_accepted" => .ok .controllerAccepted
  | "volatile_cache_accepted" => .ok .volatileCacheAccepted
  | "durable" => .ok .durable
  | other => .error s!"unknown completion_durability '{other}'"

private def parseDiscardSemantics : String → Except String BlockDiscardSemantics
  | "deterministic_zero" => .ok .deterministicZero
  | "reads_old_data" => .ok .readsOldData
  | "undefined_keyed" => .ok .undefinedKeyed
  | other => .error s!"unknown discard_semantics '{other}'"

def parseDurabilityConfig (j : Json) (defaultLen : UInt64) :
    Except String BlockDurabilityConfig := do
  let len := u64Field j "length_bytes" defaultLen
  let defaultMax := if len == 0 then 1 else len
  let discardSem ← parseDiscardSemantics (fieldOr String j "discard_semantics" "deterministic_zero")
  let compDur ← parseCompletionDurability (fieldOr String j "completion_durability" "durable")
  return {
    lengthBytes := len
    atomicWriteBytes := u32Field j "atomic_write_bytes" 1
    maximumRequestBytes := u64Field j "maximum_request_bytes" defaultMax
    discardGranularityBytes := u32Field j "discard_granularity_bytes" 0
    discardSemantics := discardSem
    volatileCacheBytes := u64Field j "volatile_cache_bytes" 0
    cacheEntries := u32Field j "cache_entries" 0
    controllerBufferBytes := u64Field j "controller_buffer_bytes" 0
    controllerEntries := u32Field j "controller_entries" 0
    retainedVersions := u32Field j "retained_versions" 1
    completionDurability := compDur
  }

private def parseSpan (j : Json) : BlockFaultByteSpan :=
  { start := u64Field j "start" 0, length := u64Field j "length" 0 }

private def parseWriteDisposition (j : Json) : Except String BlockFaultWriteDisposition := do
  let kind ← field String j "kind"
  match kind with
  | "apply" => return .apply
  | "lost" => return .lost
  | "torn" => return .torn ((items j "spans").map parseSpan)
  | "program_failure" => return .programFailure ((items j "spans").map parseSpan)
  | "misdirected" => return .misdirected (u64Field j "destination_offset" 0)
  | other => throw s!"unknown write_disposition '{other}'"

private def parseFlushDisposition (j : Json) : Except String BlockFaultFlushDisposition := do
  let kind ← field String j "kind"
  match kind with
  | "honest" => return .honest
  | "lie" => return .lie
  | "stall" => return .stall
  | "error" =>
    let code ← parseBlockErrorCode (← field String j "code")
    return .error code
  | other => throw s!"unknown flush_disposition '{other}'"

private def parseReadTransform (j : Json) : Except String BlockFaultReadTransform := do
  let kind ← field String j "kind"
  match kind with
  | "xor" =>
    let mask ← parseHexBytes j "mask_hex"
    return .xor (u64Field j "offset" 0) mask
  | "replace" =>
    let rep ← parseHexBytes j "replacement_hex"
    return .replace rep
  | other => throw s!"unknown read_transform '{other}'"

private def parseCachePolicy (j : Json) : Except String ResolvedBlockCachePolicy := do
  let eviction ←
    match fieldOr String j "eviction" "fifo" with
    | "fifo" => pure BlockFaultCacheEviction.fifo
    | "lru" => pure BlockFaultCacheEviction.lru
    | "writeback_sequence" => pure BlockFaultCacheEviction.writebackSequence
    | other => throw s!"unknown cache eviction '{other}'"
  let dirtyEviction ←
    match optObj j "dirty_eviction" with
    | none => pure BlockFaultDirtyEviction.persist
    | some dj =>
      match fieldOr String dj "kind" "persist" with
      | "persist" => pure BlockFaultDirtyEviction.persist
      | "fail" =>
        let code ← parseBlockErrorCode (← field String dj "code")
        pure (BlockFaultDirtyEviction.fail code)
      | other => throw s!"unknown dirty_eviction '{other}'"
  return {
    capacityBytes := u64Field j "capacity_bytes" 0
    eviction
    dirtyEviction
    powerLossProtected := flag j "power_loss_protected"
  }

private def parseMediaRule (j : Json) : Except String ResolvedBlockMediaRule := do
  let contributor ← padBytes32 (← parseHexBytes j "contributor_hex") "contributor_hex"
  let ops ← (fieldOr (List String) j "operations" []).mapM parseBlockOp
  let state ←
    match fieldOr String j "state" "bad" with
    | "bad" => pure BlockMediaRangeState.bad
    | "latent" => pure BlockMediaRangeState.latent
    | "poisoned" => pure BlockMediaRangeState.poisoned
    | "read_only" => pure BlockMediaRangeState.readOnly
    | other => throw s!"unknown media state '{other}'"
  return {
    contributor
    start := u64Field j "start" 0
    length := u64Field j "length" 0
    state
    operations := ops
    countThreshold := (fieldOpt Nat j "count_threshold").map UInt64.ofNat
    timeThresholdNanos := (fieldOpt Nat j "time_threshold_nanos").map UInt64.ofNat
  }

private def parseDirective (j : Json) (defaultCap : UInt64) :
    Except String ResolvedBlockFaultDirective := do
  let availability ←
    match fieldOr String j "availability" "online" with
    | "online" => pure BlockFaultAvailability.online
    | "read_only" => pure BlockFaultAvailability.readOnly
    | "offline" => pure BlockFaultAvailability.offline
    | other => throw s!"unknown availability '{other}'"
  let errResult ←
    match fieldOpt String j "error_result" with
    | none => pure none
    | some s => pure (some (← parseBlockErrorCode s))
  let writeDisp ←
    match optObj j "write_disposition" with
    | none => pure BlockFaultWriteDisposition.apply
    | some wj => parseWriteDisposition wj
  let flushDisp ←
    match optObj j "flush_disposition" with
    | none => pure BlockFaultFlushDisposition.honest
    | some fj => parseFlushDisposition fj
  let readTransforms ← (items j "read_transforms").mapM parseReadTransform
  let mediaRules ← (items j "media_rules").mapM parseMediaRule
  let cachePolicy ←
    match optObj j "cache_policy" with
    | none => pure none
    | some cj => pure (some (← parseCachePolicy cj))
  return {
    availability
    reportedCapacityBytes := u64Field j "reported_capacity_bytes" defaultCap
    errorResult := errResult
    additionalLatencyNanos := u64Field j "additional_latency_nanos" 0
    executionTicks := u64Field j "execution_ticks" 0
    readTransforms
    mediaRules
    writeDisposition := writeDisp
    flushDisposition := flushDisp
    cachePolicy
  }

private def parseServiceRule (j : Json) : Except String ResolvedBlockServiceRule := do
  let contributor ← padBytes32 (← parseHexBytes j "contributor_hex") "contributor_hex"
  let discipline ←
    match fieldOr String j "discipline" "fifo" with
    | "fifo" => pure BlockServiceDiscipline.fifo
    | "strict_priority" => pure BlockServiceDiscipline.strictPriority
    | "weighted_round_robin" => pure BlockServiceDiscipline.weightedRoundRobin
    | other => throw s!"unknown service discipline '{other}'"
  let classes ← (items j "classes").mapM fun cj => do
    let cid ← padBytes32 (← parseHexBytes cj "class_id_hex") "class_id_hex"
    let ops ← (fieldOr (List String) cj "operations" []).mapM parseBlockOp
    return {
      classId := cid
      operations := ops
      priority := u16Field cj "priority" 0
      weight := u64Field cj "weight" 1
    }
  return {
    contributor
    bytesPerSecond := u64Field j "bytes_per_sec" 1
    iops := (fieldOpt Nat j "iops").map UInt64.ofNat
    queueDepth := u32Field j "queue_depth" 1
    discipline
    classes
    rebuildSharesService := flag j "rebuild_shares_service"
  }

private def blockResponseJson (resp : BlockResponse) : Json :=
  let encodedHex :=
    match resp.encode with
    | .ok bs => bytesToHex bs
    | .error _ => ""
  let errName : Json :=
    match resp.errorCode with
    | .ok code => Json.str (blockErrorCodeName code)
    | .error _ => Json.null
  Json.mkObj
    [("status", Json.str (blockStatusName resp.status)),
     ("epoch", Json.num resp.epoch.toNat),
     ("request_id", Json.num resp.requestId.toNat),
     ("error_code", errName),
     ("data_hex", Json.str (bytesToHex resp.data)),
     ("encoded_hex", Json.str encodedHex)]

private def serviceCompletionJson (c : BlockServiceCompletion) : Json :=
  Json.mkObj
    [("contributor_hex", Json.str (bytesToHex c.contributor)),
     ("sequence", Json.num c.sequence.toNat),
     ("started_ticks", Json.num c.startedTicks.toNat),
     ("finished_ticks", Json.num c.finishedTicks.toNat),
     ("busy_epoch_bytes", Json.num c.busyEpochBytes),
     ("busy_epoch_operations", Json.num c.busyEpochOperations)]

private def blockErrorToString : BlockError → String
  | .outOfRange off len devLen => s!"out_of_range({off},{len},{devLen})"
  | .codec e => s!"codec({repr e})"
  | .invalidDirective r => s!"invalid_directive({r})"
  | .cacheFull req avail => s!"cache_full({req},{avail})"
  | .serviceQueueFull _ depth => s!"service_queue_full({depth})"

/-- Parses a `BlockDeviceExec` initialization object (for `world.blocks`),
hydrating `BaseImage` (`base_hex` / `base_utf8` / `base_text`, zero-padded to
`length_bytes` / `capacity_bytes`), `CowOverlay.empty`, and optional
`durability` / `durability_config` via `parseDurabilityConfig`. -/
def parseBlockDeviceExec (j : Json) : Except String BlockDeviceExec := do
  let rawBase ←
    if let some h := fieldOpt String j "base_hex" then
      match bytesOfHex? h with
      | some bs => pure bs
      | none => throw "invalid hex in 'base_hex'"
    else if let some t := fieldOpt String j "base_utf8" then
      pure t.toUTF8
    else if let some t := fieldOpt String j "base_text" then
      pure t.toUTF8
    else
      pure ByteArray.empty
  let durObj :=
    match optObj j "durability" with
    | some d => some d
    | none => optObj j "durability_config"
  let explicitLen : Option UInt64 :=
    match fieldOpt Nat j "length_bytes" with
    | some n => some (UInt64.ofNat n)
    | none =>
      match fieldOpt Nat j "capacity_bytes" with
      | some n => some (UInt64.ofNat n)
      | none =>
        match durObj.bind (fun dj => fieldOpt Nat dj "length_bytes") with
        | some n => some (UInt64.ofNat n)
        | none => none
  let baseBytes ←
    match explicitLen with
    | none => pure rawBase
    | some len =>
      if rawBase.size > len.toNat then
        throw s!"block base image ({rawBase.size} bytes) exceeds length ({len.toNat})"
      else if rawBase.size < len.toNat then
        pure (rawBase ++ ByteArray.mk (Array.replicate (len.toNat - rawBase.size) (0 : UInt8)))
      else
        pure rawBase
  let base := BaseImage.new baseBytes
  match durObj with
  | none => pure (BlockDeviceExec.writeThrough base)
  | some dj =>
    let cfg ← parseDurabilityConfig dj base.len
    match BlockDeviceExec.withConfig base cfg with
    | .ok dev => pure dev
    | .error e => throw (blockErrorToString e)

private def runBlockExec (input : Json) : Except String Json := do
  let baseBytes ← parseBytesOpt input "base_hex" "base_text"
  let base := BaseImage.new baseBytes
  let mut dev ←
    match optObj input "durability_config" with
    | none => pure (BlockDeviceExec.writeThrough base)
    | some cj =>
      let cfg ← parseDurabilityConfig cj base.len
      match BlockDeviceExec.withConfig base cfg with
      | .ok d => pure d
      | .error e => throw (blockErrorToString e)

  let mut service := BlockServiceState.empty
  let mut stepResults : List Json := []

  for step in items input "steps" do
    let op ← field String step "op"
    match op with
    | "read" | "write" | "flush" | "get_length" | "discard" =>
      let bop ← parseBlockOp op
      let data ← parseBytesOpt step "data_hex" "data_text"
      let cnt :=
        if bop == .write then UInt32.ofNat data.size
        else u32Field step "count" 0
      let req : BlockRequest := {
        op := bop
        epoch := u64Field step "epoch" 0
        requestId := u32Field step "request_id" 0
        offset := u64Field step "offset" 0
        count := cnt
        data
      }
      let dir ←
        match optObj step "directive" with
        | none => pure (ResolvedBlockFaultDirective.faultFree dev.base.len)
        | some dj => parseDirective dj dev.base.len
      match dev.executeRequest req dir with
      | .ok (resp, dups, nextDev) =>
        dev := nextDev
        let dupJsons := dups.map fun (gap, dresp) =>
          Json.mkObj [("gap_ticks", Json.num gap.toNat), ("response", blockResponseJson dresp)]
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str op),
           ("ok", Json.bool true),
           ("response", blockResponseJson resp),
           ("duplicates", Json.arr dupJsons.toArray)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str op),
           ("ok", Json.bool false),
           ("error", Json.str (blockErrorToString e))]]
    | "raw_request" =>
      let raw ← parseHexBytes step "frame_hex"
      match BlockRequest.decode raw with
      | .error ce =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "raw_request"),
           ("ok", Json.bool false),
           ("codec_error", Json.str (toString (repr ce)))]]
      | .ok req =>
        let dir ←
          match optObj step "directive" with
          | none => pure (ResolvedBlockFaultDirective.faultFree dev.base.len)
          | some dj => parseDirective dj dev.base.len
        match dev.executeRequest req dir with
        | .ok (resp, _, nextDev) =>
          dev := nextDev
          stepResults := stepResults ++ [Json.mkObj
            [("op", Json.str "raw_request"),
             ("ok", Json.bool true),
             ("decoded_op", Json.str (blockOpName req.op)),
             ("response", blockResponseJson resp)]]
        | .error e =>
          stepResults := stepResults ++ [Json.mkObj
            [("op", Json.str "raw_request"),
             ("ok", Json.bool false),
             ("error", Json.str (blockErrorToString e))]]
    | "wire_request_roundtrip" =>
      let bop ← parseBlockOp (← field String step "request_op")
      let data ← parseBytesOpt step "data_hex" "data_text"
      let cnt :=
        if bop == .write then UInt32.ofNat data.size
        else u32Field step "count" 0
      let req : BlockRequest := {
        op := bop
        epoch := u64Field step "epoch" 0
        requestId := u32Field step "request_id" 0
        offset := u64Field step "offset" 0
        count := cnt
        data
      }
      match req.encode with
      | .error ce =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "wire_request_roundtrip"), ("ok", Json.bool false),
           ("codec_error", Json.str (toString (repr ce)))]]
      | .ok enc =>
        match BlockRequest.decode enc with
        | .error ce =>
          stepResults := stepResults ++ [Json.mkObj
            [("op", Json.str "wire_request_roundtrip"), ("ok", Json.bool false),
             ("codec_error", Json.str (toString (repr ce)))]]
        | .ok dec =>
          stepResults := stepResults ++ [Json.mkObj
            [("op", Json.str "wire_request_roundtrip"),
             ("ok", Json.bool true),
             ("encoded_hex", Json.str (bytesToHex enc)),
             ("roundtrip_eq", Json.bool (dec == req))]]
    | "wire_response_roundtrip" =>
      let status ← parseBlockStatus (← field String step "status")
      let data ← parseBytesOpt step "data_hex" "data_text"
      let resp : BlockResponse := {
        status
        epoch := u64Field step "epoch" 0
        requestId := u32Field step "request_id" 0
        data
      }
      match resp.encode with
      | .error ce =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "wire_response_roundtrip"), ("ok", Json.bool false),
           ("codec_error", Json.str (toString (repr ce)))]]
      | .ok enc =>
        match BlockResponse.decode enc with
        | .error ce =>
          stepResults := stepResults ++ [Json.mkObj
            [("op", Json.str "wire_response_roundtrip"), ("ok", Json.bool false),
             ("codec_error", Json.str (toString (repr ce)))]]
        | .ok dec =>
          stepResults := stepResults ++ [Json.mkObj
            [("op", Json.str "wire_response_roundtrip"),
             ("ok", Json.bool true),
             ("encoded_hex", Json.str (bytesToHex enc)),
             ("roundtrip_eq", Json.bool (dec == resp))]]
    | "lose_volatile" =>
      let seqs :=
        match fieldOpt (List Nat) step "sequences" with
        | some xs => xs.map UInt64.ofNat
        | none => dev.faults.volatileLossCandidates (flag step "include_protected")
      match dev.loseStorageVolatile seqs with
      | .ok nextDev =>
        dev := nextDev
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "lose_volatile"),
           ("ok", Json.bool true),
           ("dropped_sequences", listJson (fun s => Json.num s.toNat) seqs)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "lose_volatile"),
           ("ok", Json.bool false),
           ("error", Json.str (blockErrorToString e))]]
    | "lose_controller" =>
      let seqs := (fieldOr (List Nat) step "sequences" []).map UInt64.ofNat
      match dev.loseStorageController seqs with
      | .ok nextDev =>
        dev := nextDev
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "lose_controller"),
           ("ok", Json.bool true),
           ("dropped_sequences", listJson (fun s => Json.num s.toNat) seqs)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "lose_controller"),
           ("ok", Json.bool false),
           ("error", Json.str (blockErrorToString e))]]
    | "flush_all" =>
      match dev.flushAll with
      | .ok nextDev =>
        dev := nextDev
        stepResults := stepResults ++ [Json.mkObj [("op", Json.str "flush_all"), ("ok", Json.bool true)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "flush_all"), ("ok", Json.bool false),
           ("error", Json.str (blockErrorToString e))]]
    | "service_admit" =>
      let rules ← (items step "rules").mapM parseServiceRule
      let job : BlockServiceJob := {
        sequence := u64Field step "sequence" 0
        operation := ← parseBlockOp (← field String step "operation")
        bytes := u64Field step "bytes" 0
        admittedTicks := u64Field step "admitted_ticks" 0
      }
      match service.admit job rules with
      | .ok nextSvc =>
        service := nextSvc
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "service_admit"),
           ("ok", Json.bool true),
           ("next_completion_ticks", optJson (fun v => Json.num v.toNat) service.nextCompletionTicks)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "service_admit"),
           ("ok", Json.bool false),
           ("error", Json.str (blockErrorToString e))]]
    | "service_advance" =>
      let nowTicks := u64Field step "now_ticks" 0
      match service.advanceTo nowTicks with
      | .ok (completions, nextSvc) =>
        service := nextSvc
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "service_advance"),
           ("ok", Json.bool true),
           ("completions", listJson serviceCompletionJson completions),
           ("next_completion_ticks", optJson (fun v => Json.num v.toNat) service.nextCompletionTicks)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "service_advance"),
           ("ok", Json.bool false),
           ("error", Json.str (blockErrorToString e))]]
    | other => throw s!"unknown block_exec step op '{other}'"

  let mat := dev.durable.materialize dev.base
  let dirtyHashes := dev.durable.dirtyPageHashes.map fun (pb, d) =>
    Json.mkObj [("page_base", Json.num pb.toNat), ("blake3_hex", Json.str d.toHex)]
  let includeMatHex := flag input "include_materialize_hex"
  let stateFields : List (String × Json) :=
    [("base_len", Json.num dev.base.len.toNat),
     ("base_hash_hex", Json.str dev.base.hash.toHex),
     ("dirty_pages", Json.arr dirtyHashes.toArray),
     ("durable_blake3_hex", Json.str (Crucible.Crypto.Blake3.hash mat).toHex),
     ("volatile_bytes", Json.num dev.faults.volatileBytes.toNat),
     ("controller_bytes", Json.num dev.faults.controllerBytes.toNat),
     ("actual_durable_frontier", Json.num dev.faults.actualDurableFrontier.toNat),
     ("reported_durable_frontier", Json.num dev.faults.reportedDurableFrontier.toNat),
     ("next_cache_sequence", Json.num dev.faults.nextCacheSequence.toNat),
     ("media_digest_hex", Json.str dev.faults.media.digest.toHex)]
    ++ (if includeMatHex then [("durable_hex", Json.str (bytesToHex mat))] else [])

  return Json.mkObj
    [("ok", Json.bool true),
     ("steps", Json.arr stepResults.toArray),
     ("state", Json.mkObj stateFields)]

end Block

/-! ## `"ninep_exec"` (`Crucible.Device.NinepExec`) -/

section Ninep

open Crucible.Device.NinepExec

partial def parseFsNode (j : Json) : Except String FsNode := do
  let kind ← field String j "kind"
  match kind with
  | "file" =>
    let content ← parseBytesOpt j "data_hex" "data_text"
    return .file content
  | "symlink" =>
    let target ← field String j "target"
    return .symlink target
  | "directory" =>
    let entries ← (items j "entries").mapM fun ej => do
      let name ← field String ej "name"
      let node ← parseFsNode ej
      return (name, node)
    let sorted := entries.mergeSort (fun a b => a.1 <= b.1)
    return .directory sorted
  | other => throw s!"unknown fs node kind '{other}'"

def parseFsTree (j : Json) : Except String FsTree := do
  match optObj j "tree" with
  | none => return FsTree.empty
  | some tj =>
    let root ← parseFsNode tj
    return { root }

/-- Parses a `NinepDeviceExec` initialization object (for `world.nineps`),
hydrating optional `tree` via `parseFsTree` and optional `msize` (clamped). -/
def parseNinepDeviceExec (j : Json) : Except String NinepDeviceExec := do
  let tree ← parseFsTree j
  let dev0 := NinepDeviceExec.new tree
  match fieldOpt Nat j "msize" with
  | none => return dev0
  | some m =>
    let clamped := clampMsize (UInt32.ofNat m)
    return { dev0 with server := { dev0.server with msize := clamped } }

private def parseObjectVersion (j : Json) : Except String NinepObjectVersion := do
  let path ← field String j "path"
  let data ← parseBytesOpt j "data_hex" "data_text"
  let deleted := flag j "deleted"
  let defaultMode := if deleted then (0 : UInt32) else (S_IFREG ||| 0o444)
  return {
    path
    version := u32Field j "version" 0
    mode := u32Field j "mode" defaultMode
    data
    deleted
  }

private def parseNinepDirective (j : Json) : Except String NinepResultDirective := do
  let kind ← field String j "kind"
  match kind with
  | "normal" => return .normal
  | "errno" => return .errno (u32Field j "code" ERRNO_EIO)
  | "stale" => return .stale (← parseObjectVersion j)
  | "misdirected" => return .misdirected (← parseObjectVersion j)
  | other => throw s!"unknown ninep directive kind '{other}'"

private def parseVisibilityScope : String → Except String NinepVisibilityScope
  | "global" => .ok .global
  | "per_session" => .ok .perSession
  | "writer_immediate" => .ok .writerImmediate
  | other => .error s!"unknown visibility scope '{other}'"

private def parseVisibilityRelease (j : Json) : Except String NinepVisibilityRelease := do
  let kind := fieldOr String j "release_kind" "at_ticks"
  match kind with
  | "at_nanos" => return .atNanos (u64Field j "release_nanos" 0)
  | "at_ticks" => return .atTicks (u64Field j "release_ticks" 0)
  | "on_event" =>
    let evId ← padBytes32 (← parseHexBytes j "release_event_hex") "release_event_hex"
    return .onEvent evId
  | other => throw s!"unknown visibility release_kind '{other}'"

private def ninepErrorToString : NinepError → String
  | .invalidDirective r => s!"invalid_directive({r})"
  | .codec e => s!"codec({repr e})"

private def replyJson (reply : ByteArray) : Json :=
  let hdrJson : Json :=
    match decodeHeader reply with
    | .ok (sz, ty, tag) =>
      Json.mkObj
        [("size", Json.num sz.toNat),
         ("msg_type", Json.num ty.toNat),
         ("tag", Json.num tag.toNat)]
    | .error _ => Json.null
  Json.mkObj
    [("reply_hex", Json.str (bytesToHex reply)),
     ("header", hdrJson)]

private def lookupJson : NinepVisibilityLookup → Json
  | .base => Json.mkObj [("kind", Json.str "base")]
  | .deleted => Json.mkObj [("kind", Json.str "deleted")]
  | .object o =>
    Json.mkObj
      [("kind", Json.str "object"),
       ("path", Json.str o.path),
       ("version", Json.num o.version.toNat),
       ("mode", Json.num o.mode.toNat),
       ("data_hex", Json.str (bytesToHex o.data)),
       ("deleted", Json.bool o.deleted)]

private def encodeStepRequest (step : Json) (op : String) : Except String ByteArray := do
  let tag := u16Field step "tag" 0
  match op with
  | "raw_frame" => parseHexBytes step "frame_hex"
  | "version" =>
    let msize := u32Field step "msize" MAX_MSIZE
    let ver := fieldOr String step "version" PROTOCOL_VERSION
    return encodeTversion tag msize ver
  | "attach" =>
    let fid := u32Field step "fid" 0
    let afid := u32Field step "afid" (UInt32.ofNat 0xFFFFFFFF)
    let uname := fieldOr String step "uname" "root"
    let aname := fieldOr String step "aname" ""
    let nuname := u32Field step "n_uname" 0
    return encodeTattach tag fid afid uname aname nuname
  | "walk" =>
    let fid := u32Field step "fid" 0
    let newfid := u32Field step "newfid" 1
    let wnames := fieldOr (List String) step "wnames" []
    return encodeTwalk tag fid newfid wnames
  | "lopen" =>
    let fid := u32Field step "fid" 0
    let flags := u32Field step "flags" 0
    return encodeTlopen tag fid flags
  | "read" =>
    let fid := u32Field step "fid" 0
    let off := u64Field step "offset" 0
    let count := u32Field step "count" 64
    return encodeTread tag fid off count
  | "readdir" =>
    let fid := u32Field step "fid" 0
    let off := u64Field step "offset" 0
    let count := u32Field step "count" 512
    return encodeTreaddir tag fid off count
  | "getattr" =>
    let fid := u32Field step "fid" 0
    let mask := u64Field step "request_mask" 0x7FF
    return encodeTgetattr tag fid mask
  | "readlink" =>
    let fid := u32Field step "fid" 0
    return encodeTreadlink tag fid
  | "statfs" =>
    let fid := u32Field step "fid" 0
    return encodeTstatfs tag fid
  | "write" =>
    let fid := u32Field step "fid" 0
    let off := u64Field step "offset" 0
    let data ← parseBytesOpt step "data_hex" "data_text"
    return encodeTwrite tag fid off data
  | "clunk" =>
    let fid := u32Field step "fid" 0
    return encodeTclunk tag fid
  | "fsync" =>
    let fid := u32Field step "fid" 0
    return encodeTfsync tag fid
  | other => throw s!"unknown ninep request op '{other}'"

private def runNinepExec (input : Json) : Except String Json := do
  let tree ← parseFsTree input
  let mut dev := NinepDeviceExec.new tree
  let mut stepResults : List Json := []

  for step in items input "steps" do
    let op ← field String step "op"
    match op with
    | "raw_frame" | "version" | "attach" | "walk" | "lopen" | "read" | "readdir"
    | "getattr" | "readlink" | "statfs" | "write" | "clunk" | "fsync" =>
      let reqBytes ← encodeStepRequest step op
      let dir ←
        match optObj step "directive" with
        | none => pure NinepResultDirective.normal
        | some dj => parseNinepDirective dj
      match dev.handleRequest reqBytes dir with
      | .ok (reply, nextDev) =>
        dev := nextDev
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str op),
           ("ok", Json.bool true),
           ("request_hex", Json.str (bytesToHex reqBytes)),
           ("reply", replyJson reply)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str op),
           ("ok", Json.bool false),
           ("error", Json.str (ninepErrorToString e))]]
    | "set_session_epoch" =>
      let ep := u64Field step "session_epoch" 0
      dev := { dev with sessionEpoch := ep }
      stepResults := stepResults ++ [Json.mkObj
        [("op", Json.str "set_session_epoch"),
         ("ok", Json.bool true),
         ("session_epoch", Json.num ep.toNat)]]
    | "commit_visibility" =>
      let updateId ← padBytes32 (← parseBytesOpt step "update_id_hex" "update_id_text") "update_id"
      let obj ← parseObjectVersion step
      let scope ← parseVisibilityScope (fieldOr String step "scope" "global")
      let dataLagNanos := u64Field step "data_lag_nanos" 0
      let policy : NinepVisibilityPolicy := {
        scope
        atomicMetadataAndData := fieldOr Bool step "atomic_metadata_and_data" (dataLagNanos == 0)
        retainDeletedObjects := fieldOr Bool step "retain_deleted_objects" true
      }
      let release ← parseVisibilityRelease step
      let writerSession := u64Field step "writer_session" dev.sessionEpoch
      match dev.visibility.commit updateId obj policy release writerSession dataLagNanos with
      | .ok (seq, nextVis) =>
        dev := { dev with visibility := nextVis }
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "commit_visibility"),
           ("ok", Json.bool true),
           ("sequence", Json.num seq.toNat),
           ("compaction_floor", Json.num nextVis.compactionFloor.toNat),
           ("live_updates", Json.num nextVis.updates.size)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "commit_visibility"),
           ("ok", Json.bool false),
           ("error", Json.str (ninepErrorToString e))]]
    | "advance_visibility" =>
      let session := u64Field step "session" dev.sessionEpoch
      let nowTick := u64Field step "now_tick" 0
      let observed ← (items step "observed_events").mapM fun ej => do
        let evId ← padBytes32 (← parseHexBytes ej "event_id_hex") "event_id_hex"
        return (evId, u64Field ej "tick" 0)
      match dev.visibility.advanceVisibility session nowTick observed with
      | .ok ((metaF, dataF), nextVis) =>
        dev := { dev with visibility := nextVis }
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "advance_visibility"),
           ("ok", Json.bool true),
           ("metadata_frontier", Json.num metaF.toNat),
           ("data_frontier", Json.num dataF.toNat),
           ("compaction_floor", Json.num nextVis.compactionFloor.toNat),
           ("live_updates", Json.num nextVis.updates.size)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("op", Json.str "advance_visibility"),
           ("ok", Json.bool false),
           ("error", Json.str (ninepErrorToString e))]]
    | "compact_visibility" =>
      let (compacted, nextVis) := dev.visibility.compact
      dev := { dev with visibility := nextVis }
      stepResults := stepResults ++ [Json.mkObj
        [("op", Json.str "compact_visibility"),
         ("ok", Json.bool true),
         ("compacted", Json.num compacted),
         ("compaction_floor", Json.num nextVis.compactionFloor.toNat),
         ("live_updates", Json.num nextVis.updates.size)]]
    | "lookup_visibility" =>
      let session := u64Field step "session" dev.sessionEpoch
      let path ← field String step "path"
      let res := dev.visibility.lookupObject session path
      stepResults := stepResults ++ [Json.mkObj
        [("op", Json.str "lookup_visibility"),
         ("ok", Json.bool true),
         ("result", lookupJson res)]]
    | "qid_path" =>
      let comps := fieldOr (List String) step "components" []
      stepResults := stepResults ++ [Json.mkObj
        [("op", Json.str "qid_path"),
         ("ok", Json.bool true),
         ("qid_path", Json.num (qidPath comps).toNat)]]
    | other => throw s!"unknown ninep_exec step op '{other}'"

  return Json.mkObj
    [("ok", Json.bool true),
     ("tree_hash_hex", Json.str dev.server.tree.contentHash.toHex),
     ("steps", Json.arr stepResults.toArray),
     ("state", Json.mkObj
       [("msize", Json.num dev.server.msize.toNat),
        ("session_epoch", Json.num dev.sessionEpoch.toNat),
        ("fid_count", Json.num dev.server.fids.size),
        ("virtual_fid_count", Json.num dev.virtualFids.size),
        ("visibility_next_sequence", Json.num dev.visibility.nextSequence.toNat),
        ("visibility_compaction_floor", Json.num dev.visibility.compactionFloor.toNat),
        ("visibility_live_updates", Json.num dev.visibility.updates.size)])]

end Ninep

/-! ## Command registration -/

private def runDeviceExec (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "netlink_exec" => runNetLinkExec input
  | "block_exec" => runBlockExec input
  | "ninep_exec" => runNinepExec input
  | other => .error s!"unknown device-exec op '{other}'"

/-- Vector commands contributed by `Reference.DeviceExec`. -/
def commands : List Command :=
  [("device-exec", runDeviceExec)]

end Reference.DeviceExec
