import Crucible.Device.Block
import Crucible.Device.IoCore
import Crucible.Device.NetLink
import Crucible.Device.Ninep
import Reference.Json
import Reference.Run

/-!
# Reference command `"devices"` (`IoCore`, `Block`, `Ninep`, `NetLink`)

Provides vector command `"devices"` covering all four deterministic device
models via `"mode"`:
* `"io_core"` (`Crucible.Device.IoCore`)
* `"block"` (`Crucible.Device.Block`)
* `"ninep"` (`Crucible.Device.Ninep`)
* `"net_link"` (`Crucible.Device.NetLink`)
-/

open Lean

namespace Reference.Devices

/-! ## IoCore codecs -/

private def ioCoreRefusalName : Crucible.Device.IoCore.Refusal → String
  | .inboxEmpty => "inbox_empty"
  | .deliveryInPast => "delivery_in_past"
  | .clockRegression => "clock_regression"
  | .outboxEmpty => "outbox_empty"

private def parseIoCoreEvent (j : Json) : Except String Crucible.Device.IoCore.Event := do
  let op ← field String j "op"
  match op with
  | "enqueue_request" =>
    return .enqueueRequest
      { requestTick := nat j "request_tick"
        latencyTicks := nat j "latency_ticks"
        payloadId := nat j "payload_id" }
  | "compute_one" => return .computeOne
  | "deliver_one" => return .deliverOne (nat j "limit")
  | "advance_clock" => return .advanceClock (nat j "limit")
  | "drain_outbox" => return .drainOutbox
  | other => .error s!"unknown io_core op '{other}'"

private def runIoCore (input : Json) : Except String Json := do
  let rules : Crucible.Device.IoCore.Rules :=
    { rollbackOnZeroPublished := fieldOr Bool input "rollback_on_zero_published" true }
  let outboxCap := fieldOr Nat input "outbox_capacity" 2
  let events ← (items input "steps").mapM parseIoCoreEvent
  let m := Crucible.Device.IoCore.machineWith rules
  let (verdicts, finalState) := m.replay (Crucible.Device.IoCore.State.init outboxCap) events
  let verdictJson : Option Crucible.Device.IoCore.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (ioCoreRefusalName r))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", Json.mkObj
       [("current_tick", Json.num finalState.currentTick),
        ("next_seq", Json.num finalState.nextSeq),
        ("inbox_len", Json.num finalState.inbox.length),
        ("inflight_len", Json.num finalState.inflight.length),
        ("outbox_len", Json.num finalState.outbox.length),
        ("drained_count", Json.num finalState.drainedCount),
        ("dropped_responses", Json.num finalState.droppedResponses)])]

/-! ## Block codecs -/

private def blockRefusalName : Crucible.Device.Block.Refusal → String
  | .queueFull => "queue_full"
  | .queueEmpty => "queue_empty"

private def parseBlockEvent (j : Json) : Except String Crucible.Device.Block.Event := do
  let op ← field String j "op"
  match op with
  | "admit_write" => return .admitWrite (nat j "sector") (nat j "value")
  | "admit_flush" => return .admitFlush
  | "complete_next" => return .completeNext
  | "power_loss" => return .powerLoss
  | other => .error s!"unknown block op '{other}'"

private def sectorListJson (xs : List (Nat × Nat)) : Json :=
  listJson (fun p => Json.mkObj [("sector", Json.num p.1), ("value", Json.num p.2)]) xs

private def runBlock (input : Json) : Except String Json := do
  let rules : Crucible.Device.Block.Rules :=
    { preserveDurableOnPowerLoss := fieldOr Bool input "preserve_durable_on_power_loss" true }
  let maxDepth := fieldOr Nat input "max_queue_depth" 8
  let events ← (items input "steps").mapM parseBlockEvent
  let m := Crucible.Device.Block.machineWith rules
  let (verdicts, finalState) := m.replay (Crucible.Device.Block.State.init maxDepth) events
  let verdictJson : Option Crucible.Device.Block.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (blockRefusalName r))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", Json.mkObj
       [("queue_len", Json.num finalState.queue.length),
        ("completed_flushes", Json.num finalState.completedFlushes),
        ("durable_loss_count", Json.num finalState.durableLossCount),
        ("write_cache", sectorListJson finalState.writeCache),
        ("durable_disk", sectorListJson finalState.durableDisk)])]

/-! ## Ninep codecs -/

private def parseNinepScope : String → Except String Crucible.Device.Ninep.VisibilityScope
  | "global" => .ok .global
  | "per_session" => .ok .perSession
  | "writer_immediate" => .ok .writerImmediate
  | other => .error s!"unknown ninep scope '{other}'"

private def parseNinepEvent (j : Json) : Except String Crucible.Device.Ninep.Event := do
  let op ← field String j "op"
  match op with
  | "commit_update" =>
    let path ← field String j "path"
    let deleted := flag j "deleted"
    let data := nat j "data"
    let scope ← parseNinepScope (fieldOr String j "scope" "global")
    let lagged := flag j "lagged_event"
    return .commitUpdate { path, deleted, data } scope lagged
  | "advance_frontier" => return .advanceFrontier (nat j "frontier")
  | "compact" => return .compact
  | other => .error s!"unknown ninep op '{other}'"

private def lookupResultJson : Crucible.Device.Ninep.LookupResult → Json
  | .base => Json.mkObj [("kind", Json.str "base")]
  | .deleted => Json.mkObj [("kind", Json.str "deleted")]
  | .object v =>
    Json.mkObj [("kind", Json.str "object"), ("path", Json.str v.path), ("data", Json.num v.data)]

private def runNinep (input : Json) : Except String Json := do
  let rules : Crucible.Device.Ninep.Rules :=
    { respectDataFrontier := fieldOr Bool input "respect_data_frontier" true }
  let events ← (items input "steps").mapM parseNinepEvent
  let m := Crucible.Device.Ninep.machineWith rules
  let (verdicts, finalState) := m.replay Crucible.Device.Ninep.State.init events
  let verdictJson : Option Crucible.Device.Ninep.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some .invalidFrontier =>
      Json.mkObj [("accepted", Json.bool false), ("reason", Json.str "invalid_frontier")]
  let queries ← (items input "queries").mapM fun q => do
    let path ← field String q "path"
    let frontier := nat q "frontier"
    return Json.mkObj
      [("path", Json.str path),
       ("frontier", Json.num frontier),
       ("result", lookupResultJson (Crucible.Device.Ninep.lookup finalState path frontier))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("queries", Json.arr queries.toArray),
     ("state", Json.mkObj
       [("next_seq", Json.num finalState.nextSeq),
        ("compaction_floor", Json.num finalState.compactionFloor),
        ("min_data_frontier", Json.num finalState.minDataFrontier),
        ("live_updates", Json.num finalState.updates.length),
        ("premature_compactions", Json.num finalState.prematureCompactions)])]

/-! ## NetLink codecs -/

private def parseDirection : String → Except String Crucible.Device.NetLink.LinkDirection
  | "a_to_b" => .ok .aToB
  | "b_to_a" => .ok .bToA
  | other => .error s!"unknown link direction '{other}'"

private def netLinkRefusalName : Crucible.Device.NetLink.Refusal → String
  | .latencyBelowMinimum => "latency_below_minimum"
  | .timeRegression => "time_regression"

private def parseNetLinkEvent (j : Json) : Except String Crucible.Device.NetLink.Event := do
  let op ← field String j "op"
  match op with
  | "emit_frame" =>
    let dir ← parseDirection (fieldOr String j "direction" "a_to_b")
    return .emitFrame dir (nat j "emit_tick") (nat j "added_latency") (nat j "payload_id")
      (nat j "frame_len_bytes") (nat j "jitter_ticks") (nat j "reorder_ticks")
  | "advance_to" => return .advanceTo (nat j "limit")
  | "configure_latency" =>
    return .configureLatency (nat j "floor_ticks") (nat j "base_latency_ticks")
  | "configure_bandwidth" =>
    return .configureBandwidth (fieldOr (List Nat) j "bandwidth_bits_per_sec" [])
  | other => .error s!"unknown net_link op '{other}'"

private def runNetLink (input : Json) : Except String Json := do
  let rules : Crucible.Device.NetLink.Rules :=
    { enforceMinLatency := fieldOr Bool input "enforce_min_latency" true
      trackTxFreeAt := fieldOr Bool input "track_tx_free_at" true }
  let baseLat := fieldOr Nat input "base_latency_ticks" Crucible.Device.NetLink.minLinkLatency
  let events ← (items input "steps").mapM parseNetLinkEvent
  let m := Crucible.Device.NetLink.machineWith rules
  let (verdicts, finalState) := m.replay (Crucible.Device.NetLink.State.init baseLat) events
  let verdictJson : Option Crucible.Device.NetLink.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (netLinkRefusalName r))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", Json.mkObj
       [("floor_ticks", Json.num finalState.floorTicks),
        ("base_latency_ticks", Json.num finalState.baseLatencyTicks),
        ("current_tick", Json.num finalState.currentTick),
        ("tx_free_at", Json.num finalState.txFreeAt),
        ("inflight_len", Json.num finalState.inflight.length),
        ("inflight_delivery_ticks", listJson (fun d => Json.num d.deliveryTick) finalState.inflight),
        ("delivered_count", Json.num finalState.deliveredCount),
        ("same_tick_loops", Json.num finalState.sameTickLoops),
        ("min_link_latency", Json.num Crucible.Device.NetLink.minLinkLatency)])]

/-- Dispatches `"devices"` vector cases by `"mode"`. -/
def run (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "io_core" => runIoCore input
  | "block" => runBlock input
  | "ninep" => runNinep input
  | "net_link" => runNetLink input
  | other => .error s!"unknown devices mode '{other}'"

/-- Vector commands exported by `Reference.Devices`. -/
def commands : List Reference.Command :=
  [("devices", run)]

end Reference.Devices
