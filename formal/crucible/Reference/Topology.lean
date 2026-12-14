import Crucible.Engine.Topology
import Reference.Json
import Reference.Run

/-!
# Reference command `"topology"` (`Crucible.Engine.Topology`)

Provides the vector command `"topology"` replaying dynamic topology epoch
transitions, route updates, and route-validated frame queueing against
`Crucible.Engine.Topology.machineWith`.
-/

open Lean
open Crucible.Engine.Topology

namespace Reference.Topology

private def refusalName : Refusal → String
  | .epochNotMonotonic => "epoch_not_monotonic"
  | .zeroLatencyRoute => "zero_latency_route"
  | .invalidRoute => "invalid_route"
  | .queueEmpty => "queue_empty"

private def parseEvent (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "advance_epoch" =>
    let ep ← field Nat j "epoch"
    return .advanceEpoch ep
  | "set_route" =>
    let src ← field Nat j "src"
    let dst ← field Nat j "dst"
    let lat ← field Nat j "min_latency"
    let up := fieldOr Bool j "up" true
    return .setRoute src dst lat up
  | "queue_frame" =>
    let src ← field Nat j "src"
    let dst ← field Nat j "dst"
    let sendTick ← field Nat j "send_tick"
    return .queueFrame src dst sendTick
  | "deliver_next" => return .deliverNext
  | other => .error s!"unknown topology op '{other}'"

private def routeJson (r : Route) : Json :=
  Json.mkObj
    [("src", Json.num r.src),
     ("dst", Json.num r.dst),
     ("min_latency", Json.num r.minLatency),
     ("up", Json.bool r.up)]

private def frameJson (f : QueuedFrame) : Json :=
  Json.mkObj
    [("src", Json.num f.src),
     ("dst", Json.num f.dst),
     ("epoch", Json.num f.epoch),
     ("deliver_at", Json.num f.deliverAt),
     ("seq", Json.num f.seq)]

private def stateJson (s : State) : Json :=
  Json.mkObj
    [("epoch", Json.num s.epoch),
     ("max_observed_epoch", Json.num s.maxObservedEpoch),
     ("routes", listJson routeJson s.routes),
     ("queued_frames", listJson frameJson s.queuedFrames),
     ("next_seq", Json.num s.nextSeq),
     ("invalid_route_queues", Json.num s.invalidRouteQueues)]

private def verdictJson : Option Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (refusalName r))]

/-- Vector command runner for `"topology"`. -/
def run (input : Json) : Except String Json := do
  let rules : Rules :=
    { requireMonotonicEpoch := fieldOr Bool input "require_monotonic_epoch" true
      requireValidRouteForQueue := fieldOr Bool input "require_valid_route_for_queue" true }
  let events ← (items input "steps").mapM parseEvent
  let m := machineWith rules
  let (verdicts, finalState) := m.replay State.init events
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", stateJson finalState)]

/-- Vector commands exported by `Reference.Topology`. -/
def commands : List Reference.Command :=
  [("topology", run)]

end Reference.Topology
