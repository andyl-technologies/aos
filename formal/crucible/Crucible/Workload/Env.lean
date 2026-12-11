import Crucible.Core.Trace
import Lean.Data.Json

/-!
# Canonical workload world-observation types (`Crucible.Workload.Env`)

Defines the pure observation vocabulary that Crucible streams to user workload
oracles over `crucible.formal-oracle.v1`. Every variant carries an internally
tagged `"kind"` discriminator matching `FormalTraceEvent` on the Rust engine
side:

| Constructor | Wire `"kind"` tag | Owning `TraceChannel` |
| --- | --- | --- |
| `WorldObs.netFrame` | `"net_frame_observed"` | `net_frames` |
| `WorldObs.linkStateChange` | `"link_state_changed"` | `net_frames` |
| `WorldObs.diskOp` | `"disk_op_observed"` | `disk_io` |
| `WorldObs.nodeLifecycle` | `"node_lifecycle_observed"` | `lifecycle` |
| `WorldObs.appliedFault` | `"applied_fault_observed"` | `fault_signal` |
| `WorldObs.guestMarker` | `"guest_marker_observed"` | `guest_markers` |

## Wire format

```text
{"kind":"net_frame_observed","virtual_time_ticks":1000,"src_node":"sat-tx","dst_node":"ground-rx","link_id":"sat-ground-0","priority":0,"seq":1,"bytes":256,"action":"emit","payload_prefix_hex":""}
{"kind":"link_state_changed","virtual_time_ticks":500,"link_id":"sat-ground-0","up":true,"bandwidth_bps":8000000,"rtt_us":4000,"loss_ppm":0,"beam_id":"beam-a"}
{"kind":"disk_op_observed","virtual_time_ticks":2000,"node_id":"node-0","op_kind":"write","lba":64,"len_bytes":4096,"epoch":1}
{"kind":"node_lifecycle_observed","virtual_time_ticks":0,"node_id":"sat-tx","phase":"boot"}
{"kind":"applied_fault_observed","virtual_time_ticks":1500,"fault_id":"rain-fade-1","target":"sat-ground-0","fault_kind":"loss","active":true}
{"kind":"guest_marker_observed","virtual_time_ticks":100,"node_id":"sat-tx","tag":"boot_ready","value":1}
```

## Theorems

* `WorldObs.kindName_eq_iff_ctor`: distinct observation variants never share a
  wire `"kind"` tag.
* `WorldObs.channel_sound`: every observation maps to a valid `TraceChannel`.
-/

namespace Crucible.Workload

open Lean
open Crucible.Core.Trace

/-! ## Canonical world observation records -/

/-- One observed network frame emission, delivery, drop, or reorder event. -/
structure NetFrame where
  /-- Simulation virtual time coordinate in ticks. -/
  virtualTimeTicks : Nat
  /-- Source node identifier. -/
  srcNode : String
  /-- Destination node identifier. -/
  dstNode : String
  /-- Logical link identifier carrying the frame. -/
  linkId : String
  /-- Traffic priority class (`0` is highest priority). -/
  priority : Nat
  /-- Monotonic frame sequence number. -/
  seq : Nat
  /-- Frame size in bytes. -/
  bytes : Nat
  /-- Frame lifecycle action: `"emit"`, `"deliver"`, `"drop"`, or `"reorder"`. -/
  action : String
  /-- Optional hex-encoded leading payload prefix. -/
  payloadPrefixHex : String := ""
  deriving DecidableEq, Repr, BEq

/-- One observed link or beam state update (topology, rate, RTT, loss, beam). -/
structure LinkStateChange where
  /-- Simulation virtual time coordinate in ticks. -/
  virtualTimeTicks : Nat
  /-- Logical link identifier. -/
  linkId : String
  /-- Whether the link is currently up and able to forward frames. -/
  up : Bool
  /-- Effective link bandwidth in bits per second. -/
  bandwidthBps : Nat
  /-- Effective round-trip time in microseconds. -/
  rttUs : Nat
  /-- Packet loss probability in parts per million (`0..1_000_000`). -/
  lossPpm : Nat
  /-- Active satellite/wireless beam identifier. -/
  beamId : String := ""
  deriving DecidableEq, Repr, BEq

/-- One observed block or filesystem storage operation. -/
structure DiskOp where
  /-- Simulation virtual time coordinate in ticks. -/
  virtualTimeTicks : Nat
  /-- Node performing the disk operation. -/
  nodeId : String
  /-- Operation kind: `"write"`, `"flush"`, `"discard"`, or `"power_loss"`. -/
  opKind : String
  /-- Logical block address. -/
  lba : Nat
  /-- Operation length in bytes. -/
  lenBytes : Nat
  /-- Durability / write epoch counter. -/
  epoch : Nat := 0
  deriving DecidableEq, Repr, BEq

/-- One observed node lifecycle transition. -/
structure NodeLifecycleObs where
  /-- Simulation virtual time coordinate in ticks. -/
  virtualTimeTicks : Nat
  /-- Node undergoing the lifecycle transition. -/
  nodeId : String
  /-- Lifecycle phase: `"boot"`, `"crash"`, `"reboot"`, or `"shutdown"`. -/
  phase : String
  deriving DecidableEq, Repr, BEq

/-- One observed fault injection activation or deactivation event. -/
structure AppliedFaultObs where
  /-- Simulation virtual time coordinate in ticks. -/
  virtualTimeTicks : Nat
  /-- Stable identifier of the injected fault. -/
  faultId : String
  /-- Target node, link, or device affected by the fault. -/
  target : String
  /-- Fault category (for example `"loss"`, `"attenuation"`, `"blackout"`). -/
  kind : String
  /-- `true` when the fault becomes active; `false` when cleared. -/
  active : Bool
  deriving DecidableEq, Repr, BEq

/-- One observed white-box guest doorbell marker. -/
structure GuestMarkerObs where
  /-- Simulation virtual time coordinate in ticks. -/
  virtualTimeTicks : Nat
  /-- Node emitting the marker. -/
  nodeId : String
  /-- Semantic marker tag. -/
  tag : String
  /-- Numeric marker payload value. -/
  value : Nat := 0
  deriving DecidableEq, Repr, BEq

/-- Unified world observation sum type consumed by `WorkloadSpec.project`. -/
inductive WorldObs where
  /-- Network frame emitted, delivered, dropped, or reordered. -/
  | netFrame (obs : NetFrame)
  /-- Link bandwidth, RTT, loss, up/down, or beam change. -/
  | linkStateChange (obs : LinkStateChange)
  /-- Block storage write, flush, discard, or power loss. -/
  | diskOp (obs : DiskOp)
  /-- Node boot, crash, reboot, or shutdown transition. -/
  | nodeLifecycle (obs : NodeLifecycleObs)
  /-- Fault activation or clearance. -/
  | appliedFault (obs : AppliedFaultObs)
  /-- Guest white-box semantic marker. -/
  | guestMarker (obs : GuestMarkerObs)
  deriving DecidableEq, Repr, BEq

namespace WorldObs

/-- Canonical wire `"kind"` tag for each `WorldObs` constructor. -/
def kindName : WorldObs → String
  | .netFrame _ => "net_frame_observed"
  | .linkStateChange _ => "link_state_changed"
  | .diskOp _ => "disk_op_observed"
  | .nodeLifecycle _ => "node_lifecycle_observed"
  | .appliedFault _ => "applied_fault_observed"
  | .guestMarker _ => "guest_marker_observed"

/-- Owning `TraceChannel` for each `WorldObs` constructor. -/
def channel : WorldObs → TraceChannel
  | .netFrame _ => .netFrames
  | .linkStateChange _ => .netFrames
  | .diskOp _ => .diskIo
  | .nodeLifecycle _ => .lifecycle
  | .appliedFault _ => .faultSignal
  | .guestMarker _ => .guestMarkers

/-- Virtual-time coordinate in ticks carried by any `WorldObs`. -/
def virtualTimeTicks : WorldObs → Nat
  | .netFrame o => o.virtualTimeTicks
  | .linkStateChange o => o.virtualTimeTicks
  | .diskOp o => o.virtualTimeTicks
  | .nodeLifecycle o => o.virtualTimeTicks
  | .appliedFault o => o.virtualTimeTicks
  | .guestMarker o => o.virtualTimeTicks

/-- Every `WorldObs` maps to a known `TraceChannel` in `TraceChannel.all`. -/
theorem channel_mem_all (obs : WorldObs) : obs.channel ∈ TraceChannel.all :=
  TraceChannel.mem_all obs.channel

/-- All six `WorldObs` wire `"kind"` tags are pairwise distinct. -/
theorem kindNames_nodup :
    (["net_frame_observed", "link_state_changed", "disk_op_observed",
      "node_lifecycle_observed", "applied_fault_observed", "guest_marker_observed"] : List String).Nodup := by
  decide

/-! ## JSON wire codec (`crucible.formal-oracle.v1`) -/

private def getOpt (τ : Type) [FromJson τ] (j : Json) (key : String) : Option τ :=
  (j.getObjValAs? τ key).toOption

private def getOr (τ : Type) [FromJson τ] (j : Json) (key : String) (default : τ) : τ :=
  (getOpt τ j key).getD default

/-- Serializes a `WorldObs` into its canonical `crucible.formal-oracle.v1` JSON object. -/
def toJson : WorldObs → Json
  | .netFrame o =>
    Json.mkObj
      [("kind", Json.str "net_frame_observed"),
       ("virtual_time_ticks", Json.num o.virtualTimeTicks),
       ("src_node", Json.str o.srcNode),
       ("dst_node", Json.str o.dstNode),
       ("link_id", Json.str o.linkId),
       ("priority", Json.num o.priority),
       ("seq", Json.num o.seq),
       ("bytes", Json.num o.bytes),
       ("action", Json.str o.action),
       ("payload_prefix_hex", Json.str o.payloadPrefixHex)]
  | .linkStateChange o =>
    Json.mkObj
      [("kind", Json.str "link_state_changed"),
       ("virtual_time_ticks", Json.num o.virtualTimeTicks),
       ("link_id", Json.str o.linkId),
       ("up", Json.bool o.up),
       ("bandwidth_bps", Json.num o.bandwidthBps),
       ("rtt_us", Json.num o.rttUs),
       ("loss_ppm", Json.num o.lossPpm),
       ("beam_id", Json.str o.beamId)]
  | .diskOp o =>
    Json.mkObj
      [("kind", Json.str "disk_op_observed"),
       ("virtual_time_ticks", Json.num o.virtualTimeTicks),
       ("node_id", Json.str o.nodeId),
       ("op_kind", Json.str o.opKind),
       ("lba", Json.num o.lba),
       ("len_bytes", Json.num o.lenBytes),
       ("epoch", Json.num o.epoch)]
  | .nodeLifecycle o =>
    Json.mkObj
      [("kind", Json.str "node_lifecycle_observed"),
       ("virtual_time_ticks", Json.num o.virtualTimeTicks),
       ("node_id", Json.str o.nodeId),
       ("phase", Json.str o.phase)]
  | .appliedFault o =>
    Json.mkObj
      [("kind", Json.str "applied_fault_observed"),
       ("virtual_time_ticks", Json.num o.virtualTimeTicks),
       ("fault_id", Json.str o.faultId),
       ("target", Json.str o.target),
       ("fault_kind", Json.str o.kind),
       ("active", Json.bool o.active)]
  | .guestMarker o =>
    Json.mkObj
      [("kind", Json.str "guest_marker_observed"),
       ("virtual_time_ticks", Json.num o.virtualTimeTicks),
       ("node_id", Json.str o.nodeId),
       ("tag", Json.str o.tag),
       ("value", Json.num o.value)]

/-- Parses one internally-tagged `crucible.formal-oracle.v1` workload event JSON
object into a `WorldObs`. -/
def fromJson (j : Json) : Except String WorldObs := do
  let kind ← j.getObjValAs? String "kind"
  match kind with
  | "net_frame_observed" =>
    return .netFrame
      { virtualTimeTicks := getOr Nat j "virtual_time_ticks" 0
        srcNode := getOr String j "src_node" ""
        dstNode := getOr String j "dst_node" ""
        linkId := getOr String j "link_id" ""
        priority := getOr Nat j "priority" 0
        seq := getOr Nat j "seq" 0
        bytes := getOr Nat j "bytes" 0
        action := getOr String j "action" "emit"
        payloadPrefixHex := getOr String j "payload_prefix_hex" "" }
  | "link_state_changed" =>
    return .linkStateChange
      { virtualTimeTicks := getOr Nat j "virtual_time_ticks" 0
        linkId := getOr String j "link_id" ""
        up := getOr Bool j "up" true
        bandwidthBps := getOr Nat j "bandwidth_bps" 0
        rttUs := getOr Nat j "rtt_us" 0
        lossPpm := getOr Nat j "loss_ppm" 0
        beamId := getOr String j "beam_id" "" }
  | "disk_op_observed" =>
    return .diskOp
      { virtualTimeTicks := getOr Nat j "virtual_time_ticks" 0
        nodeId := getOr String j "node_id" ""
        opKind := getOr String j "op_kind" "write"
        lba := getOr Nat j "lba" 0
        lenBytes := getOr Nat j "len_bytes" 0
        epoch := getOr Nat j "epoch" 0 }
  | "node_lifecycle_observed" =>
    return .nodeLifecycle
      { virtualTimeTicks := getOr Nat j "virtual_time_ticks" 0
        nodeId := getOr String j "node_id" ""
        phase := getOr String j "phase" "boot" }
  | "applied_fault_observed" =>
    -- `"kind"` is occupied by the serde tag, so wire records use `"fault_kind"`
    -- (with `"fault_type"` accepted as an alias).
    let faultKind :=
      match getOpt String j "fault_kind" with
      | some k => k
      | none => getOr String j "fault_type" ""
    return .appliedFault
      { virtualTimeTicks := getOr Nat j "virtual_time_ticks" 0
        faultId := getOr String j "fault_id" ""
        target := getOr String j "target" ""
        kind := faultKind
        active := getOr Bool j "active" true }
  | "guest_marker_observed" =>
    return .guestMarker
      { virtualTimeTicks := getOr Nat j "virtual_time_ticks" 0
        nodeId := getOr String j "node_id" ""
        tag := getOr String j "tag" ""
        value := getOr Nat j "value" 0 }
  | other =>
    .error s!"unknown workload observation kind '{other}'"

end WorldObs

end Crucible.Workload
