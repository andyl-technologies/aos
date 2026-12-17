import Crucible.Core.Trace
import Lean.Data.Json

/-!
# Canonical workload world-observation types (`Crucible.Workload.Env`)

Defines the pure observation vocabulary that Crucible streams to user workload
oracles over `crucible.formal-oracle.v2` (and `crucible.formal-oracle.v1`).
Every variant carries an internally tagged `"kind"` discriminator matching
`FormalTraceEvent` on the Rust engine side:

| Constructor | Wire `"kind"` tag | Owning `TraceChannel` |
| --- | --- | --- |
| `WorldObs.netFrame` | `"net_frame_observed"` | `net_frames` |
| `WorldObs.linkStateChange` | `"link_state_changed"` | `net_frames` |
| `WorldObs.diskOp` | `"disk_op_observed"` | `disk_io` |
| `WorldObs.nodeLifecycle` | `"node_lifecycle_observed"` | `lifecycle` |
| `WorldObs.appliedFault` | `"applied_fault_observed"` | `fault_signal` |
| `WorldObs.guestMarker` | `"guest_marker_observed"` | `guest_markers` |
| `WorldObs.guestSyscall` | `"guest_syscall_observed"` | `guest_syscalls` |
| `WorldObs.memorySafety` | `"memory_safety_observed"` | `memory_safety` |
| `WorldObs.netStreamEvent` | `"net_stream_event_observed"` | `net_stream` |

## Wire format

```text
{"kind":"net_frame_observed","virtual_time_ticks":1000,"src_node":"sat-tx","dst_node":"ground-rx","link_id":"sat-ground-0","priority":0,"seq":1,"bytes":256,"action":"emit","payload_prefix_hex":""}
{"kind":"link_state_changed","virtual_time_ticks":500,"link_id":"sat-ground-0","up":true,"bandwidth_bps":8000000,"rtt_us":4000,"loss_ppm":0,"beam_id":"beam-a"}
{"kind":"disk_op_observed","virtual_time_ticks":2000,"node_id":"node-0","op_kind":"write","lba":64,"len_bytes":4096,"epoch":1,"status_ok":true,"status_code":0,"errno":0,"durable_frontier_epoch":1,"fua":false,"payload_prefix_hex":""}
{"kind":"node_lifecycle_observed","virtual_time_ticks":0,"node_id":"sat-tx","phase":"boot"}
{"kind":"applied_fault_observed","virtual_time_ticks":1500,"fault_id":"rain-fade-1","target":"sat-ground-0","fault_kind":"loss","active":true}
{"kind":"guest_marker_observed","virtual_time_ticks":100,"node_id":"sat-tx","tag":"boot_ready","value":1}
{"kind":"guest_syscall_observed","virtual_time_ticks":400,"node_id":"node-0","pid":123,"tid":123,"syscall_nr":1,"syscall_name":"write","ret_code":64,"arg_summary":"fd=3,len=64"}
{"kind":"memory_safety_observed","virtual_time_ticks":450,"node_id":"node-0","detector":"kasan","violation_kind":"use_after_free","address_hex":"0xffff888001234000","access_size":8,"is_write":true,"summary":"slab-use-after-free"}
{"kind":"net_stream_event_observed","virtual_time_ticks":500,"link_id":"lan-0","src_ip":"10.0.0.1","src_port":49152,"dst_ip":"10.0.0.2","dst_port":8080,"protocol":"http2","event_kind":"h2_frame","stream_id":1,"seq_num":100,"length_bytes":32,"flags":4,"status_or_code":1,"detail":"HEADERS"}
```

## Theorems

* `WorldObs.kindNames_nodup`: all nine wire `"kind"` tags are pairwise distinct.
* `WorldObs.channel_mem_all`: every observation maps to a valid `TraceChannel`.
* `transportEpoch_misreports_durability_after_write_error`: pre-fix
  counterexample proving that reporting `transport_epoch()` instead of
  `actual_durable_frontier()` on a failed/post-error flush falsely claims
  durability for volatile writes that are lost on power loss.
* `authoritative_diskOp_distinguishes_volatile_from_durable`: positive theorem
  proving that reporting `actual_durable_frontier()`, `statusOk`, `errno`, and
  `opKind = "power_loss"` accurately separates un-persisted volatile writes from
  durable epochs across write errors and power loss.
* `diskOp_extended_json_roundtrip`: positive theorem proving that extended
  `DiskOp` observations (including failed `EIO` flush and `"power_loss"`)
  survive `WorldObs.toJson` / `WorldObs.fromJson` round-trip and that legacy
  minimal `disk_op_observed` payloads decode backward-compatibly with defaults.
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
  /-- Operation kind: `"read"`, `"write"`, `"flush"`, `"discard"`, or `"power_loss"`. -/
  opKind : String
  /-- Logical block address. -/
  lba : Nat
  /-- Operation length in bytes. -/
  lenBytes : Nat
  /-- Durability / write epoch counter (`actual_durable_frontier()`). -/
  epoch : Nat := 0
  /-- `true` when the storage operation completed with an OK status; `false` on error. -/
  statusOk : Bool := true
  /-- Wire status code (`0` = OK, non-zero on error/reset). -/
  statusCode : Nat := 0
  /-- Signed POSIX errno (`0` on success, e.g. `5` for `EIO`). -/
  errno : Int := 0
  /-- Authoritative persisted durability frontier (`actual_durable_frontier()`),
  never the transport/controller generation (`transport_epoch()`). -/
  durableFrontierEpoch : Nat := 0
  /-- `true` when a write bypassed volatile buffering via FUA / durable completion. -/
  fua : Bool := false
  /-- Bounded lowercase hex prefix of the transferred payload. -/
  payloadPrefixHex : String := ""
  deriving DecidableEq, Repr, BEq

namespace DiskOp

/-- Constructs a `DiskOp` observation representing volatile-cache loss on sudden
power loss or coupled power-cycle reset. -/
def powerLoss (virtualTimeTicks : Nat) (nodeId : String) (durableFrontierEpoch : Nat) : DiskOp :=
  { virtualTimeTicks
    nodeId
    opKind := "power_loss"
    lba := 0
    lenBytes := 0
    epoch := durableFrontierEpoch
    statusOk := true
    statusCode := 0
    errno := 0
    durableFrontierEpoch
    fua := false
    payloadPrefixHex := "" }

/-- Reports whether this observation claims that write sequence `seq` has been
durably persisted (`statusOk = true` and `seq ≤ durableFrontierEpoch`). -/
def claimsSeqDurable (o : DiskOp) (seq : Nat) : Bool :=
  o.statusOk && decide (seq ≤ o.durableFrontierEpoch)

end DiskOp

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

/-- One observed guest syscall invocation and return summary (`guest_syscalls`). -/
structure GuestSyscallObs where
  /-- Simulation virtual time coordinate in ticks. -/
  virtualTimeTicks : Nat
  /-- Logical node identifier where the syscall executed. -/
  nodeId : String
  /-- Guest process identifier (PID). -/
  pid : Nat := 0
  /-- Guest thread identifier (TID). -/
  tid : Nat := 0
  /-- Architecture syscall number. -/
  syscallNr : Nat := 0
  /-- Canonical syscall name (for example `"write"`, `"fsync"`, `"connect"`). -/
  syscallName : String
  /-- Signed return value (negative errno on failure). -/
  retCode : Int := 0
  /-- Compact deterministic summary of key arguments. -/
  argSummary : String := ""
  deriving DecidableEq, Repr, BEq

/-- One observed guest or kernel memory-safety detector alert (`memory_safety`). -/
structure MemorySafetyObs where
  /-- Simulation virtual time coordinate in ticks. -/
  virtualTimeTicks : Nat
  /-- Logical node identifier reporting the alert. -/
  nodeId : String
  /-- Detector subsystem (`"kasan"`, `"ubsan"`, `"lockdep"`, `"kcsan"`, `"page_fault"`, `"oom"`). -/
  detector : String
  /-- Violation category (`"use_after_free"`, `"slab_out_of_bounds"`, `"null_deref"`, etc.). -/
  violationKind : String
  /-- Lowercase hex faulting address when available. -/
  addressHex : String := ""
  /-- Faulting memory access width in bytes (`0` if unavailable). -/
  accessSize : Nat := 0
  /-- `true` for a write access; `false` for read or unspecified. -/
  isWrite : Bool := false
  /-- Short deterministic diagnostic summary. -/
  summary : String := ""
  deriving DecidableEq, Repr, BEq

/-- One host-side passive L4/L7 network stream-tap observation (`net_stream`). -/
structure NetStreamEventObs where
  /-- Simulation virtual time coordinate in ticks. -/
  virtualTimeTicks : Nat
  /-- Logical link identifier tapped by the host stream observer. -/
  linkId : String
  /-- Canonical source IP address string (IPv4 or IPv6). -/
  srcIp : String
  /-- Source TCP port number (`0..=65535`). -/
  srcPort : Nat
  /-- Canonical destination IP address string (IPv4 or IPv6). -/
  dstIp : String
  /-- Destination TCP port number (`0..=65535`). -/
  dstPort : Nat
  /-- Protocol layer label (`"tcp"`, `"http2"`, `"http1"`, `"pgwire"`, `"length_prefixed"`). -/
  protocol : String
  /-- Structured L4/L7 event label (`"syn"`, `"h2_frame"`, `"http1_request"`, `"pgwire_message"`, etc.). -/
  eventKind : String
  /-- Protocol stream identifier (e.g., HTTP/2 stream ID; `0` when unused). -/
  streamId : Nat := 0
  /-- TCP sequence number or monotonic frame/message sequence. -/
  seqNum : Nat := 0
  /-- Payload or frame length in bytes. -/
  lengthBytes : Nat := 0
  /-- Protocol flags bitfield (e.g., TCP flags or HTTP/2 frame flags). -/
  flags : Nat := 0
  /-- Protocol status/error/frame-type code (e.g., HTTP status, HTTP/2 frame type/error, pgwire tag byte). -/
  statusOrCode : Nat := 0
  /-- Bounded deterministic summary detail (method/path, frame name, pgwire tag, etc.). -/
  detail : String := ""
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
  /-- Structured guest syscall observation (`guest_syscalls`). -/
  | guestSyscall (obs : GuestSyscallObs)
  /-- Guest/kernel memory-safety detector alert (`memory_safety`). -/
  | memorySafety (obs : MemorySafetyObs)
  /-- Host-side passive L4/L7 stream-tap observation (`net_stream`). -/
  | netStreamEvent (obs : NetStreamEventObs)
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
  | .guestSyscall _ => "guest_syscall_observed"
  | .memorySafety _ => "memory_safety_observed"
  | .netStreamEvent _ => "net_stream_event_observed"

/-- Owning `TraceChannel` for each `WorldObs` constructor. -/
def channel : WorldObs → TraceChannel
  | .netFrame _ => .netFrames
  | .linkStateChange _ => .netFrames
  | .diskOp _ => .diskIo
  | .nodeLifecycle _ => .lifecycle
  | .appliedFault _ => .faultSignal
  | .guestMarker _ => .guestMarkers
  | .guestSyscall _ => .guestSyscalls
  | .memorySafety _ => .memorySafety
  | .netStreamEvent _ => .netStream

/-- Virtual-time coordinate in ticks carried by any `WorldObs`. -/
def virtualTimeTicks : WorldObs → Nat
  | .netFrame o => o.virtualTimeTicks
  | .linkStateChange o => o.virtualTimeTicks
  | .diskOp o => o.virtualTimeTicks
  | .nodeLifecycle o => o.virtualTimeTicks
  | .appliedFault o => o.virtualTimeTicks
  | .guestMarker o => o.virtualTimeTicks
  | .guestSyscall o => o.virtualTimeTicks
  | .memorySafety o => o.virtualTimeTicks
  | .netStreamEvent o => o.virtualTimeTicks

/-- Every `WorldObs` maps to a known `TraceChannel` in `TraceChannel.all`. -/
theorem channel_mem_all (obs : WorldObs) : obs.channel ∈ TraceChannel.all :=
  TraceChannel.mem_all obs.channel

/-- All nine `WorldObs` wire `"kind"` tags are pairwise distinct. -/
theorem kindNames_nodup :
    (["net_frame_observed", "link_state_changed", "disk_op_observed",
      "node_lifecycle_observed", "applied_fault_observed", "guest_marker_observed",
      "guest_syscall_observed", "memory_safety_observed",
      "net_stream_event_observed"] : List String).Nodup := by
  decide

/-! ## JSON wire codec (`crucible.formal-oracle.v2` / `v1`) -/

private def getOpt (τ : Type) [FromJson τ] (j : Json) (key : String) : Option τ :=
  (j.getObjValAs? τ key).toOption

private def getOr (τ : Type) [FromJson τ] (j : Json) (key : String) (default : τ) : τ :=
  (getOpt τ j key).getD default

/-- Serializes a `WorldObs` into its canonical JSON object. -/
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
       ("epoch", Json.num o.epoch),
       ("status_ok", Json.bool o.statusOk),
       ("status_code", Json.num o.statusCode),
       ("errno", Json.num (JsonNumber.fromInt o.errno)),
       ("durable_frontier_epoch", Json.num o.durableFrontierEpoch),
       ("fua", Json.bool o.fua),
       ("payload_prefix_hex", Json.str o.payloadPrefixHex)]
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
  | .guestSyscall o =>
    Json.mkObj
      [("kind", Json.str "guest_syscall_observed"),
       ("virtual_time_ticks", Json.num o.virtualTimeTicks),
       ("node_id", Json.str o.nodeId),
       ("pid", Json.num o.pid),
       ("tid", Json.num o.tid),
       ("syscall_nr", Json.num o.syscallNr),
       ("syscall_name", Json.str o.syscallName),
       ("ret_code", Json.num (JsonNumber.fromInt o.retCode)),
       ("arg_summary", Json.str o.argSummary)]
  | .memorySafety o =>
    Json.mkObj
      [("kind", Json.str "memory_safety_observed"),
       ("virtual_time_ticks", Json.num o.virtualTimeTicks),
       ("node_id", Json.str o.nodeId),
       ("detector", Json.str o.detector),
       ("violation_kind", Json.str o.violationKind),
       ("address_hex", Json.str o.addressHex),
       ("access_size", Json.num o.accessSize),
       ("is_write", Json.bool o.isWrite),
       ("summary", Json.str o.summary)]
  | .netStreamEvent o =>
    Json.mkObj
      [("kind", Json.str "net_stream_event_observed"),
       ("virtual_time_ticks", Json.num o.virtualTimeTicks),
       ("link_id", Json.str o.linkId),
       ("src_ip", Json.str o.srcIp),
       ("src_port", Json.num o.srcPort),
       ("dst_ip", Json.str o.dstIp),
       ("dst_port", Json.num o.dstPort),
       ("protocol", Json.str o.protocol),
       ("event_kind", Json.str o.eventKind),
       ("stream_id", Json.num o.streamId),
       ("seq_num", Json.num o.seqNum),
       ("length_bytes", Json.num o.lengthBytes),
       ("flags", Json.num o.flags),
       ("status_or_code", Json.num o.statusOrCode),
       ("detail", Json.str o.detail)]

/-- Parses one internally-tagged workload event JSON object into a `WorldObs`. -/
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
        epoch := getOr Nat j "epoch" 0
        statusOk := getOr Bool j "status_ok" true
        statusCode := getOr Nat j "status_code" 0
        errno := getOr Int j "errno" 0
        durableFrontierEpoch := getOr Nat j "durable_frontier_epoch" 0
        fua := getOr Bool j "fua" false
        payloadPrefixHex := getOr String j "payload_prefix_hex" "" }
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
  | "guest_syscall_observed" =>
    return .guestSyscall
      { virtualTimeTicks := getOr Nat j "virtual_time_ticks" 0
        nodeId := getOr String j "node_id" ""
        pid := getOr Nat j "pid" 0
        tid := getOr Nat j "tid" 0
        syscallNr := getOr Nat j "syscall_nr" 0
        syscallName := getOr String j "syscall_name" ""
        retCode := getOr Int j "ret_code" 0
        argSummary := getOr String j "arg_summary" "" }
  | "memory_safety_observed" =>
    return .memorySafety
      { virtualTimeTicks := getOr Nat j "virtual_time_ticks" 0
        nodeId := getOr String j "node_id" ""
        detector := getOr String j "detector" ""
        violationKind := getOr String j "violation_kind" ""
        addressHex := getOr String j "address_hex" ""
        accessSize := getOr Nat j "access_size" 0
        isWrite := getOr Bool j "is_write" false
        summary := getOr String j "summary" "" }
  | "net_stream_event_observed" =>
    return .netStreamEvent
      { virtualTimeTicks := getOr Nat j "virtual_time_ticks" 0
        linkId := getOr String j "link_id" ""
        srcIp := getOr String j "src_ip" ""
        srcPort := getOr Nat j "src_port" 0
        dstIp := getOr String j "dst_ip" ""
        dstPort := getOr Nat j "dst_port" 0
        protocol := getOr String j "protocol" ""
        eventKind := getOr String j "event_kind" ""
        streamId := getOr Nat j "stream_id" 0
        seqNum := getOr Nat j "seq_num" 0
        lengthBytes := getOr Nat j "length_bytes" 0
        flags := getOr Nat j "flags" 0
        statusOrCode := getOr Nat j "status_or_code" 0
        detail := getOr String j "detail" "" }
  | other =>
    .error s!"unknown workload observation kind '{other}'"

end WorldObs

/-! ## Durability frontier observation soundness and pre-fix counterexample -/

/-- Minimal block-device durability state separating the transport/controller
generation (`transportEpoch`) from the authoritative persisted write frontier
(`actualDurableFrontier`) and buffered volatile writes (`volatileWrites`). -/
structure DiskDurabilityState where
  /-- Controller/transport epoch incremented on transport resets independent of
  physical persistence. -/
  transportEpoch : Nat := 0
  /-- Authoritative persisted durability frontier (`actual_durable_frontier()`). -/
  actualDurableFrontier : Nat := 0
  /-- Write sequence numbers currently buffered only in volatile cache. -/
  volatileWrites : List Nat := []
  deriving DecidableEq, Repr, BEq

namespace DiskDurabilityState

/-- Structural invariant: every buffered volatile write sequence lies strictly
above `actualDurableFrontier`. -/
def Inv (st : DiskDurabilityState) : Prop :=
  ∀ w ∈ st.volatileWrites, st.actualDurableFrontier < w

/-- Advances the transport epoch (e.g. controller/transport reset) without
persisting volatile writes. -/
def advanceTransportEpoch (st : DiskDurabilityState) : DiskDurabilityState :=
  { st with transportEpoch := st.transportEpoch + 1 }

/-- Buffers a new volatile write sequence strictly above `actualDurableFrontier`. -/
def bufferVolatileWrite (st : DiskDurabilityState) (seq : Nat) : DiskDurabilityState :=
  { st with volatileWrites := st.volatileWrites ++ [seq] }

/-- Resolves a flush operation: an honest successful flush promotes buffered
volatile writes into `actualDurableFrontier`, whereas a failed flush (`ok = false`,
e.g. `EIO`) or lying flush leaves `actualDurableFrontier` and `volatileWrites`
unchanged. -/
def applyFlush (st : DiskDurabilityState) (ok : Bool) (lie : Bool := false) : DiskDurabilityState :=
  if ok && !lie then
    let promoted := st.volatileWrites.foldl Nat.max st.actualDurableFrontier
    { st with actualDurableFrontier := promoted, volatileWrites := [] }
  else
    st

/-- Resolves a FUA/write-through write: advances `actualDurableFrontier` on
success and leaves it unchanged on error. -/
def applyFuaWrite (st : DiskDurabilityState) (seq : Nat) (ok : Bool) : DiskDurabilityState :=
  if ok then
    { st with actualDurableFrontier := Nat.max st.actualDurableFrontier seq }
  else
    st

/-- Simulates sudden power loss / coupled volatile-cache wipe: discards all
buffered `volatileWrites` while preserving `actualDurableFrontier`. -/
def applyPowerLoss (st : DiskDurabilityState) : DiskDurabilityState :=
  { st with volatileWrites := [] }

/-- Pre-fix buggy emitter: reports `transportEpoch` as the durability epoch and
omits failure status (`statusOk := true`, `errno := 0`). -/
def emitDiskOpUsingTransportEpoch (st : DiskDurabilityState)
    (ticks : Nat) (nodeId opKind : String) (lba lenBytes : Nat) : DiskOp :=
  { virtualTimeTicks := ticks
    nodeId
    opKind
    lba
    lenBytes
    epoch := st.transportEpoch
    statusOk := true
    statusCode := 0
    errno := 0
    durableFrontierEpoch := st.transportEpoch
    fua := false
    payloadPrefixHex := "" }

/-- Fixed authoritative emitter: reports `actualDurableFrontier`, exact
`statusOk`/`statusCode`/`errno`, `fua`, and bounded `payloadPrefixHex`. -/
def emitDiskOpAuthoritative (st : DiskDurabilityState)
    (ticks : Nat) (nodeId opKind : String) (lba lenBytes : Nat)
    (statusOk : Bool) (statusCode : Nat) (errno : Int)
    (fua : Bool) (payloadPrefixHex : String) : DiskOp :=
  { virtualTimeTicks := ticks
    nodeId
    opKind
    lba
    lenBytes
    epoch := st.actualDurableFrontier
    statusOk
    statusCode
    errno
    durableFrontierEpoch := st.actualDurableFrontier
    fua
    payloadPrefixHex }

/-- Emits an authoritative `"power_loss"` `DiskOp` observation recording the
surviving `actualDurableFrontier` after volatile-cache wipe. -/
def emitPowerLossAuthoritative (st : DiskDurabilityState)
    (ticks : Nat) (nodeId : String) : DiskOp :=
  DiskOp.powerLoss ticks nodeId st.actualDurableFrontier

end DiskDurabilityState

/-- Pre-fix counterexample: reporting `transport_epoch()` instead of
`actual_durable_frontier()` on a failed/post-error flush falsely claims
durability (`claimsSeqDurable 1 = true`) even though volatile write sequence `1`
was never persisted and is lost across power loss. -/
theorem transportEpoch_misreports_durability_after_write_error :
    ∃ (stAfterError stAfterLoss : DiskDurabilityState) (buggyObs : DiskOp),
      let seq : Nat := 1
      stAfterError.actualDurableFrontier < seq ∧
      seq ∈ stAfterError.volatileWrites ∧
      stAfterLoss = stAfterError.applyPowerLoss ∧
      stAfterLoss.actualDurableFrontier < seq ∧
      stAfterLoss.volatileWrites = [] ∧
      buggyObs = stAfterError.emitDiskOpUsingTransportEpoch 250 "node-0" "flush" 0 0 ∧
      buggyObs.claimsSeqDurable seq = true := by
  let st0 : DiskDurabilityState :=
    { transportEpoch := 2, actualDurableFrontier := 0, volatileWrites := [] }
  let stWrite := st0.bufferVolatileWrite 1
  let stAfterError := stWrite.applyFlush false
  let stAfterLoss := stAfterError.applyPowerLoss
  let buggyObs := stAfterError.emitDiskOpUsingTransportEpoch 250 "node-0" "flush" 0 0
  refine ⟨stAfterError, stAfterLoss, buggyObs, ?_, ?_, rfl, ?_, rfl, rfl, ?_⟩
  · decide
  · decide
  · decide
  · decide

/-- Positive theorem: reporting `actual_durable_frontier()`, `statusOk`, `errno`,
and `opKind = "power_loss"` accurately distinguishes un-persisted volatile
writes from durable epochs across failed operations and sudden power loss. -/
theorem authoritative_diskOp_distinguishes_volatile_from_durable
    (st : DiskDurabilityState) (hinv : st.Inv)
    (ticks lba lenBytes statusCode : Nat)
    (nodeId opKind payloadPrefixHex : String)
    (statusOk fua : Bool) (errno : Int) :
    let obs := st.emitDiskOpAuthoritative ticks nodeId opKind lba lenBytes
      statusOk statusCode errno fua payloadPrefixHex
    let stLoss := st.applyPowerLoss
    let lossObs := stLoss.emitPowerLossAuthoritative (ticks + 1) nodeId
    (∀ w ∈ st.volatileWrites, obs.durableFrontierEpoch < w ∧ obs.claimsSeqDurable w = false) ∧
    (∀ d, d ≤ st.actualDurableFrontier → d ≤ obs.durableFrontierEpoch) ∧
    (statusOk = false → obs.statusOk = false ∧ obs.errno = errno) ∧
    (lossObs.opKind = "power_loss" ∧
      lossObs.durableFrontierEpoch = stLoss.actualDurableFrontier ∧
      stLoss.volatileWrites = []) := by
  intro obs stLoss lossObs
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro w hw
    have hlt : st.actualDurableFrontier < w := hinv w hw
    refine ⟨hlt, ?_⟩
    unfold DiskOp.claimsSeqDurable
    have hnot : ¬ (w ≤ st.actualDurableFrontier) := Nat.not_le.mpr hlt
    simp [obs, DiskDurabilityState.emitDiskOpAuthoritative, hnot]
  · intro d hd
    exact hd
  · intro hfail
    simp [obs, DiskDurabilityState.emitDiskOpAuthoritative, hfail]
  · simp [lossObs, stLoss, DiskDurabilityState.emitPowerLossAuthoritative,
      DiskDurabilityState.applyPowerLoss, DiskOp.powerLoss]

/-- Positive round-trip theorem: extended `DiskOp` records (failed `EIO` flush
with `actual_durable_frontier()`, FUA write with payload prefix, and
`"power_loss"`) survive JSON encode/decode round-trip, and legacy minimal
`disk_op_observed` objects decode backward-compatibly with safe defaults. -/
theorem diskOp_extended_json_roundtrip :
    let failedFlush : DiskOp :=
      { virtualTimeTicks := 250
        nodeId := "node-0"
        opKind := "flush"
        lba := 0
        lenBytes := 0
        epoch := 3
        statusOk := false
        statusCode := 1
        errno := 5
        durableFrontierEpoch := 3
        fua := false
        payloadPrefixHex := "" }
    let fuaWrite : DiskOp :=
      { virtualTimeTicks := 260
        nodeId := "node-0"
        opKind := "write"
        lba := 64
        lenBytes := 4096
        epoch := 4
        statusOk := true
        statusCode := 0
        errno := 0
        durableFrontierEpoch := 4
        fua := true
        payloadPrefixHex := "deadbeef" }
    let lossOp : DiskOp := DiskOp.powerLoss 300 "node-0" 4
    let legacyJson : Json :=
      Json.mkObj
        [("kind", Json.str "disk_op_observed"),
         ("virtual_time_ticks", Json.num 200),
         ("node_id", Json.str "sat-tx"),
         ("op_kind", Json.str "write"),
         ("lba", Json.num 64),
         ("len_bytes", Json.num 4096),
         ("epoch", Json.num 1)]
    WorldObs.fromJson (WorldObs.toJson (.diskOp failedFlush)) = .ok (.diskOp failedFlush) ∧
    WorldObs.fromJson (WorldObs.toJson (.diskOp fuaWrite)) = .ok (.diskOp fuaWrite) ∧
    WorldObs.fromJson (WorldObs.toJson (.diskOp lossOp)) = .ok (.diskOp lossOp) ∧
    WorldObs.fromJson legacyJson = .ok (.diskOp
      { virtualTimeTicks := 200
        nodeId := "sat-tx"
        opKind := "write"
        lba := 64
        lenBytes := 4096
        epoch := 1
        statusOk := true
        statusCode := 0
        errno := 0
        durableFrontierEpoch := 0
        fua := false
        payloadPrefixHex := "" }) :=
  ⟨rfl, rfl, rfl, rfl⟩

end Crucible.Workload
