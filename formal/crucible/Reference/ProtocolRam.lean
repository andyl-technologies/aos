import Crucible.Protocol.Cnp
import Crucible.Protocol.FaultArena
import Crucible.Ram
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference commands `"fault-arena"`, `"cnp"`, `"ram-tracker"` and live oracle `"cnp-session"`

Provides:
* Vector command `"fault-arena"` (`Crucible.Protocol.FaultArena`).
* Vector command `"cnp"` (`Crucible.Protocol.Cnp`).
* Vector command `"ram-tracker"` (`Crucible.Ram` — both `DirtyTracker` and
  opaque Merkle hydration).
* Live stateful `OracleModel` (`"cnp-session"`, required channel `barrier`)
  accepting abstract `"op"` commands and live `FormalTraceEvent` records with
  `"kind": "cnp_envelope_dispatched"`.
-/

open Lean

namespace Reference.ProtocolRam

/-! ## FaultArena (`"fault-arena"`) -/

private def faultArenaRefusalName : Crucible.Protocol.FaultArena.Refusal → String
  | .payloadTooLarge => "payload_too_large"
  | .ringFull => "ring_full"
  | .arenaFull => "arena_full"
  | .ringEmpty => "ring_empty"

private def parseFaultArenaEvent (j : Json) : Except String Crucible.Protocol.FaultArena.Event := do
  let op ← field String j "op"
  match op with
  | "enqueue" =>
    return .enqueue (nat j "payload_len") (fieldOr Bool j "abi_valid" true)
  | "dequeue" => return .dequeue
  | other => .error s!"unknown fault-arena op '{other}'"

/-- Vector command runner for `"fault-arena"`. -/
def runFaultArena (input : Json) : Except String Json := do
  let rules : Crucible.Protocol.FaultArena.Rules :=
    { drainAbiInvalid := fieldOr Bool input "drain_abi_invalid" true }
  let arenaCap := fieldOr Nat input "arena_capacity" 256
  let ringCap := fieldOr Nat input "ring_capacity" 4
  let events ← (items input "steps").mapM parseFaultArenaEvent
  let m := Crucible.Protocol.FaultArena.machineWith rules
  let (verdicts, finalState) :=
    m.replay (Crucible.Protocol.FaultArena.State.init arenaCap ringCap) events
  let verdictJson : Option Crucible.Protocol.FaultArena.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r =>
      Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (faultArenaRefusalName r))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", Json.mkObj
       [("arena_capacity", Json.num finalState.arenaCapacity),
        ("ring_capacity", Json.num finalState.ringCapacity),
        ("read_cursor", Json.num finalState.readCursor),
        ("write_cursor", Json.num finalState.writeCursor),
        ("live_slots", Json.num finalState.slots.length),
        ("drained_valid", Json.num finalState.drainedValid),
        ("drained_rejected", Json.num finalState.drainedRejected),
        ("wedged_count", Json.num finalState.wedgedCount)])]

/-! ## CNP/1 (`"cnp"` and live oracle `"cnp-session"`) -/

private def cnpPhaseName : Crucible.Protocol.Cnp.SessionPhase → String
  | .connecting => "connecting"
  | .authenticated => "authenticated"
  | .ready => "ready"
  | .closed => "closed"

private def cnpRefusalName : Crucible.Protocol.Cnp.Refusal → String
  | .invalidPhase => "invalid_phase"
  | .peerCredentialRejected => "peer_credential_rejected"
  | .invalidNegotiatedLimits => "invalid_negotiated_limits"
  | .frameLimitExceeded => "frame_limit_exceeded"

private def parsePeerCredPolicy (j : Json) : Crucible.Protocol.Cnp.PeerCredPolicy :=
  { requireSameUid := fieldOr Bool j "require_same_uid" true
    allowedUids := fieldOr (List Nat) j "allowed_uids" []
    allowedGids := fieldOr (List Nat) j "allowed_gids" [] }

private def parseCnpRules (j : Json) : Crucible.Protocol.Cnp.Rules :=
  { failClosedEmptyAllowlist := fieldOr Bool j "fail_closed_empty_allowlist" true }

private def parseCnpInitState (j : Json) : Crucible.Protocol.Cnp.State :=
  Crucible.Protocol.Cnp.State.init (parsePeerCredPolicy j) (fieldOr Nat j "local_euid" 1000)

private def parseCnpEvent (j : Json) : Except String Crucible.Protocol.Cnp.Event := do
  let op ← field String j "op"
  match op with
  | "authenticate_peer" =>
    return .authenticatePeer { uid := nat j "uid", gid := nat j "gid" }
  | "negotiate_handshake" =>
    return .negotiateHandshake
      (fieldOr Nat j "peer_max_frame" Crucible.Protocol.Cnp.defaultMaxFrameBytes)
      (fieldOr Nat j "peer_max_blob" Crucible.Protocol.Cnp.defaultMaxBlobBytes)
  | "dispatch_envelope" =>
    return .dispatchEnvelope (nat j "frame_bytes")
  | "close_session" => return .closeSession
  | other => .error s!"unknown cnp op '{other}'"

private def cnpStateJson (s : Crucible.Protocol.Cnp.State) : Json :=
  Json.mkObj
    [("phase", Json.str (cnpPhaseName s.phase)),
     ("policy_unconstrained", Json.bool s.policy.isUnconstrained),
     ("negotiated_max_frame", Json.num s.negotiatedMaxFrame),
     ("negotiated_max_blob", Json.num s.negotiatedMaxBlob),
     ("envelope_count", Json.num s.envelopeCount),
     ("untrusted_admitted", Json.num s.untrustedAdmitted)]

/-- Vector command runner for `"cnp"`. -/
def runCnp (input : Json) : Except String Json := do
  let rules := parseCnpRules input
  let initSt := parseCnpInitState input
  let events ← (items input "steps").mapM parseCnpEvent
  let m := Crucible.Protocol.Cnp.machineWith rules
  let (verdicts, finalState) := m.replay initSt events
  let verdictJson : Option Crucible.Protocol.Cnp.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (cnpRefusalName r))]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", cnpStateJson finalState)]

/-- Live trace translator for `"cnp_envelope_dispatched"`. -/
private def stepLiveCnpEvent (rules : Crucible.Protocol.Cnp.Rules)
    (st : Crucible.Protocol.Cnp.State) (ev : Json) :
    Except String (Bool × Option String × Crucible.Protocol.Cnp.State) := do
  let kind ← field String ev "kind"
  let m := Crucible.Protocol.Cnp.machineWith rules
  match kind with
  | "cnp_envelope_dispatched" =>
    -- Fail closed if an unconstrained policy was explicitly configured or signaled.
    if flag ev "empty_allowlist" || st.policy.isUnconstrained then
      return (false, some "peer_credential_rejected", st)
    -- Support `FormalTraceEvent::CnpEnvelopeDispatched`:
    -- `{ session_id, method, peer_authorized, accepted }`.
    match fieldOpt Bool ev "peer_authorized" with
    | some peerAuth =>
      if !peerAuth then
        return (false, some "peer_credential_rejected", st)
      if fieldOpt Bool ev "accepted" == some false then
        return (false, some "envelope_rejected", st)
      let method := fieldOr String ev "method" "step"
      let mut cur := st
      if cur.phase == .connecting then
        let peer : Crucible.Protocol.Cnp.PeerCredentials :=
          { uid := cur.localEuid, gid := cur.localEuid }
        match m.attempt cur (.authenticatePeer peer) with
        | (some r, _) => return (false, some (cnpRefusalName r), st)
        | (none, next1) => cur := next1
      if cur.phase == .authenticated then
        match m.attempt cur
            (.negotiateHandshake Crucible.Protocol.Cnp.defaultMaxFrameBytes
              Crucible.Protocol.Cnp.defaultMaxBlobBytes) with
        | (some r, _) => return (false, some (cnpRefusalName r), st)
        | (none, next2) => cur := next2
      if method == "shutdown" || method == "close" then
        match m.attempt cur .closeSession with
        | (none, next3) => return (true, none, next3)
        | (some r, _) => return (false, some (cnpRefusalName r), st)
      else
        let frameBytes := fieldOr Nat ev "frame_bytes" 1
        match m.attempt cur (.dispatchEnvelope frameBytes) with
        | (none, next3) => return (true, none, next3)
        | (some r, _) => return (false, some (cnpRefusalName r), st)
    | none =>
      let frameBytes :=
        fieldOr Nat ev "frame_bytes" (fieldOr Nat ev "payload_bytes" 0)
      let mut cur := st
      if cur.phase == .connecting then
        let peer : Crucible.Protocol.Cnp.PeerCredentials :=
          { uid := fieldOr Nat ev "peer_uid" cur.localEuid
            gid := fieldOr Nat ev "peer_gid" cur.localEuid }
        match m.attempt cur (.authenticatePeer peer) with
        | (some r, _) => return (false, some (cnpRefusalName r), st)
        | (none, next1) => cur := next1
      if cur.phase == .authenticated then
        let pf := fieldOr Nat ev "max_frame_bytes" Crucible.Protocol.Cnp.defaultMaxFrameBytes
        let pb := fieldOr Nat ev "max_blob_bytes" Crucible.Protocol.Cnp.defaultMaxBlobBytes
        match m.attempt cur (.negotiateHandshake pf pb) with
        | (some r, _) => return (false, some (cnpRefusalName r), st)
        | (none, next2) => cur := next2
      match m.attempt cur (.dispatchEnvelope frameBytes) with
      | (none, next3) => return (true, none, next3)
      | (some r, _) => return (false, some (cnpRefusalName r), st)
  | other => .error s!"unknown live cnp-session event kind '{other}'"

/-- Stateful oracle backend for `"cnp-session"` (`required_channels: [barrier]`). -/
def cnpOracleModel : Reference.Protocol.OracleModel where
  name := "cnp-session"
  oracleId := "crucible-model/cnp-session"
  oracleDigest := "crucible-model:v1:cnp-session"
  requiredChannels := [{ channel := .barrier, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (parseCnpRules cfg, parseCnpInitState cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, _, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (parseCnpRules rcfg, parseCnpInitState rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (rules, st, count) ← ref.get
          if (fieldOpt String evJson "kind").isSome then
            match stepLiveCnpEvent rules st evJson with
            | .error msg => return .error msg
            | .ok (ok, r?, nextSt) =>
              ref.set (rules, nextSt, if ok then count + 1 else count)
              return .ok (ok, r?)
          else
            match parseCnpEvent evJson with
            | .error msg => return .error msg
            | .ok ev =>
              let m := Crucible.Protocol.Cnp.machineWith rules
              match m.attempt st ev with
              | (none, nextSt) =>
                ref.set (rules, nextSt, count + 1)
                return .ok (true, none)
              | (some r, _) =>
                return .ok (false, some (cnpRefusalName r))
        stateJson := do
          let (_, st, _) ← ref.get
          return cnpStateJson st }

/-! ## RAM `DirtyTracker` & Merkle hydration (`"ram-tracker"`) -/

private def parseConsumer : String → Except String Crucible.Ram.Consumer
  | "fingerprint" => .ok .fingerprint
  | "checkpoint" => .ok .checkpoint
  | "paging" => .ok .paging
  | "transfer" => .ok .transfer
  | other => .error s!"unknown ram consumer '{other}'"

private def ramRefusalName : Crucible.Ram.Refusal → String
  | .outOfRange => "out_of_range"
  | .staleReceipt => "stale_receipt"
  | .reusedIncarnation => "reused_incarnation"

private def parseRamEvent (j : Json) : Except String Crucible.Ram.Event := do
  let op ← field String j "op"
  match op with
  | "mark_dirty" => return .markDirty (nat j "page_index")
  | "capture" => return .capture (← parseConsumer (← field String j "consumer"))
  | "acknowledge" =>
    let inc ← field Nat j "incarnation"
    let c ← parseConsumer (← field String j "consumer")
    let seq ← field Nat j "seq"
    let entries ← (items j "entries").mapM fun e => do
      return (nat e "page_index", nat e "version")
    return .acknowledge { incarnation := inc, consumer := c, seq, entries }
  | "fork_tracker" => return .forkTracker (← field Nat j "new_incarnation")
  | other => .error s!"unknown ram-tracker op '{other}'"

private def parsePathBit : String → Except String Crucible.Ram.PathBit
  | "left" | "L" | "0" => .ok .left
  | "right" | "R" | "1" => .ok .right
  | other => .error s!"unknown merkle path bit '{other}'"

private def runMerkleHydration (input : Json) : Except String Json := do
  let initRoot : Crucible.Ram.MerkleNode := .opaqueNode (nat input "origin_digest")
  let mut tree := initRoot
  for opJson in items input "ops" do
    let op ← field String opJson "op"
    let pathStrs ← field (List String) opJson "path"
    let path ← pathStrs.mapM parsePathBit
    let sibs := fieldOr (List Nat) opJson "siblings" []
    match op with
    | "update" =>
      tree := Crucible.Ram.updateLeaf tree path (nat opJson "digest") sibs
    | "hydrate" =>
      tree := Crucible.Ram.hydrateLeaf tree path (nat opJson "source_digest") sibs
    | other => throw s!"unknown merkle op '{other}'"
  let lookups ← (items input "queries").mapM fun q => do
    let pathStrs ← field (List String) q "path"
    let path ← pathStrs.mapM parsePathBit
    return Json.mkObj
      [("path", listJson Json.str pathStrs),
       ("digest", optJson (fun (n : Nat) => Json.num n) (Crucible.Ram.lookupLeaf tree path))]
  return Json.mkObj [("queries", Json.arr lookups.toArray)]

/-- Vector command runner for `"ram-tracker"`. -/
def runRamTracker (input : Json) : Except String Json := do
  if fieldOr String input "mode" "dirty_tracker" == "merkle_hydration" then
    return ← runMerkleHydration input
  let rules : Crucible.Ram.Rules :=
    { checkIncarnation := fieldOr Bool input "check_incarnation" true }
  let pageCount := fieldOr Nat input "page_count" 4
  let inc := fieldOr Nat input "incarnation" 1
  let events ← (items input "steps").mapM parseRamEvent
  let m := Crucible.Ram.machineWith rules
  let (verdicts, finalState) := m.replay (Crucible.Ram.State.init pageCount inc) events
  let verdictJson : Option Crucible.Ram.Refusal → Json
    | none => Json.mkObj [("accepted", Json.bool true)]
    | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (ramRefusalName r))]
  let pageJson (p : Crucible.Ram.PageState) : Json :=
    Json.mkObj
      [("version", Json.num p.version),
       ("fingerprint", Json.bool p.pendingFingerprint),
       ("checkpoint", Json.bool p.pendingCheckpoint),
       ("paging", Json.bool p.pendingPaging),
       ("transfer", Json.bool p.pendingTransfer)]
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("state", Json.mkObj
       [("incarnation", Json.num finalState.incarnation),
        ("stale_accepted", Json.num finalState.staleAccepted),
        ("pages", listJson pageJson finalState.pages)])]

/-- Vector commands exported by `Reference.ProtocolRam`. -/
def commands : List Reference.Command :=
  [("fault-arena", runFaultArena),
   ("cnp", runCnp),
   ("ram-tracker", runRamTracker)]

end Reference.ProtocolRam
