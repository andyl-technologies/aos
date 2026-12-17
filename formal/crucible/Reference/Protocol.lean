import Crucible.Core.Trace
import Crucible.Workload.Guidance
import Crucible.Workload.OracleV2
import Reference.Json

/-!
# The `crucible.formal-oracle.v2` protocol (`serve` and `check-trace`)

Provides two live execution modes over `stdin`/`stdout`, with full backward
compatibility for `crucible.formal-oracle.v1` clients:

* `crucible-model serve [--framing ndjson|length-prefixed] MODEL`: stateful
  request/response oracle supporting `hello`, `reset`, `step`, `step_batch`,
  `query`, and (`v2`) `checkpoint`, `restore`, `drop_checkpoint`, and
  `score_choices`.
* `crucible-model check-trace [--framing ndjson|length-prefixed] MODEL`:
  streams trace events (or `{"event", "expected_ok", "expected_reason?"}`
  records) from `stdin` and verifies every step against `MODEL`.

Both modes support streaming NDJSON (one JSON value per `\n`-delimited line)
and binary length-prefixed framing (`u32be len | json-utf8`), negotiated via
CLI `--framing` or in-band inside the `hello` handshake.
-/

open Lean
open Crucible.Workload
open Crucible.Workload.OracleV2

namespace Reference.Protocol

/-- Default wire protocol identifier advertised in `hello` (`v2`). -/
def protocolVersion : String := OracleV2.protocolVersionV2

/-- Legacy wire protocol identifier negotiated down for `v1` clients. -/
def protocolVersionV1 : String := OracleV2.protocolVersionV1

/-- Known live `FormalTraceEvent` kinds carried on `TraceChannel.faultSignal`.
Multiple concurrent oracles subscribe to `FAULT_SIGNAL` under
`--formal-resolution fault-boundary`; sibling event kinds owned by another
oracle on the same channel are accepted as observational no-ops while unknown
kinds still fail closed. -/
def faultSignalSiblingKinds : List String :=
  ["applied_fault_observed",
   "fault_binding_2pc_transition",
   "fault_mirror_action_synced",
   "fault_engine_command_transition",
   "fault_engine_boundary_batch",
   "fault_engine_vmstate_event",
   "clock_model_transition",
   "cpu_fault_slice_transition",
   "accelerator_transition",
   "storage_opportunity_evaluated"]

/-- Known live `FormalTraceEvent` kinds carried on `TraceChannel.shmemRr`. -/
def shmemRrSiblingKinds : List String :=
  ["shmem_slot_snapshot",
   "rr_boundary_transition",
   "rr_machine_transition",
   "control_lifecycle_transition"]

/-- Upper bound on a single length-prefixed frame (64 MiB). -/
def maxFrameBytes : Nat := 64 * 1024 * 1024

/-- Wire framing mode for oracle communication. -/
inductive Framing where
  /-- Newline-delimited JSON objects. -/
  | ndjson
  /-- 4-byte big-endian unsigned length prefix followed by UTF-8 JSON bytes. -/
  | lengthPrefixed
  deriving DecidableEq, Repr

namespace Framing

/-- Wire name of a framing mode. -/
def name : Framing → String
  | .ndjson => "ndjson"
  | .lengthPrefixed => "length_prefixed"

/-- Wire encoding name matching Rust `OracleEncoding`. -/
def encodingName : Framing → String
  | .ndjson => "ndjson"
  | .lengthPrefixed => "binary_v1"

/-- Parses a framing or encoding name (accepts both snake_case and kebab-case). -/
def parse? : String → Option Framing
  | "ndjson" => some .ndjson
  | "length_prefixed" => some .lengthPrefixed
  | "length-prefixed" => some .lengthPrefixed
  | "binary_v1" => some .lengthPrefixed
  | "binary-v1" => some .lengthPrefixed
  | _ => none

end Framing

/-- Stateful oracle session backed by an `IO.Ref` holding the model's typed state. -/
structure OracleSession where
  /-- Current count of accepted steps since the last reset. -/
  stepCount : IO Nat
  /-- Resets the session state according to `cfg`. -/
  reset : Json → IO (Except String Unit)
  /-- Attempts one event, returning `(accepted, refusal?)`. -/
  step : Json → IO (Except String (Bool × Option String))
  /-- Optional rich step callback returning extra structured violation or
  guidance fields (`machine`, `invariant`, `failed_guard`, `causal_event_seqs`,
  `violation`, `guidance`, `abstract_state_key`, `margins`, `fork_interest`,
  `causally_relevant_seqs`). -/
  stepWithMeta : Option (Json → IO (Except String (Bool × Option String × List (String × Json)))) := none
  /-- Renders the current state as JSON. -/
  stateJson : IO Json
  /-- Optional handler for virtual `query` fields (such as `"adversarial_seeds"`
  or `"guidance"`). -/
  queryField : Option (String → IO (Option Json)) := none
  /-- Optional callback supplying top-level guidance fields for accepted
  `step_batch` responses. -/
  guidanceFields : Option (IO (List (String × Json))) := none
  /-- Optional `v2` checkpoint capture callback returning `(stateDigestHex, stepCount)`. -/
  checkpoint : Option (String → IO (Except String (String × Nat))) := none
  /-- Optional `v2` checkpoint restore callback returning restored `stepCount`. -/
  restore : Option (String → IO (Except String Nat)) := none
  /-- Optional `v2` checkpoint release callback. -/
  dropCheckpoint : Option (String → IO (Except String Unit)) := none
  /-- Optional `v2` pure action-conditioned choice scorer. -/
  scoreChoices : Option (List ChoiceCandidate → IO (Except String (List SuggestedChoice))) := none

/-- Registration entry for one stateful model exposed over `serve`/`check-trace`. -/
structure OracleModel where
  /-- CLI name of the model (e.g. `"node-contract"`). -/
  name : String
  /-- Stable identifier advertised in `hello` (`oracle_id`). -/
  oracleId : String := ""
  /-- Stable digest advertised in `hello` (`oracle_digest`). -/
  oracleDigest : String := ""
  /-- Required trace channels advertised in `hello`. -/
  requiredChannels : List Crucible.Core.Trace.ChannelRequirement := []
  /-- Optional trace channels advertised in `hello`. -/
  optionalChannels : List Crucible.Core.Trace.ChannelRequirement := []
  /-- Whether this oracle emits search-guidance scores. -/
  supportsGuidance : Bool := false
  /-- Constructs the initial oracle session from optional configuration JSON. -/
  create : Json → IO (Except String OracleSession)

/-! ## Binary length-prefixed and NDJSON I/O -/

/-- Reads exactly `n` bytes from `stream`. Returns `none` only on a clean
zero-byte EOF before any byte is read; throws on a truncated frame. -/
private partial def readExact (stream : IO.FS.Stream) (n : Nat) : IO (Option ByteArray) := do
  let rec loop (acc : ByteArray) (remaining : Nat) : IO (Option ByteArray) := do
    if remaining == 0 then
      return some acc
    let chunk ← stream.read remaining.toUSize
    if chunk.size == 0 then
      if acc.size == 0 then
        return none
      else
        throw <| IO.userError s!"unexpected EOF in length-prefixed frame (missing {remaining} bytes)"
    loop (acc ++ chunk) (remaining - chunk.size)
  loop ByteArray.empty n

/-- Decodes a 4-byte big-endian unsigned integer. -/
private def decodeU32BE (bs : ByteArray) : Nat :=
  let b0 := (bs.get! 0).toNat
  let b1 := (bs.get! 1).toNat
  let b2 := (bs.get! 2).toNat
  let b3 := (bs.get! 3).toNat
  ((b0 <<< 24) ||| (b1 <<< 16) ||| (b2 <<< 8) ||| b3)

/-- Encodes a natural number as a 4-byte big-endian unsigned integer. -/
private def encodeU32BE (n : Nat) : ByteArray :=
  ByteArray.mk
    #[(UInt8.ofNat (n >>> 24)),
      (UInt8.ofNat (n >>> 16)),
      (UInt8.ofNat (n >>> 8)),
      (UInt8.ofNat n)]

/-- Reads one JSON message according to `framing`, returning `none` on EOF. -/
private partial def readFrame (stream : IO.FS.Stream) (framing : Framing) :
    IO (Option (Except String Json)) := do
  match framing with
  | .ndjson =>
    let line ← stream.getLine
    if line.isEmpty then
      return none
    let trimmed := line.trimAscii.toString
    if trimmed.isEmpty then
      readFrame stream framing
    else
      return some (Json.parse trimmed)
  | .lengthPrefixed =>
    match ← readExact stream 4 with
    | none => return none
    | some hdr =>
      let len := decodeU32BE hdr
      if len > maxFrameBytes then
        return some (.error s!"frame length {len} exceeds limit {maxFrameBytes}")
      match ← readExact stream len with
      | none =>
        return some (.error "unexpected EOF reading length-prefixed payload")
      | some body =>
        match String.fromUTF8? body with
        | none => return some (.error "length-prefixed frame is not valid UTF-8")
        | some text => return some (Json.parse text)

/-- Writes one JSON message according to `framing` and flushes `stream`. -/
private def writeFrame (stream : IO.FS.Stream) (framing : Framing) (msg : Json) : IO Unit := do
  let text := msg.compress
  match framing with
  | .ndjson =>
    stream.putStr (text ++ "\n")
    stream.flush
  | .lengthPrefixed =>
    let bytes := text.toUTF8
    stream.write (encodeU32BE bytes.size)
    stream.write bytes
    stream.flush

/-! ## `serve` loop -/

private def errorResponse (message : String) : Json :=
  Json.mkObj [("ok", Json.bool false), ("error", Json.str message)]

private def channelReqJson (req : Crucible.Core.Trace.ChannelRequirement) : Json :=
  Json.mkObj
    [("channel", Json.str req.channel.name),
     ("min_payload_bytes", Json.num req.minPayloadCapBytes)]

private def runSessionStep (session : OracleSession) (eventJson : Json) :
    IO (Except String (Bool × Option String × List (String × Json))) := do
  match session.stepWithMeta with
  | some fn => fn eventJson
  | none =>
    match ← session.step eventJson with
    | .error msg => return .error msg
    | .ok (accepted, refusal?) => return .ok (accepted, refusal?, [])

/-- Handles one `serve` request, returning `(response, nextFraming)`. -/
private def handleRequest (model : OracleModel) (framing : Framing) (session : OracleSession)
    (req : Json) : IO (Json × Framing) := do
  match field String req "op" with
  | .error message => return (errorResponse message, framing)
  | .ok "hello" =>
    let requestedProto := fieldOpt String req "protocol"
    match negotiateProtocol requestedProto with
    | .error message => return (errorResponse message, framing)
    | .ok negotiatedProto =>
      let requestedFraming :=
        match fieldOpt String req "framing" with
        | some name => some name
        | none => fieldOpt String req "encoding"
      let nextFramingResult : Except String Framing :=
        match requestedFraming with
        | none => .ok framing
        | some name =>
          match Framing.parse? name with
          | some f => .ok f
          | none => .error s!"unsupported framing '{name}'"
      match nextFramingResult with
      | .error message => return (errorResponse message, framing)
      | .ok nextFraming =>
        let oid := if model.oracleId.isEmpty then s!"crucible-model/{model.name}" else model.oracleId
        let odigest :=
          if model.oracleDigest.isEmpty then s!"crucible-model:v1:{model.name}" else model.oracleDigest
        let supportsCheckpoints := session.checkpoint.isSome && session.restore.isSome
        let supportsScoreChoices := session.scoreChoices.isSome
        let ops : List String :=
          match negotiatedProto with
          | .v1 => ProtocolVersion.v1.advertisedOps
          | .v2 =>
            ["hello", "reset", "step", "step_batch", "query"] ++
            (if supportsCheckpoints then ["checkpoint", "restore", "drop_checkpoint"] else []) ++
            (if supportsScoreChoices then ["score_choices"] else [])
        let baseFields : List (String × Json) :=
          [("ok", Json.bool true),
           ("protocol", Json.str negotiatedProto.wireName),
           ("model", Json.str model.name),
           ("oracle_id", Json.str oid),
           ("oracle_digest", Json.str odigest),
           ("encoding", Json.str nextFraming.encodingName),
           ("framing", Json.str nextFraming.name),
           ("required_channels", listJson channelReqJson model.requiredChannels),
           ("optional_channels", listJson channelReqJson model.optionalChannels),
           ("supports_guidance", Json.bool model.supportsGuidance),
           ("ops", listJson Json.str ops)]
        let v2Fields : List (String × Json) :=
          match negotiatedProto with
          | .v1 => []
          | .v2 =>
            [("supports_checkpoints", Json.bool supportsCheckpoints),
             ("supports_score_choices", Json.bool supportsScoreChoices)]
        return (Json.mkObj (baseFields ++ v2Fields), nextFraming)
  | .ok "reset" =>
    let cfg := (req.getObjVal? "config").toOption.getD req
    match ← session.reset cfg with
    | .error message => return (errorResponse message, framing)
    | .ok () =>
      let count ← session.stepCount
      let st ← session.stateJson
      let resp := Json.mkObj
        [("ok", Json.bool true),
         ("step_count", Json.num count),
         ("state", st)]
      return (resp, framing)
  | .ok "step" =>
    match req.getObjVal? "event" with
    | .error message => return (errorResponse message, framing)
    | .ok eventJson =>
      let idx ← session.stepCount
      match ← runSessionStep session eventJson with
      | .error message => return (errorResponse message, framing)
      | .ok (accepted, refusal?, extraFields) =>
        let st ← session.stateJson
        let fields : List (String × Json) :=
          [("ok", Json.bool accepted),
           ("step_index", Json.num idx)] ++
          (match refusal? with
            | some r => [("reason", Json.str r)]
            | none => []) ++
          extraFields ++
          [("state", st)]
        return (Json.mkObj fields, framing)
  | .ok "step_batch" =>
    match field (List Json) req "events" with
    | .error message => return (errorResponse message, framing)
    | .ok events =>
      let continueOnError := flag req "continue_on_error"
      let mut idx : Nat := 0
      let mut applied : Nat := 0
      let mut allOk : Bool := true
      let mut results : Array Json := #[]
      for ev in events do
        match ← runSessionStep session ev with
        | .error message =>
          results := results.push <| Json.mkObj
            [("index", Json.num idx),
             ("ok", Json.bool false),
             ("error", Json.str message)]
          allOk := false
          idx := idx + 1
          unless continueOnError do
            break
        | .ok (accepted, refusal?, extraFields) =>
          let entryFields : List (String × Json) :=
            [("index", Json.num idx), ("ok", Json.bool accepted)] ++
            (match refusal? with | some r => [("reason", Json.str r)] | none => []) ++
            extraFields
          results := results.push (Json.mkObj entryFields)
          idx := idx + 1
          if accepted then
            applied := applied + 1
          else
            allOk := false
            unless continueOnError do
              break
      let st ← session.stateJson
      let batchExtra : List (String × Json) ←
        if allOk then
          match session.guidanceFields with
          | some fn => fn
          | none => pure []
        else
          pure []
      let respFields : List (String × Json) :=
        [("ok", Json.bool allOk),
         ("applied", Json.num applied),
         ("results", Json.arr results)] ++
        batchExtra ++
        [("state", st)]
      return (Json.mkObj respFields, framing)
  | .ok "query" =>
    let state ← session.stateJson
    let count ← session.stepCount
    match fieldOpt String req "field" with
    | none =>
      let resp := Json.mkObj
        [("ok", Json.bool true),
         ("step_count", Json.num count),
         ("state", state)]
      return (resp, framing)
    | some fieldName =>
      let customVal? ←
        match session.queryField with
        | some fn => fn fieldName
        | none => pure none
      match customVal? with
      | some val =>
        let resp := Json.mkObj
          [("ok", Json.bool true),
           ("step_count", Json.num count),
           ("field", Json.str fieldName),
           ("value", val)]
        return (resp, framing)
      | none =>
        match state.getObjVal? fieldName with
        | .error message => return (errorResponse message, framing)
        | .ok val =>
          let resp := Json.mkObj
            [("ok", Json.bool true),
             ("step_count", Json.num count),
             ("field", Json.str fieldName),
             ("value", val)]
          return (resp, framing)
  | .ok "checkpoint" =>
    match session.checkpoint with
    | none =>
      return (errorResponse s!"model '{model.name}' does not support checkpoints", framing)
    | some fn =>
      match field String req "checkpoint_id" with
      | .error message => return (errorResponse message, framing)
      | .ok cid =>
        match ← fn cid with
        | .error message => return (errorResponse message, framing)
        | .ok (digest, count) =>
          let resp := Json.mkObj
            [("ok", Json.bool true),
             ("checkpoint_id", Json.str cid),
             ("state_digest", Json.str digest),
             ("step_count", Json.num count)]
          return (resp, framing)
  | .ok "restore" =>
    match session.restore with
    | none =>
      return (errorResponse s!"model '{model.name}' does not support checkpoints", framing)
    | some fn =>
      match field String req "checkpoint_id" with
      | .error message => return (errorResponse message, framing)
      | .ok cid =>
        match ← fn cid with
        | .error message => return (errorResponse message, framing)
        | .ok count =>
          let st ← session.stateJson
          let resp := Json.mkObj
            [("ok", Json.bool true),
             ("checkpoint_id", Json.str cid),
             ("step_count", Json.num count),
             ("state", st)]
          return (resp, framing)
  | .ok "drop_checkpoint" =>
    match session.dropCheckpoint with
    | none =>
      return (errorResponse s!"model '{model.name}' does not support checkpoints", framing)
    | some fn =>
      match field String req "checkpoint_id" with
      | .error message => return (errorResponse message, framing)
      | .ok cid =>
        match ← fn cid with
        | .error message => return (errorResponse message, framing)
        | .ok () =>
          let resp := Json.mkObj
            [("ok", Json.bool true),
             ("checkpoint_id", Json.str cid)]
          return (resp, framing)
  | .ok "score_choices" =>
    match session.scoreChoices with
    | none =>
      return (errorResponse s!"model '{model.name}' does not support score_choices", framing)
    | some fn =>
      match field (List Json) req "choices" with
      | .error message => return (errorResponse message, framing)
      | .ok rawChoices =>
        match rawChoices.mapM ChoiceCandidate.fromJson with
        | .error message => return (errorResponse message, framing)
        | .ok choices =>
          match ← fn choices with
          | .error message => return (errorResponse message, framing)
          | .ok scored =>
            let resp := Json.mkObj
              [("ok", Json.bool true),
               ("scores", listJson SuggestedChoice.toJson scored)]
            return (resp, framing)
  | .ok other =>
    return (errorResponse s!"unknown oracle op '{other}'", framing)

/-- Runs the interactive `crucible.formal-oracle.v1` server on `stdin`/`stdout`. -/
def serve (model : OracleModel) (initialFraming : Framing) : IO UInt32 := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let session ←
    match ← model.create (Json.mkObj []) with
    | .ok s => pure s
    | .error message =>
      IO.eprintln s!"crucible-model serve: failed to initialize {model.name}: {message}"
      return 2
  let mut framing := initialFraming
  while true do
    match ← readFrame stdin framing with
    | none => break
    | some (.error message) =>
      writeFrame stdout framing (errorResponse message)
    | some (.ok req) =>
      let (resp, nextFraming) ← handleRequest model framing session req
      -- Reply to `hello` in the pre-switch framing, then apply `nextFraming`.
      writeFrame stdout framing resp
      framing := nextFraming
  return 0

/-! ## `check-trace` streaming verifier -/

/-- Reads trace records from `stdin` and verifies every step against `model`.
Prints a JSON verdict summary on `stdout` and exits 0 iff every record matched. -/
def checkTrace (model : OracleModel) (framing : Framing) : IO UInt32 := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let session ←
    match ← model.create (Json.mkObj []) with
    | .ok s => pure s
    | .error message =>
      IO.eprintln s!"crucible-model check-trace: failed to initialize {model.name}: {message}"
      return 2
  let mut checked : Nat := 0
  let mut failures : Array Json := #[]
  while true do
    match ← readFrame stdin framing with
    | none => break
    | some (.error message) =>
      failures := failures.push <| Json.mkObj
        [("index", Json.num checked), ("error", Json.str message)]
      checked := checked + 1
    | some (.ok record) =>
      if fieldOpt String record "op" == some "reset" then
        let cfg := (record.getObjVal? "config").toOption.getD record
        match ← session.reset cfg with
        | .ok () => pure ()
        | .error message =>
          failures := failures.push <| Json.mkObj
            [("index", Json.num checked), ("error", Json.str message)]
        checked := checked + 1
      else
        let (eventJson, expectedOk, expectedReason?) :=
          match record.getObjVal? "event" with
          | .ok (.obj m) =>
            (.obj m, fieldOr Bool record "expected_ok" true, fieldOpt String record "expected_reason")
          | _ => (record, true, none)
        match ← runSessionStep session eventJson with
        | .error message =>
          failures := failures.push <| Json.mkObj
            [("index", Json.num checked), ("error", Json.str message)]
        | .ok (accepted, refusal?, extraFields) =>
          let reasonMatches :=
            match expectedReason? with
            | none => true
            | some exp => refusal? == some exp
          if accepted != expectedOk || !reasonMatches then
            let baseFields : List (String × Json) :=
              [("index", Json.num checked),
               ("expected_ok", Json.bool expectedOk),
               ("actual_ok", Json.bool accepted),
               ("expected_reason", optJson Json.str expectedReason?),
               ("actual_reason", optJson Json.str refusal?)]
            failures := failures.push <| Json.mkObj (baseFields ++ extraFields)
        checked := checked + 1
  let st ← session.stateJson
  let summary := Json.mkObj
    [("ok", Json.bool failures.isEmpty),
     ("model", Json.str model.name),
     ("framing", Json.str framing.name),
     ("checked", Json.num checked),
     ("failures", Json.arr failures),
     ("state", st)]
  stdout.putStr (summary.compress ++ "\n")
  stdout.flush
  return if failures.isEmpty then 0 else 1

end Reference.Protocol
