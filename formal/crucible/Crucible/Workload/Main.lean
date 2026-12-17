import Crucible.Core.Trace
import Crucible.Workload.Env
import Crucible.Workload.Guidance
import Crucible.Workload.OracleV2
import Crucible.Workload.Spec
import Lean.Data.Json

/-!
# Drop-in `crucible.formal-oracle.v2` runtime (`Crucible.Workload.Main`)

Provides `Crucible.Workload.serveMain`, a reusable `IO UInt32` entry point that
turns any proven `WorkloadSpec` into a standalone `crucible.formal-oracle.v2`
binary (with full backward-compatible downgrade to `crucible.formal-oracle.v1`)
supporting:

* `serve [--framing ndjson|length-prefixed|binary_v1] [MODEL]` — stateful
  interactive oracle (`hello`, `reset`, `step`, `step_batch`, `query`,
  `checkpoint`, `restore`, `drop_checkpoint`, `score_choices`) with in-band
  framing and protocol-version negotiation.
* `check-trace [--framing ndjson|length-prefixed|binary_v1] [MODEL]` — streaming
  trace verifier accepting bare `WorldObs` events, `{"op": "reset"}` records,
  and explicit expectation wrappers `{"event", "expected_ok", "expected_reason?"}`.

Whenever a step is refused, both `serve` and `check-trace` emit structured
violation diagnostics containing `machine`, `invariant`, `failed_guard`,
`reason`, `step_index`, and `causal_event_seqs` so Crucible's live debugger can
break on the exact violating instruction and highlight its causal event trail.
-/

namespace Crucible.Workload

open Lean
open Crucible.Core.Trace
open Crucible.Workload.OracleV2

/-! ## Wire protocol constants and framing -/

/-- Default wire protocol identifier advertised in `hello` (`v2`). -/
def oracleProtocolVersion : String := OracleV2.protocolVersionV2

/-- Legacy `v1` wire protocol identifier accepted for backward compatibility. -/
def oracleProtocolVersionV1 : String := OracleV2.protocolVersionV1

/-- Upper bound on a single length-prefixed frame (64 MiB). -/
def maxOracleFrameBytes : Nat := 64 * 1024 * 1024

/-- Maximum number of causal predecessor event sequence numbers retained. -/
def maxCausalHistory : Nat := 16

/-- Wire framing mode for oracle communication. -/
inductive OracleFraming where
  /-- Newline-delimited JSON objects. -/
  | ndjson
  /-- 4-byte big-endian unsigned byte length followed by UTF-8 JSON bytes. -/
  | lengthPrefixed
  deriving DecidableEq, Repr, BEq

namespace OracleFraming

/-- Canonical wire framing name. -/
def name : OracleFraming → String
  | .ndjson => "ndjson"
  | .lengthPrefixed => "length_prefixed"

/-- Wire encoding name matching Rust `OracleEncoding`. -/
def encodingName : OracleFraming → String
  | .ndjson => "ndjson"
  | .lengthPrefixed => "binary_v1"

/-- Parses a framing or encoding name (accepts snake_case and kebab-case). -/
def parse? : String → Option OracleFraming
  | "ndjson" => some .ndjson
  | "length_prefixed" => some .lengthPrefixed
  | "length-prefixed" => some .lengthPrefixed
  | "binary_v1" => some .lengthPrefixed
  | "binary-v1" => some .lengthPrefixed
  | _ => none

end OracleFraming

/-! ## JSON formatting helpers -/

private def fieldOpt (τ : Type) [FromJson τ] (j : Json) (key : String) : Option τ :=
  (j.getObjValAs? τ key).toOption

private def fieldOr (τ : Type) [FromJson τ] (j : Json) (key : String) (default : τ) : τ :=
  (fieldOpt τ j key).getD default

private def listJson {τ : Type} (render : τ → Json) (values : List τ) : Json :=
  Json.arr (values.foldl (fun acc v => acc.push (render v)) #[])

private def optJson {τ : Type} (render : τ → Json) : Option τ → Json
  | some v => render v
  | none => Json.null

private def channelReqJson (req : ChannelRequirement) : Json :=
  Json.mkObj
    [("channel", Json.str req.channel.name),
     ("min_payload_bytes", Json.num req.minPayloadCapBytes)]

/-- Encodes a structured violation diagnostic as JSON for break-on-violation
debugging. -/
def violationJson (v : Violation) (stepIndex : Nat) (causalSeqs : List Nat) : Json :=
  Json.mkObj
    [("machine", Json.str v.machine),
     ("invariant", Json.str v.invariant),
     ("failed_guard", Json.str v.failedGuard),
     ("reason", Json.str v.reason),
     ("step_index", Json.num stepIndex),
     ("causal_event_seqs", listJson (fun (n : Nat) => Json.num n) causalSeqs)]

private def violationFields (v : Violation) (stepIndex : Nat) (causalSeqs : List Nat) :
    List (String × Json) :=
  [("machine", Json.str v.machine),
   ("invariant", Json.str v.invariant),
   ("failed_guard", Json.str v.failedGuard),
   ("reason", Json.str v.reason),
   ("step_index", Json.num stepIndex),
   ("causal_event_seqs", listJson (fun (n : Nat) => Json.num n) causalSeqs),
   ("violation", violationJson v stepIndex causalSeqs)]

private def errorResponse (message : String) : Json :=
  Json.mkObj [("ok", Json.bool false), ("error", Json.str message)]

/-! ## Binary length-prefixed and NDJSON framing I/O -/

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

private def decodeU32BE (bs : ByteArray) : Nat :=
  let b0 := (bs.get! 0).toNat
  let b1 := (bs.get! 1).toNat
  let b2 := (bs.get! 2).toNat
  let b3 := (bs.get! 3).toNat
  ((b0 <<< 24) ||| (b1 <<< 16) ||| (b2 <<< 8) ||| b3)

private def encodeU32BE (n : Nat) : ByteArray :=
  ByteArray.mk
    #[(UInt8.ofNat (n >>> 24)),
      (UInt8.ofNat (n >>> 16)),
      (UInt8.ofNat (n >>> 8)),
      (UInt8.ofNat n)]

private partial def readFrame (stream : IO.FS.Stream) (framing : OracleFraming) :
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
      if len > maxOracleFrameBytes then
        return some (.error s!"frame length {len} exceeds limit {maxOracleFrameBytes}")
      match ← readExact stream len with
      | none =>
        return some (.error "unexpected EOF reading length-prefixed payload")
      | some body =>
        match String.fromUTF8? body with
        | none => return some (.error "length-prefixed frame is not valid UTF-8")
        | some text => return some (Json.parse text)

private def writeFrame (stream : IO.FS.Stream) (framing : OracleFraming) (msg : Json) :
    IO Unit := do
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

/-! ## Session state and stepping -/

/-- Outcome of stepping one raw JSON observation through a `WorkloadSpec`. -/
private inductive StepOutcome where
  | accepted (stepIndex : Nat) (guidance? : Option GuidanceSnapshot)
  | rejected (stepIndex : Nat) (violation : Violation) (causalSeqs : List Nat)

private def stepOnce {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (parseObs : Json → Except String WorldObs) (ref : IO.Ref (OracleSessionState σ))
    (eventJson : Json)
    (guidance? : Option (WorkloadGuidance σ ε) := none) : IO (Except String StepOutcome) := do
  match parseObs eventJson with
  | .error msg => return .error msg
  | .ok obs =>
    let sess ← ref.get
    let (nextSess, verdict) := sess.stepOne spec guidance? obs
    ref.set nextSess
    match verdict with
    | .accepted stepIdx snap? => return .ok (.accepted stepIdx snap?)
    | .rejected stepIdx v causal => return .ok (.rejected stepIdx v causal)

/-! ## `serve` protocol loop -/

private def queryGuidanceField {σ ε : Type} (g : WorkloadGuidance σ ε)
    (cur : SavedCheckpoint σ) (fieldName : String) : Option Json :=
  let snap := cur.lastGuidance.getD (g.snapshotWithKind cur.state "idle" cur.causalHistory)
  match fieldName with
  | "adversarial_seeds" => some (listJson AdversarialSeed.toJson g.adversarialSeeds)
  | "guidance" => some snap.toJson
  | "abstract_state_key" => some (Json.str snap.abstractStateKey)
  | "margins" => some (marginsToJson snap.margins)
  | "fork_interest" => some snap.forkInterest.toJson
  | "causally_relevant_seqs" =>
    some (listJson (fun (n : Nat) => Json.num n) snap.causallyRelevantSeqs)
  | _ => none

private def handleServeRequest {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (stateJson : σ → Json) (parseObs : Json → Except String WorldObs)
    (resetState : Json → Except String σ) (framing : OracleFraming)
    (ref : IO.Ref (OracleSessionState σ)) (req : Json)
    (guidance? : Option (WorkloadGuidance σ ε) := none) : IO (Json × OracleFraming) := do
  match req.getObjValAs? String "op" with
  | .error message => return (errorResponse message, framing)
  | .ok "hello" =>
    let requestedProto := fieldOpt String req "protocol"
    match negotiateProtocol requestedProto with
    | .error message => return (errorResponse message, framing)
    | .ok negotiatedProto =>
      let requestedFraming :=
        match fieldOpt String req "framing" with
        | some f => some f
        | none => fieldOpt String req "encoding"
      let nextFramingResult : Except String OracleFraming :=
        match requestedFraming with
        | none => .ok framing
        | some f =>
          match OracleFraming.parse? f with
          | some parsed => .ok parsed
          | none => .error s!"unsupported framing '{f}'"
      match nextFramingResult with
      | .error message => return (errorResponse message, framing)
      | .ok nextFraming =>
        let sess ← ref.get
        ref.set { sess with protocol := negotiatedProto }
        let baseFields : List (String × Json) :=
          [("ok", Json.bool true),
           ("protocol", Json.str negotiatedProto.wireName),
           ("model", Json.str spec.modelName),
           ("oracle_id", Json.str spec.oracleId),
           ("oracle_digest", Json.str spec.oracleDigest),
           ("encoding", Json.str nextFraming.encodingName),
           ("framing", Json.str nextFraming.name),
           ("required_channels", listJson channelReqJson spec.requiredChannels),
           ("optional_channels", listJson channelReqJson spec.optionalChannels),
           ("supports_guidance", Json.bool guidance?.isSome),
           ("ops", listJson Json.str negotiatedProto.advertisedOps)]
        let v2Fields : List (String × Json) :=
          match negotiatedProto with
          | .v1 => []
          | .v2 =>
            [("supports_checkpoints", Json.bool true),
             ("supports_score_choices", Json.bool true)]
        return (Json.mkObj (baseFields ++ v2Fields), nextFraming)
  | .ok "reset" =>
    let cfg := (req.getObjVal? "config").toOption.getD req
    match resetState cfg with
    | .error message => return (errorResponse message, framing)
    | .ok initState =>
      let sess ← ref.get
      ref.set (sess.reset initState)
      let resp := Json.mkObj
        [("ok", Json.bool true),
         ("step_count", Json.num 0),
         ("state", stateJson initState)]
      return (resp, framing)
  | .ok "step" =>
    match req.getObjVal? "event" with
    | .error message => return (errorResponse message, framing)
    | .ok eventJson =>
      match ← stepOnce spec parseObs ref eventJson guidance? with
      | .error message => return (errorResponse message, framing)
      | .ok (.accepted stepIdx snap?) =>
        let cur ← ref.get
        let fields :=
          [("ok", Json.bool true),
           ("step_index", Json.num stepIdx)] ++
          (match snap? with | some snap => snap.wireFields | none => []) ++
          [("state", stateJson cur.active.state)]
        return (Json.mkObj fields, framing)
      | .ok (.rejected stepIdx v causal) =>
        let cur ← ref.get
        let fields :=
          [("ok", Json.bool false)] ++
          violationFields v stepIdx causal ++
          [("state", stateJson cur.active.state)]
        return (Json.mkObj fields, framing)
  | .ok "step_batch" =>
    match req.getObjValAs? (List Json) "events" with
    | .error message => return (errorResponse message, framing)
    | .ok events =>
      let continueOnError := fieldOr Bool req "continue_on_error" false
      let mut idx : Nat := 0
      let mut applied : Nat := 0
      let mut allOk : Bool := true
      let mut results : Array Json := #[]
      let mut lastSnap? : Option GuidanceSnapshot := none
      for ev in events do
        match ← stepOnce spec parseObs ref ev guidance? with
        | .error message =>
          results := results.push <| Json.mkObj
            [("index", Json.num idx),
             ("ok", Json.bool false),
             ("error", Json.str message)]
          allOk := false
          idx := idx + 1
          unless continueOnError do
            break
        | .ok (.accepted stepIdx snap?) =>
          if snap?.isSome then
            lastSnap? := snap?
          let entryFields :=
            [("index", Json.num idx),
             ("step_index", Json.num stepIdx),
             ("ok", Json.bool true)] ++
            (match snap? with | some snap => snap.wireFields | none => [])
          results := results.push (Json.mkObj entryFields)
          applied := applied + 1
          idx := idx + 1
        | .ok (.rejected stepIdx v causal) =>
          let entryFields :=
            [("index", Json.num idx), ("ok", Json.bool false)] ++
            violationFields v stepIdx causal
          results := results.push (Json.mkObj entryFields)
          allOk := false
          idx := idx + 1
          unless continueOnError do
            break
      let cur ← ref.get
      let batchGuidanceFields : List (String × Json) :=
        if allOk then
          match lastSnap? with
          | some snap => snap.wireFields
          | none =>
            match guidance? with
            | some g =>
              (g.snapshotWithKind cur.active.state "idle" cur.active.causalHistory).wireFields
            | none => []
        else
          []
      let respFields :=
        [("ok", Json.bool allOk),
         ("applied", Json.num applied),
         ("results", Json.arr results)] ++
        batchGuidanceFields ++
        [("state", stateJson cur.active.state)]
      return (Json.mkObj respFields, framing)
  | .ok "query" =>
    let cur ← ref.get
    let st := stateJson cur.active.state
    match fieldOpt String req "field" with
    | none =>
      let resp := Json.mkObj
        [("ok", Json.bool true),
         ("step_count", Json.num cur.active.acceptedSteps),
         ("state", st)]
      return (resp, framing)
    | some fieldName =>
      let guidanceVal? :=
        match guidance? with
        | some g => queryGuidanceField g cur.active fieldName
        | none => none
      match guidanceVal? with
      | some val =>
        let resp := Json.mkObj
          [("ok", Json.bool true),
           ("step_count", Json.num cur.active.acceptedSteps),
           ("field", Json.str fieldName),
           ("value", val)]
        return (resp, framing)
      | none =>
        match st.getObjVal? fieldName with
        | .error message => return (errorResponse message, framing)
        | .ok val =>
          let resp := Json.mkObj
            [("ok", Json.bool true),
             ("step_count", Json.num cur.active.acceptedSteps),
             ("field", Json.str fieldName),
             ("value", val)]
          return (resp, framing)
  | .ok "checkpoint" =>
    match req.getObjValAs? String "checkpoint_id" with
    | .error message => return (errorResponse message, framing)
    | .ok cid =>
      let sess ← ref.get
      match sess.checkpoint cid with
      | .error err => return (errorResponse err.message, framing)
      | .ok nextSess =>
        ref.set nextSess
        let digest := stateDigestHex (stateJson nextSess.active.state)
        let resp := Json.mkObj
          [("ok", Json.bool true),
           ("checkpoint_id", Json.str cid),
           ("state_digest", Json.str digest),
           ("step_count", Json.num nextSess.active.acceptedSteps)]
        return (resp, framing)
  | .ok "restore" =>
    match req.getObjValAs? String "checkpoint_id" with
    | .error message => return (errorResponse message, framing)
    | .ok cid =>
      let sess ← ref.get
      match sess.restore cid with
      | .error err => return (errorResponse err.message, framing)
      | .ok nextSess =>
        ref.set nextSess
        let resp := Json.mkObj
          [("ok", Json.bool true),
           ("checkpoint_id", Json.str cid),
           ("step_count", Json.num nextSess.active.acceptedSteps),
           ("state", stateJson nextSess.active.state)]
        return (resp, framing)
  | .ok "drop_checkpoint" =>
    match req.getObjValAs? String "checkpoint_id" with
    | .error message => return (errorResponse message, framing)
    | .ok cid =>
      let sess ← ref.get
      match sess.dropCheckpoint cid with
      | .error err => return (errorResponse err.message, framing)
      | .ok nextSess =>
        ref.set nextSess
        let resp := Json.mkObj
          [("ok", Json.bool true),
           ("checkpoint_id", Json.str cid)]
        return (resp, framing)
  | .ok "score_choices" =>
    match req.getObjValAs? (List Json) "choices" with
    | .error message => return (errorResponse message, framing)
    | .ok rawChoices =>
      match rawChoices.mapM ChoiceCandidate.fromJson with
      | .error message => return (errorResponse message, framing)
      | .ok choices =>
        let sess ← ref.get
        let (_, scored) := sess.scoreChoices guidance? choices
        let resp := Json.mkObj
          [("ok", Json.bool true),
           ("scores", listJson SuggestedChoice.toJson scored)]
        return (resp, framing)
  | .ok other =>
    return (errorResponse s!"unknown oracle op '{other}'", framing)

/-- Runs the interactive `crucible.formal-oracle.v2` server (with `v1`
backward-compatible negotiation) on `stdin`/`stdout`. -/
def runServe {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ) (stateJson : σ → Json)
    (parseObs : Json → Except String WorldObs) (resetState : Json → Except String σ)
    (initialFraming : OracleFraming)
    (guidance? : Option (WorkloadGuidance σ ε) := none) : IO UInt32 := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let ref ← IO.mkRef (OracleSessionState.init spec.init)
  let mut framing := initialFraming
  while true do
    match ← readFrame stdin framing with
    | none => break
    | some (.error message) =>
      writeFrame stdout framing (errorResponse message)
    | some (.ok req) =>
      let (resp, nextFraming) ←
        handleServeRequest spec stateJson parseObs resetState framing ref req guidance?
      writeFrame stdout framing resp
      framing := nextFraming
  return 0

/-! ## `check-trace` streaming verifier -/

/-- Streams trace records from `stdin` and verifies every step against `spec`.
Prints a JSON verdict summary on `stdout` and exits 0 iff every record matched. -/
def runCheckTrace {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ) (stateJson : σ → Json)
    (parseObs : Json → Except String WorldObs) (resetState : Json → Except String σ)
    (framing : OracleFraming)
    (guidance? : Option (WorkloadGuidance σ ε) := none) : IO UInt32 := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let ref ← IO.mkRef (OracleSessionState.init spec.init)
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
        match resetState cfg with
        | .ok initState =>
          let sess ← ref.get
          ref.set (sess.reset initState)
        | .error message =>
          failures := failures.push <| Json.mkObj
            [("index", Json.num checked), ("error", Json.str message)]
        checked := checked + 1
      else
        let (eventJson, expectedOk, expectedReason?) :=
          match record.getObjVal? "event" with
          | .ok (Json.obj m) =>
            (Json.obj m, fieldOr Bool record "expected_ok" true,
              fieldOpt String record "expected_reason")
          | _ => (record, true, none)
        match ← stepOnce spec parseObs ref eventJson guidance? with
        | .error message =>
          failures := failures.push <| Json.mkObj
            [("index", Json.num checked), ("error", Json.str message)]
        | .ok (.accepted stepIdx _) =>
          let reasonMatches := expectedReason?.isNone
          if !expectedOk || !reasonMatches then
            failures := failures.push <| Json.mkObj
              [("index", Json.num checked),
               ("step_index", Json.num stepIdx),
               ("expected_ok", Json.bool expectedOk),
               ("actual_ok", Json.bool true),
               ("expected_reason", optJson Json.str expectedReason?),
               ("actual_reason", Json.null)]
        | .ok (.rejected stepIdx v causal) =>
          let reasonMatches :=
            match expectedReason? with
            | none => true
            | some exp => exp == v.reason
          if expectedOk || !reasonMatches then
            let baseFields : List (String × Json) :=
              [("index", Json.num checked),
               ("expected_ok", Json.bool expectedOk),
               ("actual_ok", Json.bool false),
               ("expected_reason", optJson Json.str expectedReason?),
               ("actual_reason", Json.str v.reason)]
            failures := failures.push <| Json.mkObj (baseFields ++ violationFields v stepIdx causal)
        checked := checked + 1
  let cur ← ref.get
  let summary := Json.mkObj
    [("ok", Json.bool failures.isEmpty),
     ("model", Json.str spec.modelName),
     ("oracle_id", Json.str spec.oracleId),
     ("framing", Json.str framing.name),
     ("checked", Json.num checked),
     ("failures", Json.arr failures),
     ("state", stateJson cur.active.state)]
  stdout.putStr (summary.compress ++ "\n")
  stdout.flush
  return if failures.isEmpty then 0 else 1

/-! ## Drop-in CLI entry point -/

/-- Drop-in `main` entry point for any user workload oracle built with
`Crucible.Workload`. Implements the full `crucible.formal-oracle.v1` CLI
(`serve` and `check-trace` over both NDJSON and `length-prefixed`/`binary_v1`
framing), plus Lean-guided exploration when `guidance?` is supplied. -/
def serveMain {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ) (stateJson : σ → Json)
    (args : List String)
    (parseObs : Json → Except String WorldObs := WorldObs.fromJson)
    (resetState : Json → Except String σ := fun _ => .ok spec.init)
    (guidance? : Option (WorkloadGuidance σ ε) := none) : IO UInt32 := do
  let helpText :=
    s!"usage: {spec.modelName}-oracle check-trace [--framing ndjson|length-prefixed|binary_v1] [{spec.modelName}]\n" ++
    s!"       {spec.modelName}-oracle serve [--framing ndjson|length-prefixed|binary_v1] [{spec.modelName}]\n" ++
    s!"oracle_id: {spec.oracleId}\noracle_digest: {spec.oracleDigest}"
  let usage : IO UInt32 := do
    IO.eprintln helpText
    return 2
  match args with
  | ["--help"] | ["-h"] | ["help"] =>
    IO.println helpText
    return 0
  | ["serve"] =>
    runServe spec stateJson parseObs resetState .ndjson guidance?
  | ["serve", modelArg] =>
    if modelArg == spec.modelName then
      runServe spec stateJson parseObs resetState .ndjson guidance?
    else
      usage
  | ["serve", "--framing", framingName] =>
    match OracleFraming.parse? framingName with
    | some f => runServe spec stateJson parseObs resetState f guidance?
    | none => usage
  | ["serve", "--framing", framingName, modelArg] =>
    match OracleFraming.parse? framingName with
    | some f =>
      if modelArg == spec.modelName then
        runServe spec stateJson parseObs resetState f guidance?
      else
        usage
    | none => usage
  | ["check-trace"] =>
    runCheckTrace spec stateJson parseObs resetState .ndjson guidance?
  | ["check-trace", modelArg] =>
    if modelArg == spec.modelName then
      runCheckTrace spec stateJson parseObs resetState .ndjson guidance?
    else
      usage
  | ["check-trace", "--framing", framingName] =>
    match OracleFraming.parse? framingName with
    | some f => runCheckTrace spec stateJson parseObs resetState f guidance?
    | none => usage
  | ["check-trace", "--framing", framingName, modelArg] =>
    match OracleFraming.parse? framingName with
    | some f =>
      if modelArg == spec.modelName then
        runCheckTrace spec stateJson parseObs resetState f guidance?
      else
        usage
    | none => usage
  | _ => usage

end Crucible.Workload
