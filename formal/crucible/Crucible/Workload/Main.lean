import Crucible.Core.Trace
import Crucible.Workload.Env
import Crucible.Workload.Guidance
import Crucible.Workload.Spec
import Lean.Data.Json

/-!
# Drop-in `crucible.formal-oracle.v1` runtime (`Crucible.Workload.Main`)

Provides `Crucible.Workload.serveMain`, a reusable `IO UInt32` entry point that
turns any proven `WorkloadSpec` into a standalone `crucible.formal-oracle.v1`
binary supporting:

* `serve [--framing ndjson|length-prefixed|binary_v1] [MODEL]` — stateful
  interactive oracle (`hello`, `reset`, `step`, `step_batch`, `query`) with
  in-band framing negotiation.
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

/-! ## Wire protocol constants and framing -/

/-- Wire protocol identifier negotiated in `hello`. -/
def oracleProtocolVersion : String := "crucible.formal-oracle.v1"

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

private def pushCausal (history : List Nat) (seq : Nat) : List Nat :=
  let next := history ++ [seq]
  if next.length > maxCausalHistory then
    next.drop (next.length - maxCausalHistory)
  else
    next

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

private structure SessionState (σ : Type) where
  state : σ
  acceptedSteps : Nat := 0
  inputSeq : Nat := 0
  causalHistory : List Nat := []
  lastGuidance : Option GuidanceSnapshot := none

/-- Outcome of stepping one raw JSON observation through a `WorkloadSpec`. -/
private inductive StepOutcome where
  | accepted (stepIndex : Nat) (guidance? : Option GuidanceSnapshot)
  | rejected (stepIndex : Nat) (violation : Violation) (causalSeqs : List Nat)

private def stepOnce {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (parseObs : Json → Except String WorldObs) (ref : IO.Ref (SessionState σ))
    (eventJson : Json)
    (guidance? : Option (WorkloadGuidance σ ε) := none) : IO (Except String StepOutcome) := do
  match parseObs eventJson with
  | .error msg => return .error msg
  | .ok obs =>
    let cur ← ref.get
    let seq := cur.inputSeq
    let projected := spec.project obs
    match spec.stepObs cur.state obs with
    | .ok nextState =>
      let isCausal :=
        match guidance? with
        | some g => projected.any (g.causallyRelevant cur.state)
        | none => !projected.isEmpty
      let nextCausal :=
        if isCausal then pushCausal cur.causalHistory seq else cur.causalHistory
      let nextSnap? : Option GuidanceSnapshot :=
        guidance?.map fun g =>
          let transKind :=
            match projected.getLast? with
            | some act => g.transitionKind act
            | none => obs.kindName
          g.snapshotWithKind nextState transKind nextCausal
      ref.set
        { state := nextState
          acceptedSteps := cur.acceptedSteps + 1
          inputSeq := seq + 1
          causalHistory := nextCausal
          lastGuidance := nextSnap? }
      return .ok (.accepted cur.acceptedSteps nextSnap?)
    | .error refusal =>
      let v := spec.describeRefusal refusal
      let causal := cur.causalHistory ++ [seq]
      ref.set { cur with inputSeq := seq + 1 }
      return .ok (.rejected cur.acceptedSteps v causal)

/-! ## `serve` protocol loop -/

private def queryGuidanceField {σ ε : Type} (g : WorkloadGuidance σ ε)
    (cur : SessionState σ) (fieldName : String) : Option Json :=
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
    (ref : IO.Ref (SessionState σ)) (req : Json)
    (guidance? : Option (WorkloadGuidance σ ε) := none) : IO (Json × OracleFraming) := do
  match req.getObjValAs? String "op" with
  | .error message => return (errorResponse message, framing)
  | .ok "hello" =>
    let requestedProto := fieldOr String req "protocol" oracleProtocolVersion
    if requestedProto != oracleProtocolVersion then
      return (errorResponse
        s!"unsupported protocol '{requestedProto}', expected '{oracleProtocolVersion}'", framing)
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
      let resp := Json.mkObj
        [("ok", Json.bool true),
         ("protocol", Json.str oracleProtocolVersion),
         ("model", Json.str spec.modelName),
         ("oracle_id", Json.str spec.oracleId),
         ("oracle_digest", Json.str spec.oracleDigest),
         ("encoding", Json.str nextFraming.encodingName),
         ("framing", Json.str nextFraming.name),
         ("required_channels", listJson channelReqJson spec.requiredChannels),
         ("optional_channels", listJson channelReqJson spec.optionalChannels),
         ("supports_guidance", Json.bool guidance?.isSome),
         ("ops", listJson Json.str ["hello", "reset", "step", "step_batch", "query"])]
      return (resp, nextFraming)
  | .ok "reset" =>
    let cfg := (req.getObjVal? "config").toOption.getD req
    match resetState cfg with
    | .error message => return (errorResponse message, framing)
    | .ok initState =>
      ref.set
        { state := initState
          acceptedSteps := 0
          inputSeq := 0
          causalHistory := []
          lastGuidance := none }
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
          [("state", stateJson cur.state)]
        return (Json.mkObj fields, framing)
      | .ok (.rejected stepIdx v causal) =>
        let cur ← ref.get
        let fields :=
          [("ok", Json.bool false)] ++
          violationFields v stepIdx causal ++
          [("state", stateJson cur.state)]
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
            | some g => (g.snapshotWithKind cur.state "idle" cur.causalHistory).wireFields
            | none => []
        else
          []
      let respFields :=
        [("ok", Json.bool allOk),
         ("applied", Json.num applied),
         ("results", Json.arr results)] ++
        batchGuidanceFields ++
        [("state", stateJson cur.state)]
      return (Json.mkObj respFields, framing)
  | .ok "query" =>
    let cur ← ref.get
    let st := stateJson cur.state
    match fieldOpt String req "field" with
    | none =>
      let resp := Json.mkObj
        [("ok", Json.bool true),
         ("step_count", Json.num cur.acceptedSteps),
         ("state", st)]
      return (resp, framing)
    | some fieldName =>
      let guidanceVal? :=
        match guidance? with
        | some g => queryGuidanceField g cur fieldName
        | none => none
      match guidanceVal? with
      | some val =>
        let resp := Json.mkObj
          [("ok", Json.bool true),
           ("step_count", Json.num cur.acceptedSteps),
           ("field", Json.str fieldName),
           ("value", val)]
        return (resp, framing)
      | none =>
        match st.getObjVal? fieldName with
        | .error message => return (errorResponse message, framing)
        | .ok val =>
          let resp := Json.mkObj
            [("ok", Json.bool true),
             ("step_count", Json.num cur.acceptedSteps),
             ("field", Json.str fieldName),
             ("value", val)]
          return (resp, framing)
  | .ok other =>
    return (errorResponse s!"unknown oracle op '{other}'", framing)

/-- Runs the interactive `crucible.formal-oracle.v1` server on `stdin`/`stdout`. -/
def runServe {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ) (stateJson : σ → Json)
    (parseObs : Json → Except String WorldObs) (resetState : Json → Except String σ)
    (initialFraming : OracleFraming)
    (guidance? : Option (WorkloadGuidance σ ε) := none) : IO UInt32 := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let ref ← IO.mkRef ({ state := spec.init } : SessionState σ)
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
  let ref ← IO.mkRef ({ state := spec.init } : SessionState σ)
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
          ref.set
            { state := initState
              acceptedSteps := 0
              inputSeq := 0
              causalHistory := []
              lastGuidance := none }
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
     ("state", stateJson cur.state)]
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
