import Crucible.Crypto.Blake3
import Crucible.Engine.ClosedWorld
import Crucible.Engine.StateRootV0
import Reference.Accelerator
import Reference.GuestTape
import Reference.Json
import Reference.Run

/-!
# Reference command `"state-root-diff-run"` and CLI `crucible-model diff-run`

Exposes:

1. Vector command `"state-root-diff-run"` dispatching on `"mode"`:
   * `"state_root_v0"` — computes the exact 10-part BLAKE3 `StateRootV0`
     matching `crates/crucible/crucible-daemon/src/vm_lifecycle/run_state.rs`
     byte-for-byte.
   * `"diff_run"` — evaluates a closed-world `crucible.guest-tape.v1`
     `GuestTape` through `WorldReducer` and verified `Bisection.bisect`.
2. Direct CLI subcommand:
   `crucible-model diff-run [--verify-every-quantum | --verify-checkpoints | --bisect] [--resolution | --formal-resolution <event | fault-boundary>] <TAPE_FILE | ->`
   reading a `crucible.guest-tape.v1` or `crucible.closed-world-tape.v1` JSON
   tape from `<TAPE_FILE>` or `stdin` (`-`), printing a structured JSON verdict,
   and exiting `0` on zero-byte divergence or `1` on any unknown event/op,
   submachine guard refusal, or 1-byte mismatch.
-/

open Lean
open Crucible.Crypto.Blake3 (bytesToHex)
open Crucible.Engine.ClosedWorld
  (ClosedWorldResolution CLOSED_WORLD_TAPE_SCHEMA diffClosedWorld)
open Crucible.Engine.StateRootV0

namespace Reference.DiffRun

/-- Re-exported `crucible.guest-tape.v1` JSON parser for downstream reference modules. -/
def parseGuestTape (j : Json) : Except String GuestTape :=
  Reference.GuestTape.parseGuestTape j

/-- Re-exported `DiffRunMode` parser for downstream reference modules. -/
def parseDiffRunMode (s : String) : Except String DiffRunMode :=
  Reference.GuestTape.parseDiffRunMode s

/-! ## Vector command `"state-root-diff-run"` -/

private def runStateRootDiffRun (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "state_root_v0" =>
    let inp ← Reference.GuestTape.parseStateRootV0Inputs input
    let pre := stateRootV0Preimage inp
    let digest := computeStateRootV0 inp
    let includePreimage := flag input "include_preimage_hex"
    let base : List (String × Json) := [
      ("domain_len", toJson STATE_ROOT_V0_DOMAIN.size),
      ("preimage_len", toJson pre.size),
      ("state_root_v0_hex", toJson digest.toHex)
    ]
    .ok (Json.mkObj (if includePreimage then base ++ [("preimage_hex", toJson (bytesToHex pre))] else base))
  | "diff_run" =>
    let tapeJson := (Reference.GuestTape.fieldOptObj input "tape").getD input
    let diffMode ← Reference.GuestTape.parseDiffRunMode (fieldOr String input "diff_mode" "verify_checkpoints")
    let tape ← Reference.GuestTape.parseGuestTape tapeJson
    .ok (Reference.GuestTape.renderDiffRunOutcome diffMode (diffRun tape diffMode))
  | _ => .error s!"unknown state-root-diff-run mode '{mode}'"

/-- Vector commands contributed by `Reference.DiffRun`. -/
def commands : List Command :=
  [("state-root-diff-run", runStateRootDiffRun)]

/-! ## Direct CLI `crucible-model diff-run` -/

private partial def readAllStdin : IO String := do
  let stdin ← IO.getStdin
  let rec loop (acc : ByteArray) : IO ByteArray := do
    let chunk ← stdin.read 65536
    if chunk.size == 0 then
      return acc
    loop (acc ++ chunk)
  let bytes ← loop ByteArray.empty
  match String.fromUTF8? bytes with
  | some s => return s
  | none => throw <| IO.userError "stdin is not valid UTF-8"

private def parseCliArgs :
    List String → DiffRunMode → Option ClosedWorldResolution → Option String →
    Except String (DiffRunMode × Option ClosedWorldResolution × String)
  | [], _, _, none => .error "missing <TAPE_FILE | ->"
  | [], mode, res?, some path => .ok (mode, res?, path)
  | "--verify-every-quantum" :: rest, _, res?, path =>
    parseCliArgs rest .verifyEveryQuantum res? path
  | "--verify-checkpoints" :: rest, _, res?, path =>
    parseCliArgs rest .verifyCheckpoints res? path
  | "--bisect" :: rest, _, res?, path =>
    parseCliArgs rest .bisect res? path
  | "--resolution" :: val :: rest, mode, _, path => do
    let res ← Reference.Accelerator.parseClosedWorldResolution val
    parseCliArgs rest mode (some res) path
  | ["--resolution"], _, _, _ =>
    .error "missing value for '--resolution' (expected 'event' or 'fault-boundary')"
  | "--formal-resolution" :: val :: rest, mode, _, path => do
    let res ← Reference.Accelerator.parseClosedWorldResolution val
    parseCliArgs rest mode (some res) path
  | ["--formal-resolution"], _, _, _ =>
    .error "missing value for '--formal-resolution' (expected 'event' or 'fault-boundary')"
  | arg :: rest, mode, res?, path =>
    if arg.startsWith "--resolution=" then do
      let val := (arg.drop 13).toString
      let res ← Reference.Accelerator.parseClosedWorldResolution val
      parseCliArgs rest mode (some res) path
    else if arg.startsWith "--formal-resolution=" then do
      let val := (arg.drop 20).toString
      let res ← Reference.Accelerator.parseClosedWorldResolution val
      parseCliArgs rest mode (some res) path
    else if arg.startsWith "--" then
      .error s!"unknown diff-run flag '{arg}'"
    else
      match path with
      | none => parseCliArgs rest mode res? (some arg)
      | some _ => .error s!"unexpected extra argument '{arg}'"

/-- Entry point for `crucible-model diff-run [--verify-every-quantum | --verify-checkpoints | --bisect] [--resolution | --formal-resolution <event | fault-boundary>] <TAPE_FILE | ->`.
Exits `0` on zero-byte divergence, `1` on any unknown event/op, submachine refusal,
or 1-byte mismatch, and `2` on CLI usage errors. -/
def runDiffRunCli (args : List String) : IO UInt32 := do
  match parseCliArgs args .verifyCheckpoints none none with
  | .error msg =>
    IO.eprintln s!"usage: crucible-model diff-run [--verify-every-quantum | --verify-checkpoints | --bisect] [--resolution | --formal-resolution <event | fault-boundary>] <TAPE_FILE | ->\nerror: {msg}"
    return 2
  | .ok (mode, resOverride?, path) =>
    let text ←
      if path == "-" then
        readAllStdin
      else
        IO.FS.readFile path
    match Json.parse text with
    | .error errMsg =>
      let div : DivergenceReport :=
        { quantumIndex := 0
          subsystem := "tape_json"
          field := "input"
          expected := "valid crucible.guest-tape.v1 or crucible.closed-world-tape.v1 JSON"
          actual := errMsg
          bisected := false
          lastMatchingQuantum := none }
      match resOverride? with
      | some res =>
        IO.println (Layout.render
          (Reference.Accelerator.renderClosedWorldOutcome CLOSED_WORLD_TAPE_SCHEMA res mode (.diverged div 0)))
      | none =>
        IO.println (Layout.render (Reference.GuestTape.renderDiffRunOutcome mode (.diverged div 0)))
      return 1
    | .ok j =>
      let rawSchema := fieldOr String j "schema" ""
      let useClosedWorld :=
        resOverride? == some .faultBoundary || rawSchema == CLOSED_WORLD_TAPE_SCHEMA
      if useClosedWorld then
        match Reference.Accelerator.parseClosedWorldTape j resOverride? with
        | .error errMsg =>
          let res := resOverride?.getD .faultBoundary
          let div : DivergenceReport :=
            { quantumIndex := 0
              subsystem := "tape_json"
              field := "input"
              expected := "valid crucible.closed-world-tape.v1 JSON"
              actual := errMsg
              bisected := false
              lastMatchingQuantum := none }
          IO.println (Layout.render
            (Reference.Accelerator.renderClosedWorldOutcome CLOSED_WORLD_TAPE_SCHEMA res mode (.diverged div 0)))
          return 1
        | .ok tape =>
          let outcome := diffClosedWorld tape mode
          IO.println (Layout.render
            (Reference.Accelerator.renderClosedWorldOutcome tape.schema tape.resolution mode outcome))
          match outcome with
          | .ok _ _ _ _ => return 0
          | .diverged _ _ => return 1
      else
        match Reference.GuestTape.parseGuestTape j with
        | .error errMsg =>
          let div : DivergenceReport :=
            { quantumIndex := 0
              subsystem := "tape_json"
              field := "input"
              expected := "valid crucible.guest-tape.v1 JSON"
              actual := errMsg
              bisected := false
              lastMatchingQuantum := none }
          IO.println (Layout.render (Reference.GuestTape.renderDiffRunOutcome mode (.diverged div 0)))
          return 1
        | .ok tape =>
          let outcome := diffRun tape mode
          IO.println (Layout.render (Reference.GuestTape.renderDiffRunOutcome mode outcome))
          match outcome with
          | .ok _ _ _ _ => return 0
          | .diverged _ _ => return 1

end Reference.DiffRun
