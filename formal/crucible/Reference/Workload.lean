import Crucible.Workload
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command and oracle backend for `Crucible.Workload`

Provides:

* Vector command `"workload"` exercising:
  * `"spatial_pacing"` — replays `WorldObs` traces through
    `Crucible.Workload.SpatialPacing.machineWith` (both strict rules and
    weakened `allowBdpOvershoot`).
  * `"durable_log"` — replays storage operations through
    `Crucible.Workload.Storage.machineWith` (both strict crash-consistency and
    weakened `dropDurableOnCrash`).
  * `"world_obs_roundtrip"` — verifies canonical JSON round-trip and owning
    `TraceChannel` mapping for every `WorldObs` variant.
* Stateful `OracleModel` (`"spatial-pacing"`) for `crucible-model serve` and
  `crucible-model check-trace`, emitting structured break-on-violation metadata
  (`machine`, `invariant`, `failed_guard`, `reason`, `step_index`,
  `causal_event_seqs`, `violation`).
-/

open Lean
open Crucible.Workload
open Crucible.Workload.SpatialPacing
open Crucible.Workload.Storage

namespace Reference.Workload

/-! ## Storage vector helpers -/

private def parseStorageEvent (j : Json) : Except String Storage.Event := do
  let op ← field String j "op"
  match op with
  | "write" =>
    let lba ← field Nat j "lba"
    let lenBytes ← field Nat j "len_bytes"
    return .write lba lenBytes
  | "fsync" => return .fsync
  | "discard" =>
    let lba ← field Nat j "lba"
    return .discard lba
  | "power_loss" => return .powerLoss
  | "recover" => return .recover
  | other => .error s!"unknown storage event op '{other}'"

private def writeEntryJson (w : Storage.WriteEntry) : Json :=
  Json.mkObj
    [("lba", Json.num w.lba),
     ("len_bytes", Json.num w.lenBytes),
     ("epoch", Json.num w.epoch)]

private def storageStateJson (s : Storage.DurableLog) : Json :=
  Json.mkObj
    [("crashed", Json.bool s.crashed),
     ("current_epoch", Json.num s.currentEpoch),
     ("durable_count", Json.num s.durableWrites.length),
     ("pending_count", Json.num s.pendingWrites.length),
     ("durable_writes", listJson writeEntryJson s.durableWrites),
     ("pending_writes", listJson writeEntryJson s.pendingWrites)]

private def storageVerdictJson : Option Storage.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str r.tag)]

/-! ## Spatial-pacing vector helpers -/

private def parseSpatialRules (j : Json) : SpatialPacing.Rules :=
  { enforceBdpCeiling := fieldOr Bool j "enforce_bdp_ceiling" true
    enforceStrictPriority := fieldOr Bool j "enforce_strict_priority" true
    enforceTokenBucket := fieldOr Bool j "enforce_token_bucket" true
    enforceHandoverContinuity := fieldOr Bool j "enforce_handover_continuity" true }

private def spatialVerdictJson : Option SpatialPacing.Refusal → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some r =>
    let v := SpatialPacing.describeRefusal r
    Json.mkObj
      [("accepted", Json.bool false),
       ("machine", Json.str v.machine),
       ("invariant", Json.str v.invariant),
       ("failed_guard", Json.str v.failedGuard),
       ("reason", Json.str v.reason)]

/-! ## `"workload"` vector command -/

/-- Dispatches one `"workload"` vector case (`spatial_pacing`, `durable_log`,
or `world_obs_roundtrip`). -/
def run (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "spatial_pacing"
  match mode with
  | "spatial_pacing" =>
    let rules := parseSpatialRules input
    let initState ← SpatialPacing.initFromJson input
    let obsList ← (items input "events").mapM WorldObs.fromJson
    let actions := obsList.flatMap SpatialPacing.project
    let m := SpatialPacing.machineWith rules
    let (verdicts, finalState) := m.replay initState actions
    let invHolds :=
      decide (finalState.bucket.tokens ≤ finalState.bucket.capacity) &&
      decide (finalState.queue.depth ≤ finalState.queue.maxDepth) &&
      decide (finalState.window.inFlightBytes ≤ finalState.window.bdpBytes) &&
      decide finalState.handover.deliveredSeqs.Nodup
    return Json.mkObj
      [("mode", Json.str "spatial_pacing"),
       ("steps", listJson spatialVerdictJson verdicts),
       ("invariant_holds", Json.bool invHolds),
       ("state", SpatialPacing.stateJson finalState)]
  | "durable_log" =>
    let preserveDurable := fieldOr Bool input "preserve_durable_on_crash" true
    let rules : Storage.Rules := { preserveDurableOnCrash := preserveDurable }
    let events ← (items input "steps").mapM parseStorageEvent
    let m := Storage.machineWith rules
    let (verdicts, finalState) := m.replay Storage.DurableLog.init events
    return Json.mkObj
      [("mode", Json.str "durable_log"),
       ("steps", listJson storageVerdictJson verdicts),
       ("state", storageStateJson finalState)]
  | "world_obs_roundtrip" =>
    let obsList ← (items input "events").mapM WorldObs.fromJson
    let encoded := obsList.map fun obs =>
      Json.mkObj
        [("kind", Json.str obs.kindName),
         ("channel", Json.str obs.channel.name),
         ("virtual_time_ticks", Json.num obs.virtualTimeTicks),
         ("json", obs.toJson)]
    return Json.mkObj
      [("mode", Json.str "world_obs_roundtrip"),
       ("count", Json.num obsList.length),
       ("items", listJson id encoded)]
  | other => .error s!"unknown workload vector mode '{other}'"

/-- Vector commands exported by `Reference.Workload`. -/
def commands : List Reference.Command :=
  [("workload", run)]

/-! ## Stateful `OracleModel` (`"spatial-pacing"`) for `crucible-model` -/

private def pushCausal (history : List Nat) (seq : Nat) : List Nat :=
  let next := history ++ [seq]
  if next.length > Crucible.Workload.maxCausalHistory then
    next.drop (next.length - Crucible.Workload.maxCausalHistory)
  else
    next

/-- Stateful `"spatial-pacing"` oracle exposed by `crucible-model serve` and
`crucible-model check-trace`. -/
def oracleModel : Reference.Protocol.OracleModel where
  name := SpatialPacing.spec.modelName
  oracleId := SpatialPacing.spec.oracleId
  oracleDigest := SpatialPacing.spec.oracleDigest
  requiredChannels := SpatialPacing.spec.requiredChannels
  optionalChannels := SpatialPacing.spec.optionalChannels
  supportsGuidance := false
  create := fun cfg => do
    match SpatialPacing.initFromJson cfg with
    | .error msg => return .error msg
    | .ok initState =>
      let ref ← IO.mkRef (initState, (0 : Nat), (0 : Nat), ([] : List Nat))
      let stepDetailed := fun (evJson : Json) => do
        match WorldObs.fromJson evJson with
        | .error msg => return .error msg
        | .ok obs =>
          let (st, acceptedSteps, inputSeq, causalHistory) ← ref.get
          let projected := SpatialPacing.spec.project obs
          match SpatialPacing.spec.stepObs st obs with
          | .ok nextSt =>
            let nextCausal :=
              if projected.isEmpty then causalHistory else pushCausal causalHistory inputSeq
            ref.set (nextSt, acceptedSteps + 1, inputSeq + 1, nextCausal)
            return .ok (true, none, [])
          | .error refusal =>
            let v := SpatialPacing.spec.describeRefusal refusal
            let causal := causalHistory ++ [inputSeq]
            ref.set (st, acceptedSteps, inputSeq + 1, causalHistory)
            let extra : List (String × Json) :=
              [("machine", Json.str v.machine),
               ("invariant", Json.str v.invariant),
               ("failed_guard", Json.str v.failedGuard),
               ("causal_event_seqs", listJson (fun (n : Nat) => Json.num n) causal),
               ("violation", Crucible.Workload.violationJson v acceptedSteps causal)]
            return .ok (false, some v.reason, extra)
      return .ok
        { stepCount := do
            let (_, count, _, _) ← ref.get
            return count
          reset := fun rcfg => do
            match SpatialPacing.initFromJson rcfg with
            | .error msg => return .error msg
            | .ok nextInit =>
              ref.set (nextInit, 0, 0, [])
              return .ok ()
          step := fun evJson => do
            match ← stepDetailed evJson with
            | .error msg => return .error msg
            | .ok (acc, reason?, _) => return .ok (acc, reason?)
          stepWithMeta := some stepDetailed
          stateJson := do
            let (st, _, _, _) ← ref.get
            return SpatialPacing.stateJson st }

end Reference.Workload
