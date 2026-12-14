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
* Vector command `"guidance"` exercising:
  * `"dedup"` — compares `AbstractDedupMode.soft` vs `AbstractDedupMode.hard`
    via `decideDedup` and `exploreTrace` on concrete states sharing abstract keys.
  * `"spatial_pacing_guidance"` — replays `WorldObs` events through
    `SpatialPacing.spec` and `SpatialPacing.guidance`, emitting per-step
    `GuidanceSnapshot`s, causal flags, and non-negative margin checks.
  * `"causal_filter"` — runs `WorkloadGuidance.filterCausal` on projected
    `SpatialPacing.Action` lists including benign guest markers.
  * `"adversarial_seeds"` — serializes and replays `SpatialPacing.adversarialSeeds`,
    verifying every seed reaches a recommended fork anchor cleanly.
* Stateful `OracleModel` (`"spatial-pacing"`) for `crucible-model serve` and
  `crucible-model check-trace`, advertising `supports_guidance: true`, emitting
  `guidance` fields on accepted `step`/`step_batch`, supporting `query` for
  `"adversarial_seeds"` and `"guidance"`, and emitting structured break-on-violation
  metadata on refusal.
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

/-! ## `"guidance"` vector command -/

private def parseConcreteCandidate (j : Json) : Except String (Nat × String) := do
  let cid ← field Nat j "concrete_id"
  let key ← field String j "abstract_key"
  return (cid, key)

private def pushCausal (history : List Nat) (seq : Nat) : List Nat :=
  let next := history ++ [seq]
  if next.length > Crucible.Workload.maxCausalHistory then
    next.drop (next.length - Crucible.Workload.maxCausalHistory)
  else
    next

private def dedupTraceSteps (mode : AbstractDedupMode) (candidates : List (Nat × String)) :
    List Json :=
  let rec go (seen : List String) (acc : Array Json) : List (Nat × String) → List Json
    | [] => acc.toList
    | (cid, key) :: rest =>
      let dec := decideDedup mode seen key
      let nextSeen :=
        match dec with
        | .prune => seen
        | .explore | .deprioritize _ => key :: seen
      let entry := Json.mkObj
        [("concrete_id", Json.num cid),
         ("abstract_key", Json.str key),
         ("outcome", dec.toJson)]
      go nextSeen (acc.push entry) rest
  go [] #[] candidates

private def isSublistBool {α : Type} [BEq α] : List α → List α → Bool
  | [], _ => true
  | _ :: _, [] => false
  | x :: xs, y :: ys =>
    if x == y then isSublistBool xs ys else isSublistBool (x :: xs) ys

private def replayGuidanceTrace (initState : SpatialPacing.State) (obsList : List WorldObs) :
    List Json × SpatialPacing.State × List Nat × Option GuidanceSnapshot :=
  let rec go (st : SpatialPacing.State) (inputSeq : Nat) (causal : List Nat)
      (lastSnap : Option GuidanceSnapshot) (acc : Array Json) :
      List WorldObs → List Json × SpatialPacing.State × List Nat × Option GuidanceSnapshot
    | [] => (acc.toList, st, causal, lastSnap)
    | obs :: rest =>
      let projected := SpatialPacing.spec.project obs
      match SpatialPacing.spec.stepObs st obs with
      | .ok nextSt =>
        let isCausal := projected.any (SpatialPacing.guidance.causallyRelevant st)
        let nextCausal := if isCausal then pushCausal causal inputSeq else causal
        let transKind :=
          match projected.getLast? with
          | some act => SpatialPacing.guidance.transitionKind act
          | none => obs.kindName
        let snap := SpatialPacing.guidance.snapshotWithKind nextSt transKind nextCausal
        let marginsNonneg :=
          (SpatialPacing.guidance.invariantMargins nextSt).all (fun m => decide (0 ≤ m.margin))
        let entry := Json.mkObj
          [("seq", Json.num inputSeq),
           ("accepted", Json.bool true),
           ("causally_relevant", Json.bool isCausal),
           ("margins_nonneg", Json.bool marginsNonneg),
           ("guidance", snap.toJson)]
        go nextSt (inputSeq + 1) nextCausal (some snap) (acc.push entry) rest
      | .error refusal =>
        let v := SpatialPacing.spec.describeRefusal refusal
        let entry := Json.mkObj
          [("seq", Json.num inputSeq),
           ("accepted", Json.bool false),
           ("reason", Json.str v.reason),
           ("causal_event_seqs", listJson (fun (n : Nat) => Json.num n) (causal ++ [inputSeq]))]
        go st (inputSeq + 1) causal lastSnap (acc.push entry) rest
  go initState 0 [] none #[] obsList

/-- Dispatches one `"guidance"` vector case (`dedup`, `spatial_pacing_guidance`,
`causal_filter`, or `adversarial_seeds`). -/
def runGuidance (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "spatial_pacing_guidance"
  match mode with
  | "dedup" =>
    let candidates ← (items input "states").mapM parseConcreteCandidate
    let softVisited := exploreTrace .soft Prod.snd candidates
    let hardVisited := exploreTrace .hard Prod.snd candidates
    let allAbstract := (candidates.map Prod.snd).eraseDups
    let hardAbstract := (hardVisited.map Prod.snd).eraseDups
    let hardCoversAll := allAbstract.all (fun k => hardAbstract.contains k)
    let softNeverPrunes :=
      (dedupTraceSteps .soft candidates).all fun entry =>
        (entry.getObjVal? "outcome" >>= fun o => o.getObjValAs? String "decision").toOption !=
          some "prune"
    return Json.mkObj
      [("mode", Json.str "dedup"),
       ("soft_steps", listJson id (dedupTraceSteps .soft candidates)),
       ("hard_steps", listJson id (dedupTraceSteps .hard candidates)),
       ("soft_visited_ids", listJson (fun p => Json.num p.1) softVisited),
       ("hard_visited_ids", listJson (fun p => Json.num p.1) hardVisited),
       ("soft_never_prunes", Json.bool softNeverPrunes),
       ("hard_preserves_abstract_coverage", Json.bool hardCoversAll)]
  | "spatial_pacing_guidance" =>
    let initState ← SpatialPacing.initFromJson input
    let obsList ← (items input "events").mapM WorldObs.fromJson
    let initialSnap := SpatialPacing.guidance.snapshotWithKind initState "idle" []
    let (steps, finalState, finalCausal, lastSnap?) := replayGuidanceTrace initState obsList
    let finalSnap :=
      lastSnap?.getD (SpatialPacing.guidance.snapshotWithKind finalState "idle" finalCausal)
    return Json.mkObj
      [("mode", Json.str "spatial_pacing_guidance"),
       ("initial_guidance", initialSnap.toJson),
       ("steps", listJson id steps),
       ("final_guidance", finalSnap.toJson)]
  | "causal_filter" =>
    let initState ← SpatialPacing.initFromJson input
    let obsList ← (items input "events").mapM WorldObs.fromJson
    let actions := obsList.flatMap SpatialPacing.project
    let causalActions := SpatialPacing.guidance.filterCausal initState actions
    let allKinds := actions.map SpatialPacing.transitionKind
    let causalKinds := causalActions.map SpatialPacing.transitionKind
    return Json.mkObj
      [("mode", Json.str "causal_filter"),
       ("total_actions", Json.num actions.length),
       ("causal_actions", Json.num causalActions.length),
       ("all_transition_kinds", listJson Json.str allKinds),
       ("causal_transition_kinds", listJson Json.str causalKinds),
       ("is_sublist", Json.bool (isSublistBool causalActions actions))]
  | "adversarial_seeds" =>
    let seeds := SpatialPacing.guidance.adversarialSeeds
    let summaries := seeds.map fun seed =>
      let (steps, finalState, finalCausal, lastSnap?) :=
        replayGuidanceTrace SpatialPacing.State.init seed.events
      let allAccepted :=
        steps.all fun s => (s.getObjValAs? Bool "accepted").toOption == some true
      let snap :=
        lastSnap?.getD (SpatialPacing.guidance.snapshotWithKind finalState "idle" finalCausal)
      Json.mkObj
        [("seed_id", Json.str seed.seedId),
         ("target_invariant", Json.str seed.targetInvariant),
         ("event_count", Json.num seed.events.length),
         ("all_accepted", Json.bool allAccepted),
         ("final_guidance", snap.toJson)]
    return Json.mkObj
      [("mode", Json.str "adversarial_seeds"),
       ("seed_count", Json.num seeds.length),
       ("seeds", listJson AdversarialSeed.toJson seeds),
       ("replays", listJson id summaries)]
  | other => .error s!"unknown guidance vector mode '{other}'"

/-- Vector commands exported by `Reference.Workload`. -/
def commands : List Reference.Command :=
  [("workload", run), ("guidance", runGuidance)]

/-! ## Stateful `OracleModel` (`"spatial-pacing"`) for `crucible-model` -/

private def querySpatialGuidance (st : SpatialPacing.State) (causal : List Nat)
    (lastSnap? : Option GuidanceSnapshot) (fieldName : String) : Option Json :=
  let snap := lastSnap?.getD (SpatialPacing.guidance.snapshotWithKind st "idle" causal)
  match fieldName with
  | "adversarial_seeds" =>
    some (listJson AdversarialSeed.toJson SpatialPacing.guidance.adversarialSeeds)
  | "guidance" => some snap.toJson
  | "abstract_state_key" => some (Json.str snap.abstractStateKey)
  | "margins" => some (marginsToJson snap.margins)
  | "fork_interest" => some snap.forkInterest.toJson
  | "causally_relevant_seqs" =>
    some (listJson (fun (n : Nat) => Json.num n) snap.causallyRelevantSeqs)
  | _ => none

/-- Stateful `"spatial-pacing"` oracle exposed by `crucible-model serve` and
`crucible-model check-trace`, with full Lean-guided exploration support. -/
def oracleModel : Reference.Protocol.OracleModel where
  name := SpatialPacing.spec.modelName
  oracleId := SpatialPacing.spec.oracleId
  oracleDigest := SpatialPacing.spec.oracleDigest
  requiredChannels := SpatialPacing.spec.requiredChannels
  optionalChannels := SpatialPacing.spec.optionalChannels
  supportsGuidance := true
  create := fun cfg => do
    match SpatialPacing.initFromJson cfg with
    | .error msg => return .error msg
    | .ok initState =>
      let ref ← IO.mkRef
        (initState, (0 : Nat), (0 : Nat), ([] : List Nat), (none : Option GuidanceSnapshot))
      let stepDetailed := fun (evJson : Json) => do
        match WorldObs.fromJson evJson with
        | .error msg => return .error msg
        | .ok obs =>
          let (st, acceptedSteps, inputSeq, causalHistory, lastSnap?) ← ref.get
          let projected := SpatialPacing.spec.project obs
          match SpatialPacing.spec.stepObs st obs with
          | .ok nextSt =>
            let isCausal := projected.any (SpatialPacing.guidance.causallyRelevant st)
            let nextCausal :=
              if isCausal then pushCausal causalHistory inputSeq else causalHistory
            let transKind :=
              match projected.getLast? with
              | some act => SpatialPacing.guidance.transitionKind act
              | none => obs.kindName
            let snap := SpatialPacing.guidance.snapshotWithKind nextSt transKind nextCausal
            ref.set (nextSt, acceptedSteps + 1, inputSeq + 1, nextCausal, some snap)
            return .ok (true, none, snap.wireFields)
          | .error refusal =>
            let v := SpatialPacing.spec.describeRefusal refusal
            let causal := causalHistory ++ [inputSeq]
            ref.set (st, acceptedSteps, inputSeq + 1, causalHistory, lastSnap?)
            let extra : List (String × Json) :=
              [("machine", Json.str v.machine),
               ("invariant", Json.str v.invariant),
               ("failed_guard", Json.str v.failedGuard),
               ("causal_event_seqs", listJson (fun (n : Nat) => Json.num n) causal),
               ("violation", Crucible.Workload.violationJson v acceptedSteps causal)]
            return .ok (false, some v.reason, extra)
      return .ok
        { stepCount := do
            let (_, count, _, _, _) ← ref.get
            return count
          reset := fun rcfg => do
            match SpatialPacing.initFromJson rcfg with
            | .error msg => return .error msg
            | .ok nextInit =>
              ref.set (nextInit, 0, 0, [], none)
              return .ok ()
          step := fun evJson => do
            match ← stepDetailed evJson with
            | .error msg => return .error msg
            | .ok (acc, reason?, _) => return .ok (acc, reason?)
          stepWithMeta := some stepDetailed
          stateJson := do
            let (st, _, _, _, _) ← ref.get
            return SpatialPacing.stateJson st
          queryField := some fun fieldName => do
            let (st, _, _, causal, lastSnap?) ← ref.get
            return querySpatialGuidance st causal lastSnap? fieldName
          guidanceFields := some do
            let (st, _, _, causal, lastSnap?) ← ref.get
            let snap := lastSnap?.getD (SpatialPacing.guidance.snapshotWithKind st "idle" causal)
            return snap.wireFields }

end Reference.Workload
