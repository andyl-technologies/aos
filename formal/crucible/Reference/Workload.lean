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
open Crucible.Workload.OracleV2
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

/-! ## `"formal-oracle-v2"` vector command -/

private def sessionVerdictJson : SessionStepVerdict → Json
  | .accepted stepIdx snap? =>
    Json.mkObj
      ([("accepted", Json.bool true),
        ("step_index", Json.num stepIdx)] ++
       (match snap? with
         | some snap => [("guidance", snap.toJson)]
         | none => []))
  | .rejected stepIdx v causal =>
    Json.mkObj
      [("accepted", Json.bool false),
       ("step_index", Json.num stepIdx),
       ("invariant", Json.str v.invariant),
       ("reason", Json.str v.reason),
       ("causal_event_seqs", listJson (fun (n : Nat) => Json.num n) causal)]

/-- Dispatches one `"formal-oracle-v2"` vector case (`negotiate`,
`prefix_loss_counterexample`, `checkpoint_restore_equiv`, `checkpoint_errors`,
`score_choices_pure`, or `v2_obs_channels`). -/
def runOracleV2 (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "checkpoint_restore_equiv"
  match mode with
  | "negotiate" =>
    let requested := fieldOpt String input "protocol"
    match negotiateProtocol requested with
    | .ok proto =>
      return Json.mkObj
        [("mode", Json.str "negotiate"),
         ("ok", Json.bool true),
         ("protocol", Json.str proto.wireName),
         ("ops", listJson Json.str proto.advertisedOps)]
    | .error msg =>
      return Json.mkObj
        [("mode", Json.str "negotiate"),
         ("ok", Json.bool false),
         ("error", Json.str msg)]
  | "prefix_loss_counterexample" =>
    let initState ← SpatialPacing.initFromJson input
    let pfx ← (items input "prefix").mapM WorldObs.fromJson
    let delta ← (items input "delta").mapM WorldObs.fromJson
    let fullSess0 := OracleSessionState.init initState
    let (fullFinal, fullVerdicts) :=
      fullSess0.stepBatch SpatialPacing.spec (some SpatialPacing.guidance) (pfx ++ delta)
    let (suffixFinal, suffixVerdicts) :=
      fullSess0.stepBatch SpatialPacing.spec (some SpatialPacing.guidance) delta
    let fullRejected := fullVerdicts.any fun v => match v with | .rejected .. => true | _ => false
    let suffixRejected := suffixVerdicts.any fun v => match v with | .rejected .. => true | _ => false
    return Json.mkObj
      [("mode", Json.str "prefix_loss_counterexample"),
       ("full_rejected", Json.bool fullRejected),
       ("suffix_only_rejected", Json.bool suffixRejected),
       ("states_differ", Json.bool (fullFinal.active.state != suffixFinal.active.state)),
       ("full_verdicts", listJson sessionVerdictJson fullVerdicts),
       ("suffix_verdicts", listJson sessionVerdictJson suffixVerdicts)]
  | "checkpoint_restore_equiv" =>
    let initState ← SpatialPacing.initFromJson input
    let pfx ← (items input "prefix").mapM WorldObs.fromJson
    let branchA ← (items input "branch_a").mapM WorldObs.fromJson
    let branchB ← (items input "branch_b").mapM WorldObs.fromJson
    let cid := fieldOr String input "checkpoint_id" "anchor-0"
    let sess0 := OracleSessionState.init initState
    let (afterPfx, _) :=
      sess0.stepBatch SpatialPacing.spec (some SpatialPacing.guidance) pfx
    let sessCkpt ←
      match afterPfx.checkpoint cid with
      | .ok s => .ok s
      | .error e => .error e.message
    let ckptDigest := stateDigestHex (SpatialPacing.stateJson sessCkpt.active.state)
    let (afterA, _) :=
      sessCkpt.stepBatch SpatialPacing.spec (some SpatialPacing.guidance) branchA
    let sessRestored ←
      match afterA.restore cid with
      | .ok s => .ok s
      | .error e => .error e.message
    let (afterB, verdictsB) :=
      sessRestored.stepBatch SpatialPacing.spec (some SpatialPacing.guidance) branchB
    let (coldFull, coldVerdicts) :=
      sess0.stepBatch SpatialPacing.spec (some SpatialPacing.guidance) (pfx ++ branchB)
    let coldBranchBVerdicts := coldVerdicts.drop pfx.length
    return Json.mkObj
      [("mode", Json.str "checkpoint_restore_equiv"),
       ("checkpoint_id", Json.str cid),
       ("checkpoint_digest", Json.str ckptDigest),
       ("active_state_exact_match", Json.bool (afterB.active == coldFull.active)),
       ("branch_b_verdicts_exact_match", Json.bool (verdictsB == coldBranchBVerdicts)),
       ("restored_step_count", Json.num sessRestored.active.acceptedSteps),
       ("final_state", SpatialPacing.stateJson afterB.active.state),
       ("branch_b_verdicts", listJson sessionVerdictJson verdictsB)]
  | "checkpoint_errors" =>
    let maxCap := fieldOr Nat input "max_checkpoints" 1
    let sess0 := OracleSessionState.init SpatialPacing.State.init .v2 maxCap
    let emptyTag :=
      match sess0.checkpoint "" with
      | .error e => e.tag
      | .ok _ => "unexpected_ok"
    let sess1 ←
      match sess0.checkpoint "cp-1" with
      | .ok s => .ok s
      | .error e => .error e.message
    let dupTag :=
      match sess1.checkpoint "cp-1" with
      | .error e => e.tag
      | .ok _ => "unexpected_ok"
    let capTag :=
      match sess1.checkpoint "cp-2" with
      | .error e => e.tag
      | .ok _ => "unexpected_ok"
    let unknownRestoreTag :=
      match sess1.restore "missing" with
      | .error e => e.tag
      | .ok _ => "unexpected_ok"
    let unknownDropTag :=
      match sess1.dropCheckpoint "missing" with
      | .error e => e.tag
      | .ok _ => "unexpected_ok"
    let sessAfterDrop ←
      match sess1.dropCheckpoint "cp-1" with
      | .ok s => .ok s
      | .error e => .error e.message
    let restoreAfterDropTag :=
      match sessAfterDrop.restore "cp-1" with
      | .error e => e.tag
      | .ok _ => "unexpected_ok"
    return Json.mkObj
      [("mode", Json.str "checkpoint_errors"),
       ("empty_id", Json.str emptyTag),
       ("duplicate_id", Json.str dupTag),
       ("capacity_exceeded", Json.str capTag),
       ("unknown_restore", Json.str unknownRestoreTag),
       ("unknown_drop", Json.str unknownDropTag),
       ("restore_after_drop", Json.str restoreAfterDropTag)]
  | "score_choices_pure" =>
    let initState ← SpatialPacing.initFromJson input
    let pfx ← (items input "prefix").mapM WorldObs.fromJson
    let choices ← (items input "choices").mapM ChoiceCandidate.fromJson
    let (sessBefore, _) :=
      (OracleSessionState.init initState).stepBatch
        SpatialPacing.spec (some SpatialPacing.guidance) pfx
    let digestBefore := stateDigestHex (SpatialPacing.stateJson sessBefore.active.state)
    let (sessAfter, scores) := sessBefore.scoreChoices (some SpatialPacing.guidance) choices
    let digestAfter := stateDigestHex (SpatialPacing.stateJson sessAfter.active.state)
    return Json.mkObj
      [("mode", Json.str "score_choices_pure"),
       ("state_unchanged", Json.bool (sessAfter == sessBefore)),
       ("digest_unchanged", Json.bool (digestAfter == digestBefore)),
       ("scores", listJson SuggestedChoice.toJson scores)]
  | "v2_obs_channels" =>
    let obsList ← (items input "events").mapM WorldObs.fromJson
    let encoded := obsList.map fun obs =>
      Json.mkObj
        [("kind", Json.str obs.kindName),
         ("channel", Json.str obs.channel.name),
         ("bit_index", Json.num obs.channel.bitIndex),
         ("mask_bit", Json.num obs.channel.maskBit),
         ("json", obs.toJson)]
    return Json.mkObj
      [("mode", Json.str "v2_obs_channels"),
       ("count", Json.num obsList.length),
       ("items", listJson id encoded)]
  | other => .error s!"unknown formal-oracle-v2 vector mode '{other}'"

/-- Vector commands exported by `Reference.Workload`. -/
def commands : List Reference.Command :=
  [("workload", run), ("guidance", runGuidance), ("formal-oracle-v2", runOracleV2)]

/-! ## Stateful `OracleModel` (`"spatial-pacing"`) for `crucible-model` -/

private def querySpatialGuidance (cur : SavedCheckpoint SpatialPacing.State) (fieldName : String) :
    Option Json :=
  let snap :=
    cur.lastGuidance.getD (SpatialPacing.guidance.snapshotWithKind cur.state "idle" cur.causalHistory)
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
`crucible-model check-trace`, with full Lean-guided exploration, `v2`
checkpoint/restore, and pure action-conditioned `score_choices` support. -/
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
      let ref ← IO.mkRef (OracleSessionState.init initState)
      let stepDetailed := fun (evJson : Json) => do
        match WorldObs.fromJson evJson with
        | .error msg => return .error msg
        | .ok obs =>
          let sess ← ref.get
          let (nextSess, verdict) :=
            sess.stepOne SpatialPacing.spec (some SpatialPacing.guidance) obs
          ref.set nextSess
          match verdict with
          | .accepted _ snap? =>
            return .ok (true, none, match snap? with | some snap => snap.wireFields | none => [])
          | .rejected stepIdx v causal =>
            let extra : List (String × Json) :=
              [("machine", Json.str v.machine),
               ("invariant", Json.str v.invariant),
               ("failed_guard", Json.str v.failedGuard),
               ("causal_event_seqs", listJson (fun (n : Nat) => Json.num n) causal),
               ("violation", Crucible.Workload.violationJson v stepIdx causal)]
            return .ok (false, some v.reason, extra)
      return .ok
        { stepCount := do
            let sess ← ref.get
            return sess.active.acceptedSteps
          reset := fun rcfg => do
            match SpatialPacing.initFromJson rcfg with
            | .error msg => return .error msg
            | .ok nextInit =>
              let sess ← ref.get
              ref.set (sess.reset nextInit)
              return .ok ()
          step := fun evJson => do
            match ← stepDetailed evJson with
            | .error msg => return .error msg
            | .ok (acc, reason?, _) => return .ok (acc, reason?)
          stepWithMeta := some stepDetailed
          stateJson := do
            let sess ← ref.get
            return SpatialPacing.stateJson sess.active.state
          queryField := some fun fieldName => do
            let sess ← ref.get
            return querySpatialGuidance sess.active fieldName
          guidanceFields := some do
            let sess ← ref.get
            let snap :=
              sess.active.lastGuidance.getD
                (SpatialPacing.guidance.snapshotWithKind sess.active.state "idle"
                  sess.active.causalHistory)
            return snap.wireFields
          checkpoint := some fun cid => do
            let sess ← ref.get
            match sess.checkpoint cid with
            | .error err => return .error err.message
            | .ok nextSess =>
              ref.set nextSess
              let digest := stateDigestHex (SpatialPacing.stateJson nextSess.active.state)
              return .ok (digest, nextSess.active.acceptedSteps)
          restore := some fun cid => do
            let sess ← ref.get
            match sess.restore cid with
            | .error err => return .error err.message
            | .ok nextSess =>
              ref.set nextSess
              return .ok nextSess.active.acceptedSteps
          dropCheckpoint := some fun cid => do
            let sess ← ref.get
            match sess.dropCheckpoint cid with
            | .error err => return .error err.message
            | .ok nextSess =>
              ref.set nextSess
              return .ok ()
          scoreChoices := some fun choices => do
            let sess ← ref.get
            let (_, scored) := sess.scoreChoices (some SpatialPacing.guidance) choices
            return .ok scored }

end Reference.Workload
