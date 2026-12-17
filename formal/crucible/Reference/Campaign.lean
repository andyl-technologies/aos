import Crucible.Campaign
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command `"campaign"` and live oracle `"campaign"`

Provides:
* Vector command `"campaign"` covering `Crucible.Campaign` via `"mode"`:
  `"machine"` (19 `CampaignFact` idempotent CAS, `CampaignMode::Strict`
  `planning_view()` fleet equivalence, atomic `CampaignBudgetLedger`),
  `"widening"` (`ProgressiveWideningDecision`), `"puct"` (`PuctScore`),
  `"smc"` (`StatisticalRational`), and `"crash_hang"` (`FindingKind.guestCrash`
  classification, policy guidance admission, and virtual-time hang/livelock detection).
* Live stateful `OracleModel` (`"campaign"`, required channel `campaign`)
  accepting abstract `"op"` commands and live `FormalTraceEvent` records:
  - `"kind": "campaign_fact_committed"` `{ campaign_id, fact_kind, sequence, budget_spent, budget_limit }`
-/

open Lean

namespace Reference.Campaign

private def idToString (j : Json) (key : String) : Except String String :=
  match j.getObjVal? key with
  | .ok (.str s) => .ok s
  | .ok (.num n) => .ok (toString n)
  | .ok other => .error s!"field '{key}' expected string or number, got {other.compress}"
  | .error e => .error e

private def setAssoc {α : Type} (key : String) (val : α) : List (String × α) → List (String × α)
  | [] => [(key, val)]
  | (k, v) :: rest => if k == key then (key, val) :: rest else (k, v) :: setAssoc key val rest

/-! ## Codecs -/

private def parseMode : String → Except String Crucible.Campaign.CampaignMode
  | "strict" => .ok .strict
  | "streaming" => .ok .streaming
  | "statistical" => .ok .statistical
  | other => .error s!"unknown campaign mode '{other}'"

private def modeName : Crucible.Campaign.CampaignMode → String
  | .strict => "strict"
  | .streaming => "streaming"
  | .statistical => "statistical"

private def parseFactKind (raw : String) : Except String Crucible.Campaign.CampaignFactKind :=
  match Crucible.Campaign.CampaignFactKind.ofName? raw with
  | some k => .ok k
  | none =>
    match raw with
    | "CampaignDerived" => .ok .campaignDerived
    | "ChoiceOpportunityDiscovered" => .ok .choiceOpportunityDiscovered
    | "BranchRequestAccepted" => .ok .branchRequestAccepted
    | "PlannerAdvanced" => .ok .plannerAdvanced
    | "ProposalIssued" => .ok .proposalIssued
    | "AttemptAdmitted" => .ok .attemptAdmitted
    | "AttemptClosed" => .ok .attemptClosed
    | "ObservationCredited" => .ok .observationCredited
    | "FindingPublished" => .ok .findingPublished
    | "ObjectiveEvaluationPublished" => .ok .objectiveEvaluationPublished
    | "PolicyActivated" => .ok .policyActivated
    | "BudgetGranted" => .ok .budgetGranted
    | "ControlRequested" => .ok .controlRequested
    | "PinChanged" => .ok .pinChanged
    | "PinCommandAccepted" => .ok .pinCommandAccepted
    | "DiscoveryRequested" => .ok .discoveryRequested
    | "SavepointCaptureRequested" => .ok .savepointCaptureRequested
    | "SavepointCaptureResolved" => .ok .savepointCaptureResolved
    | "SavepointContinuationSelected" => .ok .savepointContinuationSelected
    | other => .error s!"unknown campaign fact kind '{other}'"

private def refusalName : Crucible.Campaign.Refusal → String
  | .proposalBudgetExceeded => "proposal_budget_exceeded"
  | .attemptBudgetExceeded => "attempt_budget_exceeded"
  | .zeroWorkers => "zero_workers"

private def parseEvent (j : Json) : Except String Crucible.Campaign.Event := do
  let op ← field String j "op"
  match op with
  | "commit_fact" =>
    let factId := nat j "fact_id"
    let kind ← parseFactKind (← field String j "fact_kind")
    let proposalCost := nat j "proposal_cost"
    let attemptCost := nat j "attempt_cost"
    return .commitFact factId kind proposalCost attemptCost
  | "grant_budget" =>
    return .grantBudget (nat j "proposals") (nat j "attempts")
  | "set_worker_count" =>
    return .setWorkerCount (nat j "workers")
  | other => .error s!"unknown campaign op '{other}'"

private def planningViewJson (pv : Crucible.Campaign.PlanningView) : Json :=
  Json.mkObj
    [("graph", Json.num pv.roots.graph),
     ("exploration", Json.num pv.roots.exploration),
     ("observations", Json.num pv.roots.observations),
     ("corpus", Json.num pv.roots.corpus),
     ("coverage", Json.num pv.roots.coverage),
     ("findings", Json.num pv.roots.findings),
     ("accounting", Json.num pv.roots.accounting),
     ("leaked_worker_count", optJson Json.num pv.leakedWorkerCount)]

private def stateJson (rules : Crucible.Campaign.Rules) (s : Crucible.Campaign.State) : Json :=
  Json.mkObj
    [("mode", Json.str (modeName s.mode)),
     ("worker_count", Json.num s.workerCount),
     ("granted_proposals", Json.num s.budget.grantedProposals),
     ("granted_attempts", Json.num s.budget.grantedAttempts),
     ("spent_proposals", Json.num s.budget.spentProposals),
     ("spent_attempts", Json.num s.budget.spentAttempts),
     ("committed_facts", Json.num s.committedFacts.length),
     ("within_budget",
       Json.bool (s.budget.spentProposals ≤ s.budget.grantedProposals &&
                  s.budget.spentAttempts ≤ s.budget.grantedAttempts)),
     ("planning_view", planningViewJson (Crucible.Campaign.planningViewWith rules s))]

/-! ## Vector command `"campaign"` -/

/-- Vector command runner for `"campaign"`. -/
def run (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "machine"
  match mode with
  | "machine" =>
    let cMode ← parseMode (fieldOr String input "campaign_mode" "strict")
    let workers := fieldOr Nat input "workers" 1
    let gp := fieldOr Nat input "granted_proposals" 10
    let ga := fieldOr Nat input "granted_attempts" 10
    let rules : Crucible.Campaign.Rules :=
      { enforceBudgetCap := fieldOr Bool input "enforce_budget_cap" true
        excludeWorkerCountFromPlanningView :=
          fieldOr Bool input "exclude_worker_count_from_planning_view" true }
    let events ← (items input "steps").mapM parseEvent
    let m := Crucible.Campaign.machineWith rules
    let (verdicts, finalState) := m.replay (Crucible.Campaign.State.init cMode workers gp ga) events
    let vJson : Option Crucible.Campaign.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (refusalName r))]
    let pv1 := Crucible.Campaign.planningViewWith rules { finalState with workerCount := 1 }
    let pv4 := Crucible.Campaign.planningViewWith rules { finalState with workerCount := 4 }
    return Json.mkObj
      [("mode", Json.str "machine"),
       ("fact_variant_count", Json.num Crucible.Campaign.CampaignFactKind.all.length),
       ("steps", listJson vJson verdicts),
       ("state", stateJson rules finalState),
       ("fleet_equivalent_1_vs_4", Json.bool (pv1 == pv4))]
  | "widening" =>
    let scaleDen := fieldOr Nat input "scale_den" 1
    if hpos : 0 < scaleDen then
      let policy : Crucible.Campaign.ProgressiveWideningPolicy :=
        { initialChildren := nat input "initial_children"
          maximumChildren := nat input "maximum_children"
          minimumVisitsPerChild := nat input "minimum_visits_per_child"
          scaleNum := nat input "scale_num"
          scaleDen := scaleDen
          scaleDenPos := hpos }
      let v1 := nat input "visits_low"
      let v2 := nat input "visits_high"
      let admitted := nat input "admitted_children"
      let d1 := Crucible.Campaign.ProgressiveWideningDecision.derive policy v1 admitted
      let d2 := Crucible.Campaign.ProgressiveWideningDecision.derive policy v2 admitted
      let dJson (d : Crucible.Campaign.ProgressiveWideningDecision) : Json :=
        Json.mkObj
          [("permitted_children", Json.num d.permittedChildren),
           ("required_completed_visits", Json.num d.requiredCompletedVisits),
           ("visit_floor_satisfied", Json.bool d.visitFloorSatisfied),
           ("eligible", Json.bool d.eligible)]
      let mono :=
        match d1, d2 with
        | some a, some b => a.permittedChildren ≤ b.permittedChildren
        | _, _ => false
      return Json.mkObj
        [("mode", Json.str "widening"),
         ("decision_low", optJson dJson d1),
         ("decision_high", optJson dJson d2),
         ("monotone", Json.bool mono)]
    else
      .error "scale_den must be > 0"
  | "puct" =>
    let explorationWeight :=
      match fieldOpt Nat input "exploration_weight_micros" with
      | some w => w
      | none => nat input "exploration_constant_micros"
    let noveltyBonus := nat input "novelty_bonus_micros"
    let noveltyCap := fieldOr Nat input "novelty_cap_micros" noveltyBonus
    let policy : Crucible.Campaign.PuctPolicy :=
      { explorationWeightMicros := explorationWeight
        noveltyBonusMicros := noveltyBonus
        fairnessBonusMicros := nat input "fairness_bonus_micros"
        noveltyCapMicros := noveltyCap
        rarityWeightMicros := nat input "rarity_weight_micros"
        rarityCapMicros := nat input "rarity_cap_micros" }
    let noveltyEvents :=
      match fieldOpt Nat input "novelty_events" with
      | some n => n
      | none => if flag input "novel" then 1 else 0
    let stats : Crucible.Campaign.PuctEdgeStatistics :=
      { parentVisits := nat input "parent_visits"
        edgeVisits := nat input "edge_visits"
        rewardSumMicros := fieldOr Int input "reward_sum_micros" 0
        priorMicros := nat input "prior_micros"
        noveltyEvents := noveltyEvents
        rarityMass := nat input "rarity_mass"
        fairnessReserved := flag input "fairness_reserved" }
    let puctRules : Crucible.Campaign.PuctRules :=
      { countSensitiveNovelty := fieldOr Bool input "count_sensitive_novelty" true
        applyRarityWeight := fieldOr Bool input "apply_rarity_weight" true }
    let score := Crucible.Campaign.PuctScore.deriveWith puctRules policy stats
    let sJson (sc : Crucible.Campaign.PuctScore) : Json :=
      Json.mkObj
        [("mean_reward_micros", Json.num sc.meanRewardMicros),
         ("exploration_bonus_micros", Json.num sc.explorationBonusMicros),
         ("novelty_bonus_micros", Json.num sc.noveltyBonusMicros),
         ("rarity_bonus_micros", Json.num sc.rarityBonusMicros),
         ("fairness_bonus_micros", Json.num sc.fairnessBonusMicros),
         ("total_micros", Json.num sc.totalMicros)]
    return Json.mkObj
      [("mode", Json.str "puct"),
       ("score", optJson sJson score)]
  | "smc" =>
    let aNum ← field Nat input "a_num"
    let aDen ← field Nat input "a_den"
    let bNum ← field Nat input "b_num"
    let bDen ← field Nat input "b_den"
    if ha : 0 < aDen then
      if hb : 0 < bDen then
        let a := Crucible.Campaign.StatisticalRational.mkReduced aNum aDen ha
        let b := Crucible.Campaign.StatisticalRational.mkReduced bNum bDen hb
        let prod := Crucible.Campaign.StatisticalRational.mul a b
        let rJson (r : Crucible.Campaign.StatisticalRational) : Json :=
          Json.mkObj
            [("num", Json.num r.num),
             ("den", Json.num r.den),
             ("unit_interval", Json.bool (r.num ≤ r.den))]
        return Json.mkObj
          [("mode", Json.str "smc"),
           ("a", rJson a),
           ("b", rJson b),
           ("product", rJson prod)]
      else .error "b_den must be > 0"
    else .error "a_den must be > 0"
  | "crash_hang" =>
    let submode := fieldOr String input "submode" "classify"
    match submode with
    | "classify" =>
      let stopKindStr ← field String input "stop_kind"
      let stop : Crucible.Campaign.StopOutcomeKind ← match stopKindStr with
        | "terminal_success" => .ok .terminalSuccess
        | "property_violation" => .ok (.propertyViolation (fieldOr String input "property" "prop"))
        | "timeout" => .ok .timeout
        | "guest_crash" => .ok (.guestCrash (fieldOr String input "crash_class" "kernel-panic"))
        | other => .error s!"unknown stop_kind '{other}'"
      let rules : Crucible.Campaign.ClassificationRules :=
        { classifyGuestCrash := fieldOr Bool input "classify_guest_crash" true }
      let guestCrashWeight := fieldOr Nat input "guest_crash_weight_micros" 5000000
      let weightLookup : String → Nat := fun sig =>
        if sig == "finding.guest-crash" then guestCrashWeight
        else if sig == "finding.property-violation" then 5000000
        else if sig == "finding.divergence" then 5000000
        else if sig == "finding.timeout" then 1000000
        else 0
      let classified := Crucible.Campaign.classifyStopOutcomeWith rules stop
      let reward := Crucible.Campaign.findingRewardWith rules weightLookup stop
      let roundtripOk := match classified with
        | none => true
        | some k => Crucible.Campaign.FindingKind.ofTag? k.tag == some k
      let guidanceAdmitted := match classified with
        | none => false
        | some k => Crucible.Campaign.isKnownGuidanceSignal k.guidanceSignal
      return Json.mkObj
        [("mode", Json.str "crash_hang"),
         ("submode", Json.str "classify"),
         ("finding_kind_count", Json.num Crucible.Campaign.FindingKind.all.length),
         ("finding_kind", optJson (fun k => Json.str k.name) classified),
         ("wire_tag", optJson (fun k => Json.num k.tag.toNat) classified),
         ("roundtrip_ok", Json.bool roundtripOk),
         ("guidance_signal", optJson (fun k => Json.str k.guidanceSignal) classified),
         ("guidance_admitted", Json.bool guidanceAdmitted),
         ("reward_micros", Json.num reward)]
    | "hang" =>
      let cfg : Crucible.Campaign.HangDetectorConfig :=
        { idleDeadlockVirtualPs := fieldOpt Nat input "idle_deadlock_virtual_ps"
          livelockZeroNoveltyQuanta := fieldOpt Nat input "livelock_zero_novelty_quanta"
          livelockMaxDistinctTbs := fieldOpt Nat input "livelock_max_distinct_tbs" }
      let obsBase : Crucible.Campaign.HangDetectorObservation :=
        { virtualTimePs := nat input "virtual_time_ps"
          idleStartVirtualPs := fieldOpt Nat input "idle_start_virtual_ps"
          allNodesIdle := flag input "all_nodes_idle"
          zeroNoveltyQuanta := nat input "zero_novelty_quanta"
          distinctTbs := nat input "distinct_tbs"
          hostWallClockNs := fieldOr Nat input "host_wall_clock_ns_a" 0 }
      let obsB : Crucible.Campaign.HangDetectorObservation :=
        { obsBase with hostWallClockNs := fieldOr Nat input "host_wall_clock_ns_b" 999999999 }
      let resA := Crucible.Campaign.detectHang cfg obsBase
      let resB := Crucible.Campaign.detectHang cfg obsB
      let findingKind := resA.bind fun h =>
        Crucible.Campaign.classifyStopOutcome (Crucible.Campaign.hangStopOutcome h)
      return Json.mkObj
        [("mode", Json.str "crash_hang"),
         ("submode", Json.str "hang"),
         ("hang_kind", optJson (fun h => Json.str h.failureClass) resA),
         ("finding_kind", optJson (fun k => Json.str k.name) findingKind),
         ("wall_clock_independent", Json.bool (resA == resB))]
    | other => .error s!"unknown crash_hang submode '{other}'"
  | other => .error s!"unknown campaign vector mode '{other}'"

/-- Vector commands exported by `Reference.Campaign`. -/
def commands : List Reference.Command :=
  [("campaign", run)]

/-! ## Live stateful `"campaign"` `OracleModel` -/

private structure LiveCampaignEntry where
  state : Crucible.Campaign.State
  lastSequence : Nat
  hasSequence : Bool

private structure LiveCampaignState where
  rules : Crucible.Campaign.Rules
  campaigns : List (String × LiveCampaignEntry)
  defaultState : Crucible.Campaign.State

private def LiveCampaignState.init (cfg : Json) : LiveCampaignState where
  rules :=
    { enforceBudgetCap := fieldOr Bool cfg "enforce_budget_cap" true
      excludeWorkerCountFromPlanningView :=
        fieldOr Bool cfg "exclude_worker_count_from_planning_view" true }
  campaigns := []
  defaultState :=
    Crucible.Campaign.State.init
      .strict
      (fieldOr Nat cfg "workers" 1)
      (fieldOr Nat cfg "granted_proposals" 10)
      (fieldOr Nat cfg "granted_attempts" 10)

private def LiveCampaignState.toJson (s : LiveCampaignState) : Json :=
  Json.mkObj
    [("default_state", stateJson s.rules s.defaultState),
     ("tracked_campaigns", Json.num s.campaigns.length)]

private def stepLiveCampaignEvent (s : LiveCampaignState) (ev : Json) :
    Except String (Bool × Option String × LiveCampaignState) := do
  let kind ← field String ev "kind"
  let m := Crucible.Campaign.machineWith s.rules
  match kind with
  | "campaign_fact_committed" =>
    let campaignId ← idToString ev "campaign_id"
    let factKind ← parseFactKind (← field String ev "fact_kind")
    let sequence ← field Nat ev "sequence"
    let budgetSpent ← field Nat ev "budget_spent"
    let budgetLimit ← field Nat ev "budget_limit"
    if budgetSpent > budgetLimit then
      return (false, some "budget_exceeded", s)
    let entry := (s.campaigns.lookup campaignId).getD
      { state := Crucible.Campaign.State.init .strict 1 budgetLimit budgetLimit
        lastSequence := 0
        hasSequence := false }
    if entry.hasSequence && sequence < entry.lastSequence then
      return (false, some "sequence_regression", s)
    -- Synchronize grant ceiling upward if additional budget was granted.
    let syncedState :=
      if budgetLimit > entry.state.budget.grantedProposals then
        let delta := budgetLimit - entry.state.budget.grantedProposals
        Crucible.Campaign.apply entry.state (.grantBudget delta delta)
      else entry.state
    let deltaSpent :=
      if budgetSpent ≥ syncedState.budget.spentProposals then
        budgetSpent - syncedState.budget.spentProposals
      else 0
    match m.attempt syncedState (.commitFact sequence factKind deltaSpent 0) with
    | (some r, _) => return (false, some (refusalName r), s)
    | (none, nextSt) =>
      let nextEntry : LiveCampaignEntry :=
        { state := nextSt, lastSequence := sequence, hasSequence := true }
      let nextCampaigns := setAssoc campaignId nextEntry s.campaigns
      return (true, none, { s with campaigns := nextCampaigns, defaultState := nextSt })
  | other => .error s!"unknown live campaign event kind '{other}'"

private def stepAbstractCampaignEvent (s : LiveCampaignState) (ev : Json) :
    Except String (Bool × Option String × LiveCampaignState) := do
  let e ← parseEvent ev
  let m := Crucible.Campaign.machineWith s.rules
  match m.attempt s.defaultState e with
  | (none, nextSt) => return (true, none, { s with defaultState := nextSt })
  | (some r, _) => return (false, some (refusalName r), s)

/-- Stateful oracle backend for `"campaign"` (`required_channels: [campaign]`). -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "campaign"
  oracleId := "crucible-model/campaign"
  oracleDigest := "crucible-model:v1:campaign"
  requiredChannels := [{ channel := .campaign, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (LiveCampaignState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (LiveCampaignState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveCampaignEvent st evJson
            else
              stepAbstractCampaignEvent st evJson
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.Campaign
