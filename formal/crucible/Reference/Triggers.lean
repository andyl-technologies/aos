import Crucible.Engine.Trigger.Caches
import Crucible.Engine.Trigger.Deadlines
import Crucible.Engine.Trigger.OfflineBisim
import Crucible.Engine.Trigger.Quantifiers
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command `"triggers"` and live oracle `"triggers"`

Provides:
* Vector command `"triggers"` covering all 4 Trigger modules via `"mode"`:
  `"quantifiers"`, `"deadlines"`, `"offline_bisim"`, and `"caches"`.
* Live stateful `OracleModel` (`"triggers"`, required channel `triggers`)
  accepting abstract `"op"` commands and live `FormalTraceEvent` records:
  - `"kind": "trigger_assertion_transition"`
    `{ assertion_id, quantifier, from_state, to_state, evaluation_boundary }`
  - `"kind": "eventually_obligation_transition"`
    `{ obligation_id, action, deadline_ticks, current_ticks }`
-/

open Lean

namespace Reference.Triggers

private def idToString (j : Json) (key : String) : Except String String :=
  match j.getObjVal? key with
  | .ok (.str s) => .ok s
  | .ok (.num n) => .ok (toString n)
  | .ok other => .error s!"field '{key}' expected string or number, got {other.compress}"
  | .error e => .error e

private def setAssoc {α : Type} (key : String) (val : α) : List (String × α) → List (String × α)
  | [] => [(key, val)]
  | (k, v) :: rest => if k == key then (key, val) :: rest else (k, v) :: setAssoc key val rest

/-! ## Quantifiers & OfflineBisim codecs -/

private def parseQuantifier : String → Except String Crucible.Engine.Trigger.Quantifiers.Quantifier
  | "always" => .ok .always
  | "never" => .ok .never
  | "eventually" => .ok .eventually
  | "always_before" | "alwaysBefore" => .ok .alwaysBefore
  | "leads_to" | "leadsTo" => .ok .leadsTo
  | other => .error s!"unknown quantifier '{other}'"

private def quantifierName : Crucible.Engine.Trigger.Quantifiers.Quantifier → String
  | .always => "always"
  | .never => "never"
  | .eventually => "eventually"
  | .alwaysBefore => "always_before"
  | .leadsTo => "leads_to"

private def verdictName : Crucible.Engine.Trigger.Quantifiers.Verdict → String
  | .pending => "pending"
  | .passed => "passed"
  | .failed => "failed"

private def parseQuantEvent (j : Json) :
    Except String Crucible.Engine.Trigger.Quantifiers.Event := do
  let op ← field String j "op"
  match op with
  | "observe" =>
    return .observe (flag j "p") (flag j "q")
  | "finalize" => return .finalize
  | other => .error s!"unknown quantifier op '{other}'"

private def quantStateJson (s : Crucible.Engine.Trigger.Quantifiers.State) : Json :=
  Json.mkObj
    [("quantifier", Json.str (quantifierName s.quantifier)),
     ("verdict", Json.str (verdictName s.verdict)),
     ("armed", Json.bool s.armed),
     ("samples_observed", Json.num s.samplesObserved),
     ("terminal_flips", Json.num s.terminalFlips)]

private def parseSample (j : Json) : Except String Crucible.Engine.Trigger.OfflineBisim.Sample :=
  return { p := flag j "p", q := flag j "q" }

/-! ## Deadlines codecs -/

private def projectionName : Crucible.Engine.Trigger.Deadlines.DeadlineProjection → String
  | .certainPass => "certain_pass"
  | .certainFail => "certain_fail"
  | .pending => "pending"

private def obligationStatusName : Crucible.Engine.Trigger.Deadlines.ObligationStatus → String
  | .idle => "idle"
  | .armed => "armed"
  | .satisfied => "satisfied"
  | .expired => "expired"

private def deadlineRefusalName : Crucible.Engine.Trigger.Deadlines.Refusal → String
  | .notIdle => "not_idle"
  | .nonPositiveDeadline => "non_positive_deadline"
  | .notArmed => "not_armed"
  | .deadlineExpired => "deadline_expired"
  | .clockRegression => "clock_regression"

private def parseDeadlineEvent (j : Json) :
    Except String Crucible.Engine.Trigger.Deadlines.Event := do
  let op ← field String j "op"
  match op with
  | "arm" => return .arm (nat j "deadline_offset")
  | "satisfy" => return .satisfy
  | "advance_clock" => return .advanceClock (nat j "ticks")
  | other => .error s!"unknown deadlines op '{other}'"

private def deadlineStateJson (s : Crucible.Engine.Trigger.Deadlines.State) : Json :=
  Json.mkObj
    [("status", Json.str (obligationStatusName s.status)),
     ("projection", Json.str (projectionName (Crucible.Engine.Trigger.Deadlines.projectState s))),
     ("triggered_at", Json.num s.triggeredAt),
     ("deadline_ticks", Json.num s.deadlineTicks),
     ("current_ticks", Json.num s.currentTicks),
     ("missed_expirations", Json.num s.missedExpirations)]

/-! ## Caches codecs -/

private def cacheRefusalName : Crucible.Engine.Trigger.Caches.Refusal → String
  | .epochNotAdvanced => "epoch_not_advanced"
  | .inconsistentSameEpochTruth => "inconsistent_same_epoch_truth"

private def parseCacheEvent (j : Json) : Except String Crucible.Engine.Trigger.Caches.Event := do
  let op ← field String j "op"
  match op with
  | "eval_leaf" => return .evalLeaf (nat j "key") (flag j "truth")
  | "advance_epoch" => return .advanceEpoch (nat j "epoch")
  | other => .error s!"unknown caches op '{other}'"

private def cacheStateJson (s : Crucible.Engine.Trigger.Caches.State) : Json :=
  Json.mkObj
    [("current_epoch", Json.num s.currentEpoch),
     ("cache_epoch", Json.num s.cache.epoch),
     ("cached_entries", Json.num s.cache.entries.length),
     ("last_verdict", optJson Json.bool s.lastVerdict),
     ("stale_hits", Json.num s.staleHits)]

/-! ## Unified `"triggers"` vector command -/

/-- Vector command runner for `"triggers"`. -/
def run (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "quantifiers" =>
    let q ← parseQuantifier (fieldOr String input "quantifier" "always")
    let rules : Crucible.Engine.Trigger.Quantifiers.Rules :=
      { absorbTerminalVerdict := fieldOr Bool input "absorb_terminal_verdict" true }
    let events ← (items input "steps").mapM parseQuantEvent
    let m := Crucible.Engine.Trigger.Quantifiers.machineWith rules
    let (verdicts, finalState) :=
      m.replay (Crucible.Engine.Trigger.Quantifiers.State.init q) events
    let vJson : Option Crucible.Engine.Trigger.Quantifiers.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some .terminalLocked =>
        Json.mkObj [("accepted", Json.bool false), ("reason", Json.str "terminal_locked")]
    return Json.mkObj
      [("mode", Json.str "quantifiers"),
       ("steps", listJson vJson verdicts),
       ("state", quantStateJson finalState)]
  | "deadlines" =>
    let rules : Crucible.Engine.Trigger.Deadlines.Rules :=
      { failClosedOnExpiry := fieldOr Bool input "fail_closed_on_expiry" true }
    let events ← (items input "steps").mapM parseDeadlineEvent
    let m := Crucible.Engine.Trigger.Deadlines.machineWith rules
    let (verdicts, finalState) :=
      m.replay Crucible.Engine.Trigger.Deadlines.State.init events
    let vJson : Option Crucible.Engine.Trigger.Deadlines.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (deadlineRefusalName r))]
    return Json.mkObj
      [("mode", Json.str "deadlines"),
       ("steps", listJson vJson verdicts),
       ("state", deadlineStateJson finalState)]
  | "offline_bisim" =>
    let q ← parseQuantifier (fieldOr String input "quantifier" "always")
    let samples ← (items input "samples").mapM parseSample
    let online := Crucible.Engine.Trigger.OfflineBisim.evalOnline q samples
    let offline := Crucible.Engine.Trigger.OfflineBisim.evalOffline q samples
    return Json.mkObj
      [("mode", Json.str "offline_bisim"),
       ("quantifier", Json.str (quantifierName q)),
       ("online_verdict", Json.str (verdictName online)),
       ("offline_verdict", Json.str (verdictName offline)),
       ("bisimilar", Json.bool (online == offline))]
  | "caches" =>
    let rules : Crucible.Engine.Trigger.Caches.Rules :=
      { invalidateOnEpochChange := fieldOr Bool input "invalidate_on_epoch_change" true }
    let events ← (items input "steps").mapM parseCacheEvent
    let m := Crucible.Engine.Trigger.Caches.machineWith rules
    let (verdicts, finalState) :=
      m.replay Crucible.Engine.Trigger.Caches.State.init events
    let vJson : Option Crucible.Engine.Trigger.Caches.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (cacheRefusalName r))]
    return Json.mkObj
      [("mode", Json.str "caches"),
       ("steps", listJson vJson verdicts),
       ("state", cacheStateJson finalState)]
  | other => .error s!"unknown triggers vector mode '{other}'"

/-- Vector commands exported by `Reference.Triggers`. -/
def commands : List Reference.Command :=
  [("triggers", run)]

/-! ## Live stateful `"triggers"` `OracleModel` -/

private def validLiveQuantifier : String → Bool
  | "always" | "never" | "eventually" | "always_before" | "alwaysBefore"
  | "leads_to" | "leadsTo" | "sometimes" | "after_quiescence" | "reachable"
  | "trigger_once" | "trigger_repeatable" => true
  | _ => false

private def parseLifecycleVerdict : String → Except String Crucible.Engine.Trigger.Quantifiers.Verdict
  | "declared" | "pending" | "passing" | "failing" | "open" => .ok .pending
  | "passed" | "satisfied" => .ok .passed
  | "failed" | "violated" => .ok .failed
  | other => .error s!"unknown assertion state '{other}'"

private structure LiveTriggersState where
  deadlineRules : Crucible.Engine.Trigger.Deadlines.Rules
  cacheRules : Crucible.Engine.Trigger.Caches.Rules
  assertions : List (String × Crucible.Engine.Trigger.Quantifiers.Verdict)
  obligations : List (String × Crucible.Engine.Trigger.Deadlines.State)
  defaultDeadline : Crucible.Engine.Trigger.Deadlines.State
  defaultCache : Crucible.Engine.Trigger.Caches.State

private def LiveTriggersState.init (cfg : Json) : LiveTriggersState where
  deadlineRules := { failClosedOnExpiry := fieldOr Bool cfg "fail_closed_on_expiry" true }
  cacheRules := { invalidateOnEpochChange := fieldOr Bool cfg "invalidate_on_epoch_change" true }
  assertions := []
  obligations := []
  defaultDeadline := Crucible.Engine.Trigger.Deadlines.State.init
  defaultCache := Crucible.Engine.Trigger.Caches.State.init

private def LiveTriggersState.toJson (s : LiveTriggersState) : Json :=
  Json.mkObj
    [("tracked_assertions", Json.num s.assertions.length),
     ("tracked_obligations", Json.num s.obligations.length),
     ("default_deadline", deadlineStateJson s.defaultDeadline),
     ("default_cache", cacheStateJson s.defaultCache)]

private def stepLiveTriggerEvent (s : LiveTriggersState) (ev : Json) :
    Except String (Bool × Option String × LiveTriggersState) := do
  let kind ← field String ev "kind"
  let deadlineM := Crucible.Engine.Trigger.Deadlines.machineWith s.deadlineRules
  match kind with
  | "trigger_assertion_transition" =>
    let assertionId ← idToString ev "assertion_id"
    let quantifierStr ← field String ev "quantifier"
    if !validLiveQuantifier quantifierStr then
      .error s!"unknown quantifier '{quantifierStr}'"
    else
    let fromStr ← field String ev "from_state"
    let toStr ← field String ev "to_state"
    let _boundary := fieldOr Nat ev "evaluation_boundary" 0
    let fromV ← parseLifecycleVerdict fromStr
    let toV ← parseLifecycleVerdict toStr
    -- Fail closed if transitioning out of a terminal verdict to a different verdict.
    if fromV.isTerminal && toV != fromV then
      return (false, some "terminal_verdict_overwritten", s)
    let prev? := s.assertions.lookup assertionId
    match prev? with
    | some prevV =>
      if prevV.isTerminal && toV != prevV then
        return (false, some "terminal_verdict_overwritten", s)
      let nextAs := setAssoc assertionId toV s.assertions
      return (true, none, { s with assertions := nextAs })
    | none =>
      let nextAs := setAssoc assertionId toV s.assertions
      return (true, none, { s with assertions := nextAs })
  | "eventually_obligation_transition" =>
    let obligationId ← idToString ev "obligation_id"
    let action ← field String ev "action"
    let deadlineTicks ← field Nat ev "deadline_ticks"
    let currentTicks ← field Nat ev "current_ticks"
    let cur :=
      (s.obligations.lookup obligationId).getD Crucible.Engine.Trigger.Deadlines.State.init
    match action with
    | "arm" | "armed" =>
      if deadlineTicks ≤ currentTicks then
        return (false, some "non_positive_deadline", s)
      let afterClock ←
        match deadlineM.attempt cur (.advanceClock currentTicks) with
        | (none, st1) => pure st1
        | (some r, _) => return (false, some (deadlineRefusalName r), s)
      match deadlineM.attempt afterClock (.arm (deadlineTicks - currentTicks)) with
      | (some r, _) => return (false, some (deadlineRefusalName r), s)
      | (none, nextO) =>
        let nextObs := setAssoc obligationId nextO s.obligations
        return (true, none, { s with obligations := nextObs, defaultDeadline := nextO })
    | "satisfy" | "satisfied" =>
      if currentTicks ≥ deadlineTicks then
        return (false, some "deadline_expired", s)
      let afterClock ←
        match deadlineM.attempt cur (.advanceClock currentTicks) with
        | (none, st1) => pure st1
        | (some r, _) => return (false, some (deadlineRefusalName r), s)
      match deadlineM.attempt afterClock .satisfy with
      | (some r, _) => return (false, some (deadlineRefusalName r), s)
      | (none, nextO) =>
        let nextObs := setAssoc obligationId nextO s.obligations
        return (true, none, { s with obligations := nextObs, defaultDeadline := nextO })
    | "expire" | "expired" =>
      if currentTicks < deadlineTicks then
        return (false, some "premature_expiry", s)
      match deadlineM.attempt cur (.advanceClock currentTicks) with
      | (some r, _) => return (false, some (deadlineRefusalName r), s)
      | (none, nextO) =>
        if nextO.status != .expired then
          return (false, some "not_armed", s)
        let nextObs := setAssoc obligationId nextO s.obligations
        return (true, none, { s with obligations := nextObs, defaultDeadline := nextO })
    | "pending" | "check" =>
      if currentTicks ≥ deadlineTicks && cur.status == .armed then
        return (false, some "expired_obligation_left_pending", s)
      match deadlineM.attempt cur (.advanceClock currentTicks) with
      | (some r, _) => return (false, some (deadlineRefusalName r), s)
      | (none, nextO) =>
        let nextObs := setAssoc obligationId nextO s.obligations
        return (true, none, { s with obligations := nextObs, defaultDeadline := nextO })
    | other => .error s!"unknown eventually_obligation_transition action '{other}'"
  | other => .error s!"unknown live triggers event kind '{other}'"

private def stepAbstractTriggerEvent (s : LiveTriggersState) (ev : Json) :
    Except String (Bool × Option String × LiveTriggersState) := do
  let op ← field String ev "op"
  match op with
  | "arm" | "satisfy" | "advance_clock" =>
    let e ← parseDeadlineEvent ev
    let m := Crucible.Engine.Trigger.Deadlines.machineWith s.deadlineRules
    match m.attempt s.defaultDeadline e with
    | (none, nextD) => return (true, none, { s with defaultDeadline := nextD })
    | (some r, _) => return (false, some (deadlineRefusalName r), s)
  | "eval_leaf" | "advance_epoch" =>
    let e ← parseCacheEvent ev
    let m := Crucible.Engine.Trigger.Caches.machineWith s.cacheRules
    match m.attempt s.defaultCache e with
    | (none, nextC) => return (true, none, { s with defaultCache := nextC })
    | (some r, _) => return (false, some (cacheRefusalName r), s)
  | other => .error s!"unknown abstract triggers op '{other}'"

/-- Stateful oracle backend for `"triggers"` (`required_channels: [triggers]`). -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "triggers"
  oracleId := "crucible-model/triggers"
  oracleDigest := "crucible-model:v1:triggers"
  requiredChannels := [{ channel := .triggers, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (LiveTriggersState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (LiveTriggersState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveTriggerEvent st evJson
            else
              stepAbstractTriggerEvent st evJson
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.Triggers
