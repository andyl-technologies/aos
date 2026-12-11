import Crucible.Authority
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Reference command `"authority"` and live oracle `"authority"`

Provides:
* Vector command `"authority"` covering `Crucible.Authority` via `"mode"`:
  `"state_root_v0"`, `"transfer_order"`, and `"machine"`.
* Live stateful `OracleModel` (`"authority"`, required channel `lifecycle`)
  accepting abstract `"op"` commands and live `FormalTraceEvent` records:
  - `"kind": "authority_attempt_cas"` `{ run_id, attempt_id, expected_state, next_state, accepted }`
-/

open Lean

namespace Reference.Authority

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

private def parseTier : String → Except String Crucible.Authority.MaterializationTier
  | "live_runtime" => .ok .liveRuntime
  | "hot_fork_template" => .ok .hotForkTemplate
  | "exact_checkpoint" => .ok .exactCheckpoint
  | other => .error s!"unknown materialization tier '{other}'"

private def parseRunPartition (j : Json) : Except String Crucible.Authority.RunPartition := do
  let tier ← parseTier (fieldOr String j "tier" "live_runtime")
  return {
      arenaDigest := nat j "arena_digest"
      journalPosition := nat j "journal_position"
      inputsDigest := nat j "inputs_digest"
      authorityHandle := nat j "authority_handle"
      cacheFingerprint := nat j "cache_fingerprint"
      transientScratch := nat j "transient_scratch"
      tier }

private def parseAttemptState : String → Except String Crucible.Authority.AttemptRuntimeState
  | "absent" => .ok .absent
  | "running" => .ok .running
  | "checkpoint_requested" => .ok .checkpointRequested
  | "checkpoint_publishing" => .ok .checkpointPublishing
  | "paused_raw" | "paused:raw" => .ok (.paused .raw)
  | "paused_promoted" | "paused:promoted" => .ok (.paused .promoted)
  | "checkpoint_promoting" => .ok .checkpointPromoting
  | "publishing" => .ok .publishing
  | "completed" => .ok .completed
  | other => .error s!"unknown attempt runtime state '{other}'"

private def attemptStateName : Crucible.Authority.AttemptRuntimeState → String
  | .absent => "absent"
  | .running => "running"
  | .checkpointRequested => "checkpoint_requested"
  | .checkpointPublishing => "checkpoint_publishing"
  | .paused .raw => "paused_raw"
  | .paused .promoted => "paused_promoted"
  | .checkpointPromoting => "checkpoint_promoting"
  | .publishing => "publishing"
  | .completed => "completed"

private def reconcilePhaseName : Crucible.Authority.HotForkReconcilePhase → String
  | .awaitingChildAdmission => "awaiting_child_admission"
  | .live => "live"
  | .terminationRequested => "termination_requested"
  | .parentReaped => "parent_reaped"
  | .childResourcesReleased => "child_resources_released"
  | .targetReleased => "target_released"
  | .awaitingPublication => "awaiting_publication"
  | .publicationReconciled => "publication_reconciled"
  | .sourceStatusReleased => "source_status_released"
  | .reconciled => "reconciled"
  | .quarantined => "quarantined"

private def gcPhaseName : Crucible.Authority.GcJournalPhase → String
  | .idle => "idle"
  | .planned => "planned"
  | .applying => "applying"
  | .complete => "complete"
  | .cancelled => "cancelled"

private def parseGcTier : String → Except String Crucible.Authority.GcLockTier
  | "ref_namespace" => .ok .refNamespace
  | "exact_pins" => .ok .exactPins
  | "assignment_ledger" => .ok .assignmentLedger
  | "hot_checkpoint_fallbacks" => .ok .hotCheckpointFallbacks
  | "write_back_transfers" => .ok .writeBackTransfers
  | "physical_leaves" => .ok .physicalLeaves
  | "cache_source_pairs" => .ok .cacheSourcePairs
  | other => .error s!"unknown gc tier '{other}'"

private def refusalName : Crucible.Authority.Refusal → String
  | .noPendingReapRecord => "no_pending_reap_record"
  | .unreapedAuthorityRecords => "unreaped_authority_records"
  | .namespacesAlreadyRetired => "namespaces_already_retired"
  | .ambiguousCasUnresolved => "ambiguous_cas_unresolved"
  | .epochMismatch => "epoch_mismatch"
  | .casExpectedStateMismatch => "cas_expected_state_mismatch"
  | .invalidAttemptTransition => "invalid_attempt_transition"
  | .checkpointNotPaused => "checkpoint_not_paused"
  | .unpromotedCheckpointResume => "unpromoted_checkpoint_resume"
  | .reconcileTerminal => "reconcile_terminal"
  | .gcLockOrderViolation => "gc_lock_order_violation"
  | .gcInvalidPhase => "gc_invalid_phase"
  | .gcIncompleteLockFences => "gc_incomplete_lock_fences"
  | .gcApplyingNonResumable => "gc_applying_non_resumable"

private def parseEvent (j : Json) : Except String Crucible.Authority.Event := do
  let op ← field String j "op"
  match op with
  | "reap_authority_record" => return .reapAuthorityRecord
  | "retire_native_namespaces" => return .retireNativeNamespaces
  | "attempt_cas" =>
    let epoch := fieldOr Nat j "epoch" 1
    let expected ← parseAttemptState (← field String j "expected")
    let next ← parseAttemptState (← field String j "next")
    return .attemptCas epoch expected next
  | "latch_ambiguous_cas" => return .latchAmbiguousCas
  | "resolve_ambiguous_cas" =>
    let observed ← parseAttemptState (← field String j "observed")
    return .resolveAmbiguousCas observed
  | "resume_from_checkpoint" => return .resumeFromCheckpoint
  | "advance_hot_fork_reconcile" => return .advanceHotForkReconcile
  | "quarantine_hot_fork" => return .quarantineHotFork
  | "acquire_gc_tier" =>
    let tier ← parseGcTier (← field String j "tier")
    return .acquireGcTier tier
  | "plan_gc" => return .planGc
  | "begin_gc_apply" => return .beginGcApply
  | "interrupt_gc_apply" => return .interruptGcApply
  | "resume_interrupted_gc_apply" => return .resumeInterruptedGcApply
  | "complete_gc_apply" => return .completeGcApply
  | "reset_fresh_gc_plan" => return .resetFreshGcPlan
  | other => .error s!"unknown authority op '{other}'"

private def stateJson (s : Crucible.Authority.State) : Json :=
  Json.mkObj
    [("daemon_epoch", Json.num s.daemonEpoch),
     ("pending_startup_reap", Json.num s.pendingStartupReap),
     ("namespaces_retired", Json.bool s.namespacesRetired),
     ("attempt_state", Json.str (attemptStateName s.attemptState)),
     ("ambiguous_cas_pending", Json.bool s.ambiguousCasPending),
     ("reconcile_phase", Json.str (reconcilePhaseName s.reconcilePhase)),
     ("gc_phase", Json.str (gcPhaseName s.gcPhase)),
     ("gc_max_lock_tier", Json.num s.gcMaxLockTier),
     ("gc_applying_interrupted", Json.bool s.gcApplyingInterrupted),
     ("raw_checkpoint_resumes", Json.num s.rawCheckpointResumes),
     ("corrupted_gc_resumes", Json.num s.corruptedGcResumes),
     ("premature_retirements", Json.num s.prematureRetirements)]

/-! ## Vector command `"authority"` -/

/-- Vector command runner for `"authority"`. -/
def run (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "machine"
  match mode with
  | "state_root_v0" =>
    let lhs ← parseRunPartition (← input.getObjVal? "lhs")
    let rhs ← parseRunPartition (← input.getObjVal? "rhs")
    let rootL := Crucible.Authority.computeStateRootV0 lhs
    let rootR := Crucible.Authority.computeStateRootV0 rhs
    return Json.mkObj
      [("mode", Json.str "state_root_v0"),
       ("lhs_root", Json.mkObj [("arena_digest", Json.num rootL.arenaDigest), ("journal_position", Json.num rootL.journalPosition)]),
       ("rhs_root", Json.mkObj [("arena_digest", Json.num rootR.arenaDigest), ("journal_position", Json.num rootR.journalPosition)]),
       ("equivalent", Json.bool (rootL == rootR))]
  | "transfer_order" =>
    let src ← field Nat input "src_journal"
    let dst ← field Nat input "dst_journal"
    let fwd := Crucible.Authority.transferLockOrder src dst
    let rev := Crucible.Authority.transferLockOrder dst src
    let pairJson (p : Nat × Nat) : Json := Json.mkObj [("first", Json.num p.1), ("second", Json.num p.2)]
    return Json.mkObj
      [("mode", Json.str "transfer_order"),
       ("forward_order", optJson pairJson fwd),
       ("reverse_order", optJson pairJson rev),
       ("deadlock_free_match", Json.bool (fwd.isSome && fwd == rev))]
  | "machine" =>
    let rules : Crucible.Authority.Rules :=
      { requirePromotedForResume := fieldOr Bool input "require_promoted_for_resume" true
        forbidResumeApplyingGc := fieldOr Bool input "forbid_resume_applying_gc" true
        requireReapBeforeRetirement := fieldOr Bool input "require_reap_before_retirement" true
        enforceGcLockOrder := fieldOr Bool input "enforce_gc_lock_order" true }
    let pendingReap := fieldOr Nat input "pending_reap" 0
    let events ← (items input "steps").mapM parseEvent
    let m := Crucible.Authority.machineWith rules
    let (verdicts, finalState) := m.replay (Crucible.Authority.State.init pendingReap) events
    let vJson : Option Crucible.Authority.Refusal → Json
      | none => Json.mkObj [("accepted", Json.bool true)]
      | some r => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (refusalName r))]
    return Json.mkObj
      [("mode", Json.str "machine"),
       ("steps", listJson vJson verdicts),
       ("state", stateJson finalState)]
  | other => .error s!"unknown authority vector mode '{other}'"

/-- Vector commands exported by `Reference.Authority`. -/
def commands : List Reference.Command :=
  [("authority", run)]

/-! ## Live stateful `"authority"` `OracleModel` -/

private structure LiveAuthorityState where
  rules : Crucible.Authority.Rules
  attempts : List (String × Crucible.Authority.State)
  defaultState : Crucible.Authority.State

private def LiveAuthorityState.init (cfg : Json) : LiveAuthorityState where
  rules :=
    { requirePromotedForResume := fieldOr Bool cfg "require_promoted_for_resume" true
      forbidResumeApplyingGc := fieldOr Bool cfg "forbid_resume_applying_gc" true
      requireReapBeforeRetirement := fieldOr Bool cfg "require_reap_before_retirement" true
      enforceGcLockOrder := fieldOr Bool cfg "enforce_gc_lock_order" true }
  attempts := []
  defaultState := Crucible.Authority.State.init (fieldOr Nat cfg "pending_reap" 0)

private def LiveAuthorityState.toJson (s : LiveAuthorityState) : Json :=
  Json.mkObj
    [("default_state", stateJson s.defaultState),
     ("tracked_attempts", Json.num s.attempts.length)]

private def stepLiveAuthorityEvent (s : LiveAuthorityState) (ev : Json) :
    Except String (Bool × Option String × LiveAuthorityState) := do
  let kind ← field String ev "kind"
  let m := Crucible.Authority.machineWith s.rules
  match kind with
  | "authority_attempt_cas" =>
    let runId ← idToString ev "run_id"
    let attemptId ← idToString ev "attempt_id"
    let key := s!"{runId}:{attemptId}"
    let expected ← parseAttemptState (← field String ev "expected_state")
    let next ← parseAttemptState (← field String ev "next_state")
    let reportedAccepted ← field Bool ev "accepted"
    let cur := (s.attempts.lookup key).getD (Crucible.Authority.State.init 0)
    -- Choose the model event: resuming from a paused checkpoint uses `resumeFromCheckpoint`
    -- so the raw->promoted checkpoint gate is enforced.
    let modelEvent : Crucible.Authority.Event :=
      match expected, next with
      | .paused _, .running => .resumeFromCheckpoint
      | _, _ => .attemptCas cur.daemonEpoch expected next
    if !reportedAccepted then
      -- A rejected live CAS is valid iff it did not mutate state; refuse only if expected didn't mismatch
      -- or simply verify state stays unchanged when the live daemon refused the CAS.
      return (true, none, s)
    else
      if cur.attemptState != expected then
        return (false, some "cas_expected_state_mismatch", s)
      match m.attempt cur modelEvent with
      | (some r, _) => return (false, some (refusalName r), s)
      | (none, nextSt) =>
        let nextAttempts := setAssoc key nextSt s.attempts
        return (true, none, { s with attempts := nextAttempts, defaultState := nextSt })
  | other => .error s!"unknown live authority event kind '{other}'"

private def stepAbstractAuthorityEvent (s : LiveAuthorityState) (ev : Json) :
    Except String (Bool × Option String × LiveAuthorityState) := do
  let e ← parseEvent ev
  let m := Crucible.Authority.machineWith s.rules
  match m.attempt s.defaultState e with
  | (none, nextSt) => return (true, none, { s with defaultState := nextSt })
  | (some r, _) => return (false, some (refusalName r), s)

/-- Stateful oracle backend for `"authority"` (`required_channels: [lifecycle]`). -/
def oracleModel : Reference.Protocol.OracleModel where
  name := "authority"
  oracleId := "crucible-model/authority"
  oracleDigest := "crucible-model:v1:authority"
  requiredChannels := [{ channel := .lifecycle, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (LiveAuthorityState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (LiveAuthorityState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveAuthorityEvent st evJson
            else
              stepAbstractAuthorityEvent st evJson
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.Authority
