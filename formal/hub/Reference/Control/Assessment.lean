import Hub.Control.Assessment
import Reference.Control.Common

/-!
# Reference command `assessment`: package assessments

```text
input:  {"steps": [STEP, ...]}
STEP:   {"op": "admit-inventory", "registryId": N, "digest": S, "subjectCount": N, "now": N}
      | {"op": "create-scan", "scanId": S, "registryId": N, "inventoryId": N,
         "profiles": [PROFILE, ...], "idempotencyKey": S ?, "now": N}
      | {"op": "claim-scan", "registryId": N, "scanId": S, "now": N}
      | {"op": "fail-scan", "registryId": N, "scanId": S, "now": N}
      | {"op": "cancel-scan", "registryId": N, "scanId": S, "now": N}
      | {"op": "complete-scan", "registryId": N, "scanId": S, "digest": S,
         "freshnessTtl": N ?, "heads": [HEAD_UPDATE, ...], "findings": [FINDING, ...], "now": N}
      | {"op": "acknowledge-alert", "registryId": N, "alertId": S, "expectedRevision": N,
         "actor": S, "now": N}
      | {"op": "upsert-schedule", "scheduleId": S, "registryId": N, "name": S,
         "profiles": [PROFILE, ...], "intervalSeconds": N, "enabled": B ?, "now": N}
      | {"op": "advance-schedule", "registryId": N, "scheduleId": S, "expectedRevision": N,
         "scanId": S ?, "now": N}
      | {"op": "delete-schedule", "registryId": N, "scheduleId": S}
      | {"op": "create-disposition", "dispositionId": S, "registryId": N, "subjectRef": S,
         "advisoryId": S, "decision": DECISION, "expiresAt": N, "now": N}
      | {"op": "revoke-disposition", "registryId": N, "dispositionId": S, "now": N}
PROFILE:     "updates" | "vulnerabilities"
COVERAGE:    "complete" | "partial" | "stale" | "failed" | "unassessed"
DECISION:    "not-affected" | "mitigated" | "accepted-risk"
HEAD_UPDATE: {"subjectRef": S, "profile": PROFILE, "coverage": COVERAGE,
              "updateCount": N ?, "vulnCount": N ?}
FINDING:     {"subjectRef": S, "profile": PROFILE, "findingKey": S, "alertId": S}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "assessment_inventories": [...],
         "assessment_scans": [...],
         "assessment_heads": [...],
         "assessment_alerts": [...],
         "assessment_schedules": [...],
         "assessment_dispositions": [...]}
```

Replays package assessment transactions from the empty initial state through
`Hub.Control.Assessment.trace` and prints each verdict alongside the final
normalized tables. -/

open Lean

namespace Reference.Control

open Reference.Coordination (outcomeJson stringsJson strings)

namespace Assessment

open Hub.Control.Assessment

/-- The wire name of a refusal reason. -/
def refusalName : Refusal → String
  | .emptyProfiles => "emptyProfiles"
  | .noSuchInventory => "noSuchInventory"
  | .wrongRegistry => "wrongRegistry"
  | .duplicateScanId => "duplicateScanId"
  | .noSuchScan => "noSuchScan"
  | .scanNotQueued => "scanNotQueued"
  | .scanTerminal => "scanTerminal"
  | .scanNotRunning => "scanNotRunning"
  | .invalidHeadProfile => "invalidHeadProfile"
  | .duplicateHeadUpdate => "duplicateHeadUpdate"
  | .invalidFindingProfile => "invalidFindingProfile"
  | .duplicateFinding => "duplicateFinding"
  | .duplicateAlertId => "duplicateAlertId"
  | .noSuchAlert => "noSuchAlert"
  | .alertResolved => "alertResolved"
  | .staleAlertRevision => "staleAlertRevision"
  | .invalidScheduleInterval => "invalidScheduleInterval"
  | .duplicateScheduleId => "duplicateScheduleId"
  | .noSuchSchedule => "noSuchSchedule"
  | .scheduleDisabled => "scheduleDisabled"
  | .scheduleNotDue => "scheduleNotDue"
  | .staleScheduleRevision => "staleScheduleRevision"
  | .duplicateDispositionId => "duplicateDispositionId"
  | .invalidDispositionExpiry => "invalidDispositionExpiry"
  | .noSuchDisposition => "noSuchDisposition"
  | .dispositionAlreadyRevoked => "dispositionAlreadyRevoked"

/-- Wire name of an assessment profile. -/
def profileName : Profile → String
  | .updates => "updates"
  | .vulnerabilities => "vulnerabilities"

/-- Parses a wire profile name. -/
def parseProfile : String → Except String Profile
  | "updates" => .ok .updates
  | "vulnerabilities" => .ok .vulnerabilities
  | other => .error s!"unknown assessment profile: {other}"

/-- Wire name of a scan state. -/
def scanStateName : ScanState → String
  | .queued => "queued"
  | .running => "running"
  | .completed => "completed"
  | .failed => "failed"
  | .cancelled => "cancelled"

/-- Wire name of a coverage state. -/
def coverageName : CoverageState → String
  | .complete => "complete"
  | .partial_ => "partial"
  | .stale => "stale"
  | .failed => "failed"
  | .unassessed => "unassessed"

/-- Parses a wire coverage state. -/
def parseCoverage : String → Except String CoverageState
  | "complete" => .ok .complete
  | "partial" => .ok .partial_
  | "stale" => .ok .stale
  | "failed" => .ok .failed
  | "unassessed" => .ok .unassessed
  | other => .error s!"unknown coverage state: {other}"

/-- Wire name of an alert state. -/
def alertStateName : AlertState → String
  | .open_ => "open"
  | .acknowledged => "acknowledged"
  | .resolved => "resolved"

/-- Wire name of a disposition decision. -/
def decisionName : DispositionDecision → String
  | .notAffected => "not-affected"
  | .mitigated => "mitigated"
  | .acceptedRisk => "accepted-risk"

/-- Parses a wire disposition decision. -/
def parseDecision : String → Except String DispositionDecision
  | "not-affected" => .ok .notAffected
  | "mitigated" => .ok .mitigated
  | "accepted-risk" => .ok .acceptedRisk
  | other => .error s!"unknown disposition decision: {other}"

/-- Parses a `HeadUpdate` JSON object. -/
def parseHeadUpdate (j : Json) : Except String HeadUpdate := do
  let subjectRef ← field String j "subjectRef"
  let profile ← parseProfile (← field String j "profile")
  let coverage ← parseCoverage (← field String j "coverage")
  return {
    subjectRef := subjectRef
    profile := profile
    coverage := coverage
    updateCount := nat j "updateCount"
    vulnCount := nat j "vulnCount"
  }

/-- Parses a `Finding` JSON object. -/
def parseFinding (j : Json) : Except String Finding := do
  let subjectRef ← field String j "subjectRef"
  let profile ← parseProfile (← field String j "profile")
  let findingKey ← field String j "findingKey"
  let alertId ← field String j "alertId"
  return { subjectRef, profile, findingKey, alertId }

/-- Parses one assessment step from JSON. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "admit-inventory" =>
    return .admitInventory (nat j "registryId") (← field String j "digest")
      (nat j "subjectCount") (nat j "now")
  | "create-scan" =>
    let profiles ← (strings j "profiles").mapM parseProfile
    return .createScan (← field String j "scanId") (nat j "registryId") (nat j "inventoryId")
      profiles (fieldOpt String j "idempotencyKey") (nat j "now")
  | "claim-scan" =>
    return .claimScan (nat j "registryId") (← field String j "scanId") (nat j "now")
  | "fail-scan" =>
    return .failScan (nat j "registryId") (← field String j "scanId") (nat j "now")
  | "cancel-scan" =>
    return .cancelScan (nat j "registryId") (← field String j "scanId") (nat j "now")
  | "complete-scan" =>
    let heads ← (items j "heads").mapM parseHeadUpdate
    let findings ← (items j "findings").mapM parseFinding
    let ttl := fieldOr Nat j "freshnessTtl" defaultFreshnessTtl
    return .completeScan (nat j "registryId") (← field String j "scanId")
      (← field String j "digest") ttl heads findings (nat j "now")
  | "acknowledge-alert" =>
    return .acknowledgeAlert (nat j "registryId") (← field String j "alertId")
      (nat j "expectedRevision") (← field String j "actor") (nat j "now")
  | "upsert-schedule" =>
    let profiles ← (strings j "profiles").mapM parseProfile
    let enabled := fieldOr Bool j "enabled" true
    return .upsertSchedule (← field String j "scheduleId") (nat j "registryId")
      (← field String j "name") profiles (nat j "intervalSeconds") enabled (nat j "now")
  | "advance-schedule" =>
    return .advanceSchedule (nat j "registryId") (← field String j "scheduleId")
      (nat j "expectedRevision") (fieldOpt String j "scanId") (nat j "now")
  | "delete-schedule" =>
    return .deleteSchedule (nat j "registryId") (← field String j "scheduleId")
  | "create-disposition" =>
    let decision ← parseDecision (← field String j "decision")
    return .createDisposition (← field String j "dispositionId") (nat j "registryId")
      (← field String j "subjectRef") (← field String j "advisoryId") decision
      (nat j "expiresAt") (nat j "now")
  | "revoke-disposition" =>
    return .revokeDisposition (nat j "registryId") (← field String j "dispositionId") (nat j "now")
  | other => throw s!"unknown assessment step: {other}"

/-- Renders an inventory row as JSON. -/
def inventoryJson (i : Inventory) : Json :=
  Json.mkObj
    [("id", i.id),
     ("registry_id", i.registryId),
     ("inventory_digest", i.digest),
     ("revision", i.revision),
     ("subject_count", i.subjectCount),
     ("admitted_at", i.admittedAt)]

/-- Renders a scan row as JSON. -/
def scanJson (sc : Scan) : Json :=
  Json.mkObj
    [("scan_id", sc.scanId),
     ("registry_id", sc.registryId),
     ("inventory_id", sc.inventoryId),
     ("profiles", stringsJson (sc.profiles.map profileName)),
     ("state", scanStateName sc.state),
     ("idempotency_key", optJson Json.str sc.idempotencyKey),
     ("assessment_digest", optJson Json.str sc.digest),
     ("created_at", sc.createdAt),
     ("started_at", optJson (fun (n : Nat) => (n : Json)) sc.startedAt),
     ("completed_at", optJson (fun (n : Nat) => (n : Json)) sc.completedAt)]

/-- Renders a head row as JSON. -/
def headJson (h : Head) : Json :=
  Json.mkObj
    [("registry_id", h.key.registryId),
     ("subject_ref", h.key.subjectRef),
     ("profile", profileName h.key.profile),
     ("scan_id", h.scanId),
     ("assessment_digest", h.digest),
     ("coverage_state", coverageName h.coverage),
     ("update_count", h.updateCount),
     ("vulnerability_count", h.vulnCount),
     ("evaluated_at", h.evaluatedAt),
     ("expires_at", h.expiresAt)]

/-- Renders an alert row as JSON. -/
def alertJson (a : Alert) : Json :=
  Json.mkObj
    [("alert_id", a.alertId),
     ("registry_id", a.key.registryId),
     ("subject_ref", a.key.subjectRef),
     ("profile", profileName a.key.profile),
     ("finding_key", a.key.findingKey),
     ("state", alertStateName a.state),
     ("first_seen_at", a.firstSeenAt),
     ("last_seen_at", a.lastSeenAt),
     ("resolved_at", optJson (fun (n : Nat) => (n : Json)) a.resolvedAt),
     ("acknowledged_by", optJson Json.str a.acknowledgedBy),
     ("acknowledged_at", optJson (fun (n : Nat) => (n : Json)) a.acknowledgedAt),
     ("revision", a.revision),
     ("last_scan_id", a.lastScanId)]

/-- Renders a schedule row as JSON. -/
def scheduleJson (sc : Schedule) : Json :=
  Json.mkObj
    [("schedule_id", sc.scheduleId),
     ("registry_id", sc.registryId),
     ("name", sc.name),
     ("profiles", stringsJson (sc.profiles.map profileName)),
     ("interval_seconds", sc.intervalSeconds),
     ("enabled", Json.bool sc.enabled),
     ("next_due_at", sc.nextDueAt),
     ("last_run_at", optJson (fun (n : Nat) => (n : Json)) sc.lastRunAt),
     ("last_scan_id", optJson Json.str sc.lastScanId),
     ("revision", sc.revision),
     ("updated_at", sc.updatedAt)]

/-- Renders a disposition row as JSON. -/
def dispositionJson (d : Disposition) : Json :=
  Json.mkObj
    [("disposition_id", d.dispositionId),
     ("registry_id", d.registryId),
     ("subject_ref", d.subjectRef),
     ("advisory_id", d.advisoryId),
     ("decision", decisionName d.decision),
     ("expires_at", d.expiresAt),
     ("reviewed_at", d.reviewedAt),
     ("revoked_at", optJson (fun (n : Nat) => (n : Json)) d.revokedAt)]

/-- Replays assessment steps from the empty initial state. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace State.initial events
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("assessment_inventories", listJson inventoryJson final.inventories),
     ("assessment_scans", listJson scanJson final.scans),
     ("assessment_heads", listJson headJson final.heads),
     ("assessment_alerts", listJson alertJson final.alerts),
     ("assessment_schedules", listJson scheduleJson final.schedules),
     ("assessment_dispositions", listJson dispositionJson final.dispositions)]

/-- The single command exported by this module. -/
def command : Reference.Command := ("assessment", run)

/-- The command list this module adds to `hub-model`. -/
def commands : List Reference.Command := [command]

end Assessment

end Reference.Control
