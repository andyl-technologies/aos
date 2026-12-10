import Hub.Machine
import Hub.Base
import Hub.Sql.Guard

/-!
# Package assessments (Schema Generation 29)

Hub package assessments track admitted package inventories, asynchronous
assessment scans, materialized per-subject status heads, deduplicated alert
episodes, recurring assessment schedules, and time-bounded security
dispositions. This module specifies the normalized database state machine
(`migration-0020-package-assessment.sql`, `aos-hub-db/src/db/assessment.rs`),
its SQL guard backings, its invariants, safety and liveness theorems, and
necessity counterexamples showing what breaks when each guard is weakened.

## State and lifecycle

* **Inventories** (`assessment_inventories`) are content-addressed per
  registry by `(registry_id, inventory_digest)`. Admitting an already-known
  digest is an idempotent no-op; admitting a new digest allocates a strictly
  greater per-registry `revision > 0`.
* **Scans** (`assessment_scans`) pin one inventory of the same registry and a
  non-empty profile set (`updates`, `vulnerabilities`). Optional
  `(registry_id, idempotency_key)` deduplicates scan creation. A scan moves
  from `queued` to `running` (`claimScan`), then to a terminal state
  (`completed`, `failed`, or `cancelled`); `queued` scans may also fail or be
  cancelled directly. Once terminal, a scan never changes state.
* **Heads** (`assessment_heads`) hold the latest per-`(registry_id,
  subject_ref, profile)` evaluation committed atomically by `completeScan`,
  with `expires_at = now + max(freshness_ttl, 60)` so `evaluated_at <
  expires_at`. Every head profile must belong to the completing scan's
  requested profiles.
* **Alerts** (`assessment_alerts`) deduplicate findings by
  `(registry_id, subject_ref, profile, finding_key)`. During `completeScan`,
  vulnerability findings covered by an active (non-revoked and unexpired at
  `now`) disposition are suppressed before reconciliation. Present active
  findings open new alerts (revision 1), refresh open/acknowledged alerts, or
  reopen resolved alerts (incrementing `revision`). Absent open/acknowledged
  alerts are auto-resolved **only** when `(subject_ref, profile)` achieved
  `complete` coverage in that scan; `partial`, `stale`, `failed`, or
  `unassessed` coverage never resolves an alert. Maintainer acknowledgement
  uses optimistic concurrency on `expected_revision` and is refused on
  `resolved` alerts.
* **Schedules** (`assessment_schedules`) enforce `300 ≤ interval_seconds ≤
  2_592_000`, non-empty profiles, unique `(registry_id, name)`, and
  compare-and-swap on `expected_revision` when advancing due slots.
* **Dispositions** (`assessment_dispositions`) require `reviewed_at <
  expires_at`, are active at `now` iff `revoked_at = none ∧ now < expires_at`,
  and may be revoked once.

## What backs each guard

`guards` declares the database backing for every transition guard and
`guards_backed` verifies that no guard relies on an unprotected snapshot read.

## Theorems

* `check_sound`, `check_complete`, `trace_reaches`, `guards_backed`.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the full structural and provenance
  invariant holds in every reachable state.
* `inventory_revision_monotonic`, `inventory_admit_idempotent`: per-registry
  inventory revisions strictly increase on new digests and repeat idempotently
  on known digests.
* `scan_idempotent_per_registry_key`: scan creation with an existing
  `(registry_id, idempotency_key)` is a no-op and at most one scan exists per
  key in a registry.
* `scan_terminal_final`: completed, failed, and cancelled scans never change
  state and refuse all further lifecycle transitions.
* `heads_only_from_completed_scans`: every materialized head comes from a
  completed scan of the same registry and satisfies `evaluatedAt < expiresAt`.
* `partial_coverage_never_resolves_alert`: a scan without `complete` coverage
  for an alert's `(subject_ref, profile)` never auto-resolves that alert.
* `active_disposition_resolves_alert`: an active disposition suppresses the
  matching vulnerability finding so a complete scan resolves the alert.
* `expired_or_revoked_disposition_inactive`: expired or revoked dispositions
  are inactive and do not suppress vulnerability findings.
* `acknowledge_refused_when_resolved_or_stale`: acknowledging a resolved alert
  or supplying a stale revision is always refused.
* `schedule_interval_and_rev_preserved`: schedule interval bounds and positive
  revisions hold across every reachable state, and advancing bumps the revision
  to fence duplicate dispatchers.
* `scan_can_terminate`, `alert_can_resolve`, `disposition_can_revoke`,
  `schedule_can_delete`: every live entity has a reachable exit.
* Necessity counterexamples (`ResolveOnPartialCoverage`,
  `UncheckedAlertAckRevision`, `CompleteWithoutRunning`,
  `ExpiredDispositionStillSuppresses`, `DuplicateScanIdempotencyKey`,
  `UnboundedScheduleInterval`): concrete `Star` runs showing the violation
  reachable when each rule is dropped.
-/

namespace Hub.Control.Assessment

open Hub

/-! ## Constants -/

/-- Minimum recurring schedule interval in seconds (5 minutes). -/
def minScheduleInterval : Nat := 300

/-- Maximum recurring schedule interval in seconds (30 days). -/
def maxScheduleInterval : Nat := 2592000

/-- Minimum head freshness TTL in seconds (1 minute). -/
def minFreshnessTtl : Nat := 60

/-- Default head freshness TTL in seconds (24 hours). -/
def defaultFreshnessTtl : Nat := 86400

/-! ## Domain types -/

/-- Assessment profile evaluated by a scan or recurring schedule. -/
inductive Profile where
  | updates
  | vulnerabilities
  deriving DecidableEq, Repr

/-- Lifecycle state of an assessment scan. -/
inductive ScanState where
  | queued
  | running
  | completed
  | failed
  | cancelled
  deriving DecidableEq, Repr

/-- Whether a scan state is terminal. -/
def ScanState.isTerminal : ScanState → Bool
  | .completed | .failed | .cancelled => true
  | .queued | .running => false

/-- Evaluation coverage status for a subject and profile. -/
inductive CoverageState where
  | complete
  | partial_
  | stale
  | failed
  | unassessed
  deriving DecidableEq, Repr

/-- Lifecycle state of an assessment alert episode. -/
inductive AlertState where
  | open_
  | acknowledged
  | resolved
  deriving DecidableEq, Repr

/-- Reviewed security disposition decision. -/
inductive DispositionDecision where
  | notAffected
  | mitigated
  | acceptedRisk
  deriving DecidableEq, Repr

/-- Admitted subject inventory snapshot for one registry. -/
structure Inventory where
  /-- Surrogate inventory row identity. -/
  id : Nat
  /-- Owning registry identity. -/
  registryId : Nat
  /-- Canonical inventory digest. -/
  digest : String
  /-- Strictly monotonic per-registry revision (`> 0`). -/
  revision : Nat
  /-- Number of subjects declared in the inventory. -/
  subjectCount : Nat
  /-- Admission timestamp. -/
  admittedAt : Time
  deriving DecidableEq, Repr

/-- Durable package assessment scan operation. -/
structure Scan where
  /-- Stable scan identity. -/
  scanId : String
  /-- Owning registry identity. -/
  registryId : Nat
  /-- Pinned inventory row identity in the same registry. -/
  inventoryId : Nat
  /-- Non-empty deduplicated list of requested profiles. -/
  profiles : List Profile
  /-- Current lifecycle state. -/
  state : ScanState
  /-- Optional caller-supplied per-registry idempotency key. -/
  idempotencyKey : Option String
  /-- Canonical assessment digest once completed. -/
  digest : Option String
  /-- Creation timestamp. -/
  createdAt : Time
  /-- Execution start timestamp once claimed. -/
  startedAt : Option Time
  /-- Terminal completion timestamp. -/
  completedAt : Option Time
  deriving DecidableEq, Repr

/-- Composite primary key of a materialized assessment head. -/
structure HeadKey where
  registryId : Nat
  subjectRef : String
  profile : Profile
  deriving DecidableEq, Repr

/-- Latest materialized per-subject, per-profile status row. -/
structure Head where
  key : HeadKey
  scanId : String
  digest : String
  coverage : CoverageState
  updateCount : Nat
  vulnCount : Nat
  evaluatedAt : Time
  expiresAt : Time
  deriving DecidableEq, Repr

/-- Deduplication key of an assessment alert episode. -/
structure AlertKey where
  registryId : Nat
  subjectRef : String
  profile : Profile
  findingKey : String
  deriving DecidableEq, Repr

/-- Durable assessment alert episode. -/
structure Alert where
  alertId : String
  key : AlertKey
  state : AlertState
  firstSeenAt : Time
  lastSeenAt : Time
  resolvedAt : Option Time
  acknowledgedBy : Option String
  acknowledgedAt : Option Time
  revision : Nat
  lastScanId : String
  deriving DecidableEq, Repr

/-- Durable recurring assessment schedule. -/
structure Schedule where
  scheduleId : String
  registryId : Nat
  name : String
  profiles : List Profile
  intervalSeconds : Nat
  enabled : Bool
  nextDueAt : Time
  lastRunAt : Option Time
  lastScanId : Option String
  revision : Nat
  updatedAt : Time
  deriving DecidableEq, Repr

/-- Time-bounded security disposition for a `(registry, subject, advisory)`. -/
structure Disposition where
  dispositionId : String
  registryId : Nat
  subjectRef : String
  advisoryId : String
  decision : DispositionDecision
  expiresAt : Time
  reviewedAt : Time
  revokedAt : Option Time
  deriving DecidableEq, Repr

/-- Whether a disposition is active at `now`: not revoked and strictly before
its exclusive expiry timestamp. -/
def Disposition.activeAt (d : Disposition) (now : Time) : Bool :=
  d.revokedAt.isNone && decide (now < d.expiresAt)

/-- One head upsert submitted in `completeScan`. -/
structure HeadUpdate where
  subjectRef : String
  profile : Profile
  coverage : CoverageState
  updateCount : Nat
  vulnCount : Nat
  deriving DecidableEq, Repr

/-- One finding reported by `completeScan`. -/
structure Finding where
  subjectRef : String
  profile : Profile
  findingKey : String
  alertId : String
  deriving DecidableEq, Repr

/-- Complete state of the assessment subsystem across registries. -/
structure State where
  nextInventoryId : Nat
  inventories : List Inventory
  scans : List Scan
  heads : List Head
  alerts : List Alert
  schedules : List Schedule
  dispositions : List Disposition
  deriving DecidableEq, Repr

/-- Empty initial state; surrogate inventory IDs start at 1. -/
def State.initial : State :=
  { nextInventoryId := 1
    inventories := []
    scans := []
    heads := []
    alerts := []
    schedules := []
    dispositions := [] }

/-! ## Events -/

/-- Atomic database transactions of the package assessment protocol. -/
inductive Event where
  | admitInventory (registryId : Nat) (digest : String) (subjectCount : Nat) (now : Time)
  | createScan (scanId : String) (registryId : Nat) (inventoryId : Nat) (profiles : List Profile)
      (idempotencyKey : Option String) (now : Time)
  | claimScan (registryId : Nat) (scanId : String) (now : Time)
  | failScan (registryId : Nat) (scanId : String) (now : Time)
  | cancelScan (registryId : Nat) (scanId : String) (now : Time)
  | completeScan (registryId : Nat) (scanId : String) (digest : String) (freshnessTtl : Nat)
      (heads : List HeadUpdate) (findings : List Finding) (now : Time)
  | acknowledgeAlert (registryId : Nat) (alertId : String) (expectedRevision : Nat) (actor : String)
      (now : Time)
  | upsertSchedule (scheduleId : String) (registryId : Nat) (name : String)
      (profiles : List Profile) (intervalSeconds : Nat) (enabled : Bool) (now : Time)
  | advanceSchedule (registryId : Nat) (scheduleId : String) (expectedRevision : Nat)
      (scanId : Option String) (now : Time)
  | deleteSchedule (registryId : Nat) (scheduleId : String)
  | createDisposition (dispositionId : String) (registryId : Nat) (subjectRef : String)
      (advisoryId : String) (decision : DispositionDecision) (expiresAt : Time) (now : Time)
  | revokeDisposition (registryId : Nat) (dispositionId : String) (now : Time)
  deriving DecidableEq, Repr

/-! ## Lookups and pure helpers -/

/-- Deduplicates a list of profiles preserving order. -/
def dedupProfiles : List Profile → List Profile
  | [] => []
  | p :: rest =>
    let tail := dedupProfiles rest
    if p ∈ tail then tail else p :: tail

/-- Deduplicating a non-empty profile list keeps it non-empty. -/
theorem dedupProfiles_nonempty {ps : List Profile} (hne : ps ≠ []) : dedupProfiles ps ≠ [] := by
  induction ps with
  | nil => exact absurd rfl hne
  | cons p rest ih =>
    cases rest with
    | nil => simp [dedupProfiles]
    | cons q qs =>
      have htail := ih (by simp)
      rw [dedupProfiles]
      split
      · exact htail
      · simp

/-- Lookup inventory by surrogate ID. -/
def State.findInventoryById (s : State) (id : Nat) : Option Inventory :=
  s.inventories.find? fun i => decide (i.id = id)

/-- Lookup inventory by `(registryId, digest)`. -/
def State.findInventoryByDigest (s : State) (registryId : Nat) (digest : String) :
    Option Inventory :=
  s.inventories.find? fun i => decide (i.registryId = registryId) && decide (i.digest = digest)

/-- Maximum inventory revision currently stored for `registryId` (0 if none). -/
def maxInventoryRevision (inventories : List Inventory) (registryId : Nat) : Nat :=
  inventories.foldl
    (fun acc i => if i.registryId = registryId then max acc i.revision else acc) 0

/-- Next strictly greater inventory revision for `registryId`. -/
def nextInventoryRevision (s : State) (registryId : Nat) : Nat :=
  maxInventoryRevision s.inventories registryId + 1

/-- Lookup scan by primary key `scanId`. -/
def State.findScan (s : State) (scanId : String) : Option Scan :=
  s.scans.find? fun sc => decide (sc.scanId = scanId)

/-- Lookup scan by `(registryId, idempotencyKey)`. -/
def State.findScanByKey (s : State) (registryId : Nat) (key : String) : Option Scan :=
  s.scans.find? fun sc =>
    decide (sc.registryId = registryId) && decide (sc.idempotencyKey = some key)

/-- Lookup head by composite key. -/
def State.findHead (s : State) (key : HeadKey) : Option Head :=
  s.heads.find? fun h => decide (h.key = key)

/-- Lookup alert by primary key `alertId`. -/
def State.findAlert (s : State) (alertId : String) : Option Alert :=
  s.alerts.find? fun a => decide (a.alertId = alertId)

/-- Lookup alert by deduplication key. -/
def State.findAlertByKey (s : State) (key : AlertKey) : Option Alert :=
  s.alerts.find? fun a => decide (a.key = key)

/-- Lookup schedule by primary key `scheduleId`. -/
def State.findSchedule (s : State) (scheduleId : String) : Option Schedule :=
  s.schedules.find? fun sc => decide (sc.scheduleId = scheduleId)

/-- Lookup schedule by `(registryId, name)`. -/
def State.findScheduleByName (s : State) (registryId : Nat) (name : String) : Option Schedule :=
  s.schedules.find? fun sc => decide (sc.registryId = registryId) && decide (sc.name = name)

/-- Lookup disposition by primary key `dispositionId`. -/
def State.findDisposition (s : State) (dispositionId : String) : Option Disposition :=
  s.dispositions.find? fun d => decide (d.dispositionId = dispositionId)

/-- Whether a list has no duplicate keys under `keyOf`. -/
def distinctBy {α β : Type} [DecidableEq β] (keyOf : α → β) : List α → Bool
  | [] => true
  | x :: rest => !rest.any (fun y => decide (keyOf y = keyOf x)) && distinctBy keyOf rest

/-- Whether an active disposition suppresses `(registryId, subjectRef, advisoryId)` at `now`. -/
def hasActiveDisposition (disps : List Disposition) (registryId : Nat)
    (subjectRef advisoryId : String) (now : Time) : Bool :=
  disps.any fun d =>
    decide (d.registryId = registryId) &&
    decide (d.subjectRef = subjectRef) &&
    decide (d.advisoryId = advisoryId) &&
    d.activeAt now

/-- Whether a finding remains active after filtering vulnerability findings by
active dispositions at `now`. -/
def findingActive (disps : List Disposition) (registryId : Nat) (now : Time) (f : Finding) : Bool :=
  match f.profile with
  | .vulnerabilities => !hasActiveDisposition disps registryId f.subjectRef f.findingKey now
  | .updates => true

/-- Findings that survive active disposition suppression at `now`. -/
def activeFindings (s : State) (registryId : Nat) (now : Time) (findings : List Finding) :
    List Finding :=
  findings.filter (findingActive s.dispositions registryId now)

/-- Findings that will insert brand-new alert rows (their key is not yet in `s.alerts`). -/
def newFindings (s : State) (registryId : Nat) (now : Time) (findings : List Finding) :
    List Finding :=
  (activeFindings s registryId now findings).filter fun f =>
    (s.findAlertByKey ⟨registryId, f.subjectRef, f.profile, f.findingKey⟩).isNone

/-- Whether every newly inserted alert gets a fresh, distinct `alertId`. -/
def newAlertIdsFresh (s : State) (registryId : Nat) (now : Time) (findings : List Finding) : Bool :=
  let fresh := newFindings s registryId now findings
  fresh.all (fun f => (s.findAlert f.alertId).isNone) && distinctBy (·.alertId) fresh

/-- Whether `heads` records `complete` coverage for `(subjectRef, profile)`. -/
def hasCompleteCoverage (heads : List HeadUpdate) (subjectRef : String) (profile : Profile) :
    Bool :=
  heads.any fun h =>
    decide (h.subjectRef = subjectRef) &&
    decide (h.profile = profile) &&
    decide (h.coverage = .complete)

/-- Effective head expiry timestamp: `now + max freshnessTtl minFreshnessTtl`. -/
def headExpiresAt (now freshnessTtl : Nat) : Time :=
  now + max freshnessTtl minFreshnessTtl

/-- Upserts a batch of validated head updates for a completed scan. -/
def upsertHeads (old : List Head) (registryId : Nat) (scanId digest : String)
    (now expiresAt : Time) (updates : List HeadUpdate) : List Head :=
  let updatedKeys := updates.map fun u => (⟨registryId, u.subjectRef, u.profile⟩ : HeadKey)
  let kept := old.filter fun h => !updatedKeys.contains h.key
  let added := updates.map fun u =>
    { key := ⟨registryId, u.subjectRef, u.profile⟩
      scanId := scanId
      digest := digest
      coverage := u.coverage
      updateCount := u.updateCount
      vulnCount := u.vulnCount
      evaluatedAt := now
      expiresAt := expiresAt }
  kept ++ added

/-- Reconciles one existing alert row during `completeScan`. -/
def reconcileExistingAlert (registryId : Nat) (scanId : String) (now : Time)
    (heads : List HeadUpdate) (activeKeys : List AlertKey) (a : Alert) : Alert :=
  if a.key.registryId ≠ registryId then
    a
  else if activeKeys.contains a.key then
    if a.state = .resolved then
      { a with
        state := .open_
        lastSeenAt := now
        resolvedAt := none
        acknowledgedBy := none
        acknowledgedAt := none
        revision := a.revision + 1
        lastScanId := scanId }
    else
      { a with
        lastSeenAt := now
        lastScanId := scanId }
  else if a.state ≠ .resolved ∧ hasCompleteCoverage heads a.key.subjectRef a.key.profile = true then
    { a with
      state := .resolved
      resolvedAt := some now
      revision := a.revision + 1
      lastScanId := scanId }
  else
    a

/-- Reconciles existing alerts and opens newly observed findings for `completeScan`. -/
def reconcileAlerts (s : State) (registryId : Nat) (scanId : String) (now : Time)
    (heads : List HeadUpdate) (findings : List Finding) : List Alert :=
  let active := activeFindings s registryId now findings
  let activeKeys := active.map fun f =>
    (⟨registryId, f.subjectRef, f.profile, f.findingKey⟩ : AlertKey)
  let updated := s.alerts.map (reconcileExistingAlert registryId scanId now heads activeKeys)
  let opened := (newFindings s registryId now findings).map fun f =>
    { alertId := f.alertId
      key := ⟨registryId, f.subjectRef, f.profile, f.findingKey⟩
      state := .open_
      firstSeenAt := now
      lastSeenAt := now
      resolvedAt := none
      acknowledgedBy := none
      acknowledgedAt := none
      revision := 1
      lastScanId := scanId }
  updated ++ opened

/-! ## Transition relation -/

/-- Guard saying when an assessment event is allowed in state `s`. -/
def Allowed (s : State) : Event → Prop
  | .admitInventory _ _ _ _ => True
  | .createScan scanId registryId inventoryId profiles idempotencyKey _ =>
    profiles ≠ [] ∧
    (∃ inv, s.findInventoryById inventoryId = some inv ∧ inv.registryId = registryId) ∧
    match idempotencyKey with
    | some key => (s.findScanByKey registryId key).isSome = true ∨ s.findScan scanId = none
    | none => s.findScan scanId = none
  | .claimScan registryId scanId _ =>
    ∃ sc, s.findScan scanId = some sc ∧ sc.registryId = registryId ∧ sc.state = .queued
  | .failScan registryId scanId _ =>
    ∃ sc, s.findScan scanId = some sc ∧ sc.registryId = registryId ∧
      (sc.state = .queued ∨ sc.state = .running)
  | .cancelScan registryId scanId _ =>
    ∃ sc, s.findScan scanId = some sc ∧ sc.registryId = registryId ∧
      (sc.state = .queued ∨ sc.state = .running)
  | .completeScan registryId scanId _ _ heads findings now =>
    ∃ sc, s.findScan scanId = some sc ∧ sc.registryId = registryId ∧ sc.state = .running ∧
      heads.all (fun h => sc.profiles.contains h.profile) = true ∧
      distinctBy (fun h => (h.subjectRef, h.profile)) heads = true ∧
      findings.all (fun f => sc.profiles.contains f.profile) = true ∧
      distinctBy (fun f => (f.subjectRef, f.profile, f.findingKey)) findings = true ∧
      newAlertIdsFresh s registryId now findings = true
  | .acknowledgeAlert registryId alertId expectedRevision _ _ =>
    ∃ a, s.findAlert alertId = some a ∧ a.key.registryId = registryId ∧
      a.state ≠ .resolved ∧ a.revision = expectedRevision
  | .upsertSchedule scheduleId registryId name profiles intervalSeconds _ _ =>
    profiles ≠ [] ∧
    minScheduleInterval ≤ intervalSeconds ∧ intervalSeconds ≤ maxScheduleInterval ∧
    ((s.findScheduleByName registryId name).isSome = true ∨ s.findSchedule scheduleId = none)
  | .advanceSchedule registryId scheduleId expectedRevision _ now =>
    ∃ sc, s.findSchedule scheduleId = some sc ∧ sc.registryId = registryId ∧
      sc.enabled = true ∧ sc.nextDueAt ≤ now ∧ sc.revision = expectedRevision
  | .deleteSchedule registryId scheduleId =>
    ∃ sc, s.findSchedule scheduleId = some sc ∧ sc.registryId = registryId
  | .createDisposition dispositionId _ _ _ _ expiresAt now =>
    s.findDisposition dispositionId = none ∧ now < expiresAt
  | .revokeDisposition registryId dispositionId _ =>
    ∃ d, s.findDisposition dispositionId = some d ∧ d.registryId = registryId ∧
      d.revokedAt = none

/-- Decides `∃ x, o = some x ∧ p x` whenever `p` is decidable. -/
private def decOptExists {α : Type} (o : Option α) (p : α → Prop) [∀ x, Decidable (p x)] :
    Decidable (∃ x, o = some x ∧ p x) :=
  match o with
  | none => isFalse (by rintro ⟨_, h, _⟩; cases h)
  | some x =>
    if hx : p x then isTrue ⟨x, rfl, hx⟩
    else isFalse (by rintro ⟨y, hy, hpy⟩; cases hy; exact hx hpy)

/-- Decidability of `Allowed`. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e with
  | admitInventory _ _ _ _ => exact isTrue trivial
  | createScan scanId registryId inventoryId profiles idempotencyKey _ =>
    unfold Allowed
    haveI : Decidable (∃ inv, s.findInventoryById inventoryId = some inv ∧ inv.registryId = registryId) :=
      decOptExists (s.findInventoryById inventoryId) (fun inv => inv.registryId = registryId)
    cases idempotencyKey <;> infer_instance
  | claimScan registryId scanId _ =>
    exact decOptExists (s.findScan scanId) (fun sc => sc.registryId = registryId ∧ sc.state = .queued)
  | failScan registryId scanId _ =>
    exact decOptExists (s.findScan scanId)
      (fun sc => sc.registryId = registryId ∧ (sc.state = .queued ∨ sc.state = .running))
  | cancelScan registryId scanId _ =>
    exact decOptExists (s.findScan scanId)
      (fun sc => sc.registryId = registryId ∧ (sc.state = .queued ∨ sc.state = .running))
  | completeScan registryId scanId _ _ heads findings now =>
    exact decOptExists (s.findScan scanId) fun sc =>
      sc.registryId = registryId ∧ sc.state = .running ∧
      heads.all (fun h => sc.profiles.contains h.profile) = true ∧
      distinctBy (fun h => (h.subjectRef, h.profile)) heads = true ∧
      findings.all (fun f => sc.profiles.contains f.profile) = true ∧
      distinctBy (fun f => (f.subjectRef, f.profile, f.findingKey)) findings = true ∧
      newAlertIdsFresh s registryId now findings = true
  | acknowledgeAlert registryId alertId expectedRevision _ _ =>
    exact decOptExists (s.findAlert alertId) fun a =>
      a.key.registryId = registryId ∧ a.state ≠ .resolved ∧ a.revision = expectedRevision
  | upsertSchedule _ _ _ _ _ _ _ =>
    unfold Allowed; infer_instance
  | advanceSchedule registryId scheduleId expectedRevision _ now =>
    exact decOptExists (s.findSchedule scheduleId) fun sc =>
      sc.registryId = registryId ∧ sc.enabled = true ∧ sc.nextDueAt ≤ now ∧
      sc.revision = expectedRevision
  | deleteSchedule registryId scheduleId =>
    exact decOptExists (s.findSchedule scheduleId) (fun sc => sc.registryId = registryId)
  | createDisposition _ _ _ _ _ _ _ =>
    unfold Allowed; infer_instance
  | revokeDisposition registryId dispositionId _ =>
    exact decOptExists (s.findDisposition dispositionId)
      (fun d => d.registryId = registryId ∧ d.revokedAt = none)

/-- Total state transition function applying an event. -/
def apply (s : State) : Event → State
  | .admitInventory registryId digest subjectCount now =>
    match s.findInventoryByDigest registryId digest with
    | some _ => s
    | none =>
      let inv : Inventory :=
        { id := s.nextInventoryId
          registryId := registryId
          digest := digest
          revision := nextInventoryRevision s registryId
          subjectCount := subjectCount
          admittedAt := now }
      { s with
        nextInventoryId := s.nextInventoryId + 1
        inventories := s.inventories ++ [inv] }
  | .createScan scanId registryId inventoryId profiles idempotencyKey now =>
    match idempotencyKey with
    | some key =>
      match s.findScanByKey registryId key with
      | some _ => s
      | none =>
        let sc : Scan :=
          { scanId := scanId
            registryId := registryId
            inventoryId := inventoryId
            profiles := dedupProfiles profiles
            state := .queued
            idempotencyKey := some key
            digest := none
            createdAt := now
            startedAt := none
            completedAt := none }
        { s with scans := s.scans ++ [sc] }
    | none =>
      let sc : Scan :=
        { scanId := scanId
          registryId := registryId
          inventoryId := inventoryId
          profiles := dedupProfiles profiles
          state := .queued
          idempotencyKey := none
          digest := none
          createdAt := now
          startedAt := none
          completedAt := none }
      { s with scans := s.scans ++ [sc] }
  | .claimScan _ scanId now =>
    { s with
      scans := s.scans.map fun sc =>
        if sc.scanId = scanId then { sc with state := .running, startedAt := some now } else sc }
  | .failScan _ scanId now =>
    { s with
      scans := s.scans.map fun sc =>
        if sc.scanId = scanId then { sc with state := .failed, completedAt := some now } else sc }
  | .cancelScan _ scanId now =>
    { s with
      scans := s.scans.map fun sc =>
        if sc.scanId = scanId then { sc with state := .cancelled, completedAt := some now }
        else sc }
  | .completeScan registryId scanId digest freshnessTtl heads findings now =>
    let expiresAt := headExpiresAt now freshnessTtl
    { s with
      scans := s.scans.map fun sc =>
        if sc.scanId = scanId then
          { sc with state := .completed, digest := some digest, completedAt := some now }
        else sc
      heads := upsertHeads s.heads registryId scanId digest now expiresAt heads
      alerts := reconcileAlerts s registryId scanId now heads findings }
  | .acknowledgeAlert _ alertId _ actor now =>
    { s with
      alerts := s.alerts.map fun a =>
        if a.alertId = alertId then
          { a with
            state := .acknowledged
            acknowledgedBy := some actor
            acknowledgedAt := some now
            revision := a.revision + 1 }
        else a }
  | .upsertSchedule scheduleId registryId name profiles intervalSeconds enabled now =>
    let deduped := dedupProfiles profiles
    let nextDue := now + intervalSeconds
    match s.findScheduleByName registryId name with
    | some existing =>
      { s with
        schedules := s.schedules.map fun sc =>
          if sc.scheduleId = existing.scheduleId then
            { sc with
              profiles := deduped
              intervalSeconds := intervalSeconds
              enabled := enabled
              nextDueAt := nextDue
              revision := sc.revision + 1
              updatedAt := now }
          else sc }
    | none =>
      let sc : Schedule :=
        { scheduleId := scheduleId
          registryId := registryId
          name := name
          profiles := deduped
          intervalSeconds := intervalSeconds
          enabled := enabled
          nextDueAt := nextDue
          lastRunAt := none
          lastScanId := none
          revision := 1
          updatedAt := now }
      { s with schedules := s.schedules ++ [sc] }
  | .advanceSchedule _ scheduleId _ scanId now =>
    { s with
      schedules := s.schedules.map fun sc =>
        if sc.scheduleId = scheduleId then
          { sc with
            nextDueAt := now + sc.intervalSeconds
            lastRunAt := some now
            lastScanId := scanId
            revision := sc.revision + 1
            updatedAt := now }
        else sc }
  | .deleteSchedule _ scheduleId =>
    { s with schedules := s.schedules.filter fun sc => decide (sc.scheduleId ≠ scheduleId) }
  | .createDisposition dispositionId registryId subjectRef advisoryId decision expiresAt now =>
    let d : Disposition :=
      { dispositionId := dispositionId
        registryId := registryId
        subjectRef := subjectRef
        advisoryId := advisoryId
        decision := decision
        expiresAt := expiresAt
        reviewedAt := now
        revokedAt := none }
    { s with dispositions := s.dispositions ++ [d] }
  | .revokeDisposition _ dispositionId now =>
    { s with
      dispositions := s.dispositions.map fun d =>
        if d.dispositionId = dispositionId then { d with revokedAt := some now } else d }

/-- One step of the assessment protocol. -/
abbrev Step : State → State → Prop :=
  StepOf Allowed apply

/-! ## Executable check and refusal reasons -/

/-- Named reason why an event is refused. -/
inductive Refusal where
  | emptyProfiles
  | noSuchInventory
  | wrongRegistry
  | duplicateScanId
  | noSuchScan
  | scanNotQueued
  | scanTerminal
  | scanNotRunning
  | invalidHeadProfile
  | duplicateHeadUpdate
  | invalidFindingProfile
  | duplicateFinding
  | duplicateAlertId
  | noSuchAlert
  | alertResolved
  | staleAlertRevision
  | invalidScheduleInterval
  | duplicateScheduleId
  | noSuchSchedule
  | scheduleDisabled
  | scheduleNotDue
  | staleScheduleRevision
  | duplicateDispositionId
  | invalidDispositionExpiry
  | noSuchDisposition
  | dispositionAlreadyRevoked
  deriving DecidableEq, Repr

/-- First failing condition for a refused event. -/
def reason (s : State) : Event → Refusal
  | .admitInventory _ _ _ _ => .emptyProfiles
  | .createScan _ registryId inventoryId profiles _ _ =>
    if profiles.isEmpty then .emptyProfiles
    else match s.findInventoryById inventoryId with
      | none => .noSuchInventory
      | some inv =>
        if inv.registryId ≠ registryId then .wrongRegistry
        else .duplicateScanId
  | .claimScan registryId scanId _ =>
    match s.findScan scanId with
    | none => .noSuchScan
    | some sc =>
      if sc.registryId ≠ registryId then .wrongRegistry
      else .scanNotQueued
  | .failScan registryId scanId _ =>
    match s.findScan scanId with
    | none => .noSuchScan
    | some sc =>
      if sc.registryId ≠ registryId then .wrongRegistry
      else .scanTerminal
  | .cancelScan registryId scanId _ =>
    match s.findScan scanId with
    | none => .noSuchScan
    | some sc =>
      if sc.registryId ≠ registryId then .wrongRegistry
      else .scanTerminal
  | .completeScan registryId scanId _ _ heads findings _ =>
    match s.findScan scanId with
    | none => .noSuchScan
    | some sc =>
      if sc.registryId ≠ registryId then .wrongRegistry
      else if sc.state ≠ .running then .scanNotRunning
      else if !heads.all (fun h => sc.profiles.contains h.profile) then .invalidHeadProfile
      else if !distinctBy (fun h => (h.subjectRef, h.profile)) heads then .duplicateHeadUpdate
      else if !findings.all (fun f => sc.profiles.contains f.profile) then .invalidFindingProfile
      else if !distinctBy (fun f => (f.subjectRef, f.profile, f.findingKey)) findings then
        .duplicateFinding
      else .duplicateAlertId
  | .acknowledgeAlert registryId alertId _ _ _ =>
    match s.findAlert alertId with
    | none => .noSuchAlert
    | some a =>
      if a.key.registryId ≠ registryId then .wrongRegistry
      else if a.state = .resolved then .alertResolved
      else .staleAlertRevision
  | .upsertSchedule _ _ _ profiles intervalSeconds _ _ =>
    if profiles.isEmpty then .emptyProfiles
    else if !(minScheduleInterval ≤ intervalSeconds ∧ intervalSeconds ≤ maxScheduleInterval) then
      .invalidScheduleInterval
    else .duplicateScheduleId
  | .advanceSchedule registryId scheduleId _ _ now =>
    match s.findSchedule scheduleId with
    | none => .noSuchSchedule
    | some sc =>
      if sc.registryId ≠ registryId then .wrongRegistry
      else if !sc.enabled then .scheduleDisabled
      else if !(sc.nextDueAt ≤ now) then .scheduleNotDue
      else .staleScheduleRevision
  | .deleteSchedule _ scheduleId =>
    match s.findSchedule scheduleId with
    | none => .noSuchSchedule
    | some _ => .wrongRegistry
  | .createDisposition dispositionId _ _ _ _ _ _ =>
    if (s.findDisposition dispositionId).isSome then .duplicateDispositionId
    else .invalidDispositionExpiry
  | .revokeDisposition registryId dispositionId _ =>
    match s.findDisposition dispositionId with
    | none => .noSuchDisposition
    | some d =>
      if d.registryId ≠ registryId then .wrongRegistry
      else .dispositionAlreadyRevoked

/-- Decides whether an event is allowed and names the refusal if not. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  checkWith Allowed reason s e

/-- An accepted event is allowed. -/
theorem check_sound {s : State} {e : Event} (ok : check s e = .ok ()) : Allowed s e :=
  (checkWith_iff).mp ok

/-- Every allowed event is accepted. -/
theorem check_complete {s : State} {e : Event} (ok : Allowed s e) : check s e = .ok () :=
  (checkWith_iff).mpr ok

/-- Replays events from `s`, skipping refused steps. -/
def trace (s : State) (events : List Event) : List (Except Refusal Unit) × State :=
  traceWith check apply s events

/-- Every state produced by `trace` is reachable by `Step`. -/
theorem trace_reaches (events : List Event) (s : State) : Star Step s (trace s events).2 :=
  traceWith_reaches (fun _ _ => check_sound) s events

/-! ## SQL guard backings -/

open Hub.Sql in
/-- Database backings for every transition guard in `migration-0020-package-assessment.sql`. -/
def guards : List GuardDecl :=
  [ { transition := "admitInventory"
      guard := "unique (registry_id, inventory_digest) and (registry_id, revision)"
      backing := .uniqueKey
      row := "assessment_inventories (registry_id, inventory_digest), (registry_id, revision)" },
    { transition := "createScan"
      guard := "inventory exists in the same registry"
      backing := .lockedRow
      row := "foreign key assessment_scans.inventory_id -> assessment_inventories(id)" },
    { transition := "createScan"
      guard := "unique scan_id and unique (registry_id, idempotency_key)"
      backing := .uniqueKey
      row := "assessment_scans (scan_id), assessment_scans_idempotency_idx" },
    { transition := "claimScan"
      guard := "scan belongs to registry and is queued"
      backing := .compareAndSwap
      row := "assessment_scans (registry_id, scan_id, state = 'queued')" },
    { transition := "failScan"
      guard := "scan belongs to registry and is queued or running"
      backing := .compareAndSwap
      row := "assessment_scans (registry_id, scan_id, state IN ('queued', 'running'))" },
    { transition := "cancelScan"
      guard := "scan belongs to registry and is queued or running"
      backing := .compareAndSwap
      row := "assessment_scans (registry_id, scan_id, state IN ('queued', 'running'))" },
    { transition := "completeScan"
      guard := "scan belongs to registry and is running in the checked batch"
      backing := .compareAndSwap
      row := "assessment_scans (registry_id, scan_id, state = 'running') exact 1 row" },
    { transition := "completeScan"
      guard := "head upsert and alert deduplication keys are unique"
      backing := .uniqueKey
      row := "assessment_heads PK, assessment_alerts (registry_id, subject_ref, profile, finding_key)" },
    { transition := "completeScan"
      guard := "dispositions active at now are read from immutable expiry and monotone revocation"
      backing := .stableFact
      row := "assessment_dispositions (expires_at, revoked_at)" },
    { transition := "acknowledgeAlert"
      guard := "alert belongs to registry, is not resolved, and revision matches expected_revision"
      backing := .compareAndSwap
      row := "assessment_alerts (registry_id, alert_id, revision, state IN ('open', 'acknowledged'))" },
    { transition := "upsertSchedule"
      guard := "unique schedule_id and (registry_id, name), interval in [300, 2592000]"
      backing := .uniqueKey
      row := "assessment_schedules (schedule_id), (registry_id, name), CHECK interval_seconds" },
    { transition := "advanceSchedule"
      guard := "schedule belongs to registry, is enabled and due, and revision matches"
      backing := .compareAndSwap
      row := "assessment_schedules (schedule_id, revision)" },
    { transition := "deleteSchedule"
      guard := "schedule exists in registry"
      backing := .compareAndSwap
      row := "assessment_schedules (registry_id, schedule_id) exact 1 row" },
    { transition := "createDisposition"
      guard := "unique disposition_id with reviewed_at < expires_at"
      backing := .uniqueKey
      row := "assessment_dispositions (disposition_id)" },
    { transition := "revokeDisposition"
      guard := "disposition belongs to registry and is not yet revoked"
      backing := .compareAndSwap
      row := "assessment_dispositions (registry_id, disposition_id, revoked_at IS NULL)" } ]

/-- Every declared guard has a sound SQL backing. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## Helper lemmas for lists and lookups -/

private theorem maxInventoryRevision_ge {l : List Inventory} {regId : Nat} {i : Inventory}
    (hi : i ∈ l) (hreg : i.registryId = regId) : i.revision ≤ maxInventoryRevision l regId := by
  unfold maxInventoryRevision
  suffices ∀ (acc : Nat), i.revision ≤
      l.foldl (fun a x => if x.registryId = regId then max a x.revision else a) acc by
    exact this 0
  induction l with
  | nil => cases hi
  | cons x xs ih =>
    intro acc
    simp only [List.foldl_cons]
    rcases List.mem_cons.mp hi with rfl | hxs
    · simp only [hreg, ↓reduceIte]
      have mono : ∀ (ys : List Inventory) (a : Nat),
          a ≤ ys.foldl (fun b y => if y.registryId = regId then max b y.revision else b) a := by
        intro ys
        induction ys with
        | nil => intro a; exact Nat.le_refl a
        | cons y ys' ihy =>
          intro a
          simp only [List.foldl_cons]
          split
          · exact Nat.le_trans (Nat.le_max_left a y.revision) (ihy _)
          · exact ihy a
      exact Nat.le_trans (Nat.le_max_right acc i.revision) (mono xs _)
    · exact ih hxs _

private theorem distinctBy_pairwise {α β : Type} [DecidableEq β] {keyOf : α → β} {l : List α}
    (hd : distinctBy keyOf l = true) : l.Pairwise fun a b => keyOf a ≠ keyOf b := by
  induction l with
  | nil => exact .nil
  | cons x xs ih =>
    simp only [distinctBy, Bool.and_eq_true, Bool.not_eq_true', List.any_eq_false,
      decide_eq_true_eq] at hd
    refine List.pairwise_cons.mpr ⟨fun y hy heq => hd.1 y hy heq.symm, ih hd.2⟩

private theorem pairwise_append {α : Type} {R : α → α → Prop} {l₁ l₂ : List α}
    (h₁ : l₁.Pairwise R) (h₂ : l₂.Pairwise R)
    (hcross : ∀ a ∈ l₁, ∀ b ∈ l₂, R a b) : (l₁ ++ l₂).Pairwise R :=
  List.pairwise_append.mpr ⟨h₁, h₂, hcross⟩

private theorem pairwise_snoc {α : Type} {R : α → α → Prop} {l : List α} {x : α}
    (hl : l.Pairwise R) (hfresh : ∀ a ∈ l, R a x) : (l ++ [x]).Pairwise R :=
  pairwise_append hl (List.pairwise_singleton R x) fun a ha b hb => by
    simp only [List.mem_singleton] at hb
    exact hb ▸ hfresh a ha

private theorem mem_of_find?_some {α : Type} {p : α → Bool} {l : List α} {x : α}
    (h : l.find? p = some x) : x ∈ l ∧ p x = true :=
  ⟨List.mem_of_find?_eq_some h, List.find?_some h⟩

private theorem unique_of_pairwise {α β : Type} {keyOf : α → β} {l : List α}
    (huniq : l.Pairwise fun a b => keyOf a ≠ keyOf b) {a b : α}
    (ha : a ∈ l) (hb : b ∈ l) (hkey : keyOf a = keyOf b) : a = b := by
  induction l with
  | nil => cases ha
  | cons x xs ih =>
    obtain ⟨hhead, htail⟩ := List.pairwise_cons.mp huniq
    rcases List.mem_cons.mp ha with rfl | ha' <;> rcases List.mem_cons.mp hb with rfl | hb'
    · rfl
    · exact absurd hkey (hhead b hb')
    · exact absurd hkey.symm (hhead a ha')
    · exact ih htail ha' hb'

private theorem find?_eq_some_of_mem {α β : Type} [DecidableEq β] {keyOf : α → β} {l : List α}
    (huniq : l.Pairwise fun a b => keyOf a ≠ keyOf b) {a : α} (ha : a ∈ l) :
    l.find? (fun x => decide (keyOf x = keyOf a)) = some a := by
  cases h : l.find? (fun x => decide (keyOf x = keyOf a)) with
  | none =>
    have hnone := List.find?_eq_none.mp h a ha
    simp at hnone
  | some b =>
    obtain ⟨hb, hpred⟩ := mem_of_find?_some h
    have hkey : keyOf b = keyOf a := by simpa using hpred
    have heq := unique_of_pairwise huniq hb ha hkey
    rw [heq]

/-! ## State invariant -/

/-- State-dependent field consistency for one alert row. -/
def AlertStateValid (a : Alert) : Prop :=
  match a.state with
  | .open_ => a.resolvedAt = none ∧ a.acknowledgedBy = none ∧ a.acknowledgedAt = none
  | .acknowledged =>
    a.resolvedAt = none ∧ a.acknowledgedBy.isSome = true ∧ a.acknowledgedAt.isSome = true
  | .resolved => a.resolvedAt.isSome = true

/-- Structural, uniqueness, foreign-key, positivity, and provenance invariant
holding in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- Next surrogate inventory ID is positive. -/
  next_inv_id_pos : 0 < s.nextInventoryId
  /-- Inventory IDs are positive and strictly below `nextInventoryId`. -/
  inv_id_bounds : ∀ i ∈ s.inventories, 0 < i.id ∧ i.id < s.nextInventoryId
  /-- Inventory IDs are unique. -/
  inv_ids_unique : s.inventories.Pairwise fun a b => a.id ≠ b.id
  /-- `(registryId, digest)` is unique across inventories. -/
  inv_digests_unique : s.inventories.Pairwise fun a b =>
    (a.registryId, a.digest) ≠ (b.registryId, b.digest)
  /-- `(registryId, revision)` is unique across inventories. -/
  inv_revs_unique : s.inventories.Pairwise fun a b =>
    (a.registryId, a.revision) ≠ (b.registryId, b.revision)
  /-- Inventory revisions are strictly positive. -/
  inv_rev_pos : ∀ i ∈ s.inventories, 0 < i.revision
  /-- Scan IDs are unique. -/
  scan_ids_unique : s.scans.Pairwise fun a b => a.scanId ≠ b.scanId
  /-- Non-null `(registryId, idempotencyKey)` is unique across scans. -/
  scan_keys_unique : s.scans.Pairwise fun a b =>
    ∀ k, a.idempotencyKey = some k → b.idempotencyKey = some k → a.registryId ≠ b.registryId
  /-- Every scan requests at least one profile. -/
  scan_profiles_nonempty : ∀ sc ∈ s.scans, sc.profiles ≠ []
  /-- Every scan references an existing inventory in the same registry. -/
  scan_inv_fk : ∀ sc ∈ s.scans, ∃ inv ∈ s.inventories,
    inv.id = sc.inventoryId ∧ inv.registryId = sc.registryId
  /-- Head composite keys are unique. -/
  head_keys_unique : s.heads.Pairwise fun a b => a.key ≠ b.key
  /-- Every head comes from a completed scan in the same registry. -/
  head_scan_completed : ∀ h ∈ s.heads, ∃ sc ∈ s.scans,
    sc.scanId = h.scanId ∧ sc.registryId = h.key.registryId ∧ sc.state = .completed
  /-- Every head has a strictly future expiry relative to evaluation time. -/
  head_expiry_gt : ∀ h ∈ s.heads, h.evaluatedAt < h.expiresAt
  /-- Alert IDs are unique. -/
  alert_ids_unique : s.alerts.Pairwise fun a b => a.alertId ≠ b.alertId
  /-- Alert deduplication keys are unique. -/
  alert_keys_unique : s.alerts.Pairwise fun a b => a.key ≠ b.key
  /-- Alert revisions are strictly positive. -/
  alert_rev_pos : ∀ a ∈ s.alerts, 0 < a.revision
  /-- Every alert references a completed scan in the same registry. -/
  alert_scan_completed : ∀ a ∈ s.alerts, ∃ sc ∈ s.scans,
    sc.scanId = a.lastScanId ∧ sc.registryId = a.key.registryId ∧ sc.state = .completed
  /-- Alert timestamps and attribution fields match the alert state. -/
  alert_state_fields : ∀ a ∈ s.alerts, AlertStateValid a
  /-- Schedule IDs are unique. -/
  schedule_ids_unique : s.schedules.Pairwise fun a b => a.scheduleId ≠ b.scheduleId
  /-- `(registryId, name)` is unique across schedules. -/
  schedule_names_unique : s.schedules.Pairwise fun a b =>
    (a.registryId, a.name) ≠ (b.registryId, b.name)
  /-- Schedule revisions are strictly positive. -/
  schedule_rev_pos : ∀ sc ∈ s.schedules, 0 < sc.revision
  /-- Schedule intervals stay within `[300, 2592000]`. -/
  schedule_interval_bounds : ∀ sc ∈ s.schedules,
    minScheduleInterval ≤ sc.intervalSeconds ∧ sc.intervalSeconds ≤ maxScheduleInterval
  /-- Every schedule requests at least one profile. -/
  schedule_profiles_nonempty : ∀ sc ∈ s.schedules, sc.profiles ≠ []
  /-- Disposition IDs are unique. -/
  disposition_ids_unique : s.dispositions.Pairwise fun a b => a.dispositionId ≠ b.dispositionId
  /-- Every disposition expires strictly after its review timestamp. -/
  disposition_expiry_gt : ∀ d ∈ s.dispositions, d.reviewedAt < d.expiresAt

/-- The empty initial state satisfies `Inv`. -/
theorem Inv.initial : Inv State.initial := by
  refine
    { next_inv_id_pos := by decide
      inv_id_bounds := fun _ h => nomatch h
      inv_ids_unique := .nil
      inv_digests_unique := .nil
      inv_revs_unique := .nil
      inv_rev_pos := fun _ h => nomatch h
      scan_ids_unique := .nil
      scan_keys_unique := .nil
      scan_profiles_nonempty := fun _ h => nomatch h
      scan_inv_fk := fun _ h => nomatch h
      head_keys_unique := .nil
      head_scan_completed := fun _ h => nomatch h
      head_expiry_gt := fun _ h => nomatch h
      alert_ids_unique := .nil
      alert_keys_unique := .nil
      alert_rev_pos := fun _ h => nomatch h
      alert_scan_completed := fun _ h => nomatch h
      alert_state_fields := fun _ h => nomatch h
      schedule_ids_unique := .nil
      schedule_names_unique := .nil
      schedule_rev_pos := fun _ h => nomatch h
      schedule_interval_bounds := fun _ h => nomatch h
      schedule_profiles_nonempty := fun _ h => nomatch h
      disposition_ids_unique := .nil
      disposition_expiry_gt := fun _ h => nomatch h }

/-- Helper: updating `scans` via a function that preserves identity, registry,
inventory foreign key, profiles, idempotency key, and completed status keeps `Inv`. -/
private theorem Inv.mapScans {s : State} (inv : Inv s) (f : Scan → Scan)
    (hid : ∀ sc ∈ s.scans, (f sc).scanId = sc.scanId)
    (hreg : ∀ sc ∈ s.scans, (f sc).registryId = sc.registryId)
    (hinvId : ∀ sc ∈ s.scans, (f sc).inventoryId = sc.inventoryId)
    (hprof : ∀ sc ∈ s.scans, (f sc).profiles = sc.profiles)
    (hkey : ∀ sc ∈ s.scans, (f sc).idempotencyKey = sc.idempotencyKey)
    (hcomp : ∀ sc ∈ s.scans, sc.state = .completed → (f sc).state = .completed) :
    Inv { s with scans := s.scans.map f } := by
  refine
    { next_inv_id_pos := inv.next_inv_id_pos
      inv_id_bounds := inv.inv_id_bounds
      inv_ids_unique := inv.inv_ids_unique
      inv_digests_unique := inv.inv_digests_unique
      inv_revs_unique := inv.inv_revs_unique
      inv_rev_pos := inv.inv_rev_pos
      scan_ids_unique := by
        refine List.pairwise_map.mpr (inv.scan_ids_unique.imp_of_mem ?_)
        intro a b ha hb hne
        rw [hid a ha, hid b hb]
        exact hne
      scan_keys_unique := by
        refine List.pairwise_map.mpr (inv.scan_keys_unique.imp_of_mem ?_)
        intro a b ha hb huniq k hka hkb
        rw [hkey a ha] at hka
        rw [hkey b hb] at hkb
        rw [hreg a ha, hreg b hb]
        exact huniq k hka hkb
      scan_profiles_nonempty := by
        intro sc hsc
        obtain ⟨sc₀, hsc₀, rfl⟩ := List.mem_map.mp hsc
        rw [hprof sc₀ hsc₀]
        exact inv.scan_profiles_nonempty sc₀ hsc₀
      scan_inv_fk := by
        intro sc hsc
        obtain ⟨sc₀, hsc₀, rfl⟩ := List.mem_map.mp hsc
        rw [hinvId sc₀ hsc₀, hreg sc₀ hsc₀]
        exact inv.scan_inv_fk sc₀ hsc₀
      head_keys_unique := inv.head_keys_unique
      head_scan_completed := by
        intro h hh
        obtain ⟨sc, hsc, hsid, hrg, hst⟩ := inv.head_scan_completed h hh
        exact ⟨f sc, List.mem_map_of_mem hsc, (hid sc hsc).trans hsid,
          (hreg sc hsc).trans hrg, hcomp sc hsc hst⟩
      head_expiry_gt := inv.head_expiry_gt
      alert_ids_unique := inv.alert_ids_unique
      alert_keys_unique := inv.alert_keys_unique
      alert_rev_pos := inv.alert_rev_pos
      alert_scan_completed := by
        intro a ha
        obtain ⟨sc, hsc, hsid, hrg, hst⟩ := inv.alert_scan_completed a ha
        exact ⟨f sc, List.mem_map_of_mem hsc, (hid sc hsc).trans hsid,
          (hreg sc hsc).trans hrg, hcomp sc hsc hst⟩
      alert_state_fields := inv.alert_state_fields
      schedule_ids_unique := inv.schedule_ids_unique
      schedule_names_unique := inv.schedule_names_unique
      schedule_rev_pos := inv.schedule_rev_pos
      schedule_interval_bounds := inv.schedule_interval_bounds
      schedule_profiles_nonempty := inv.schedule_profiles_nonempty
      disposition_ids_unique := inv.disposition_ids_unique
      disposition_expiry_gt := inv.disposition_expiry_gt }

/-- Helper: inserting a brand-new queued scan keeps `Inv`. -/
private theorem Inv.appendScan {s : State} (inv : Inv s) {sc : Scan}
    (hfreshId : ∀ x ∈ s.scans, x.scanId ≠ sc.scanId)
    (hfreshKey : ∀ x ∈ s.scans, ∀ k, x.idempotencyKey = some k →
      sc.idempotencyKey = some k → x.registryId ≠ sc.registryId)
    (hprof : sc.profiles ≠ [])
    (hinvFk : ∃ invRec ∈ s.inventories,
      invRec.id = sc.inventoryId ∧ invRec.registryId = sc.registryId) :
    Inv { s with scans := s.scans ++ [sc] } := by
  refine
    { next_inv_id_pos := inv.next_inv_id_pos
      inv_id_bounds := inv.inv_id_bounds
      inv_ids_unique := inv.inv_ids_unique
      inv_digests_unique := inv.inv_digests_unique
      inv_revs_unique := inv.inv_revs_unique
      inv_rev_pos := inv.inv_rev_pos
      scan_ids_unique := pairwise_snoc inv.scan_ids_unique hfreshId
      scan_keys_unique := pairwise_snoc inv.scan_keys_unique hfreshKey
      scan_profiles_nonempty := by
        intro x hx
        rcases List.mem_append.mp hx with hx | hx
        · exact inv.scan_profiles_nonempty x hx
        · simp only [List.mem_singleton] at hx
          exact hx ▸ hprof
      scan_inv_fk := by
        intro x hx
        rcases List.mem_append.mp hx with hx | hx
        · exact inv.scan_inv_fk x hx
        · simp only [List.mem_singleton] at hx
          exact hx ▸ hinvFk
      head_keys_unique := inv.head_keys_unique
      head_scan_completed := by
        intro h hh
        obtain ⟨x, hx, rest⟩ := inv.head_scan_completed h hh
        exact ⟨x, List.mem_append_left _ hx, rest⟩
      head_expiry_gt := inv.head_expiry_gt
      alert_ids_unique := inv.alert_ids_unique
      alert_keys_unique := inv.alert_keys_unique
      alert_rev_pos := inv.alert_rev_pos
      alert_scan_completed := by
        intro a ha
        obtain ⟨x, hx, rest⟩ := inv.alert_scan_completed a ha
        exact ⟨x, List.mem_append_left _ hx, rest⟩
      alert_state_fields := inv.alert_state_fields
      schedule_ids_unique := inv.schedule_ids_unique
      schedule_names_unique := inv.schedule_names_unique
      schedule_rev_pos := inv.schedule_rev_pos
      schedule_interval_bounds := inv.schedule_interval_bounds
      schedule_profiles_nonempty := inv.schedule_profiles_nonempty
      disposition_ids_unique := inv.disposition_ids_unique
      disposition_expiry_gt := inv.disposition_expiry_gt }

/-- Helper: `reconcileExistingAlert` preserves `alertId`, `key`, `revision > 0`,
and `AlertStateValid`. -/
private theorem reconcileExistingAlert_props (registryId : Nat) (scanId : String) (now : Time)
    (heads : List HeadUpdate) (activeKeys : List AlertKey) (a : Alert) :
    let a' := reconcileExistingAlert registryId scanId now heads activeKeys a
    a'.alertId = a.alertId ∧
    a'.key = a.key ∧
    (0 < a.revision → 0 < a'.revision) ∧
    (AlertStateValid a → AlertStateValid a') ∧
    (a'.lastScanId = a.lastScanId ∨ (a'.lastScanId = scanId ∧ a.key.registryId = registryId)) := by
  dsimp only
  unfold reconcileExistingAlert
  split
  · exact ⟨rfl, rfl, fun h => h, fun hv => hv, Or.inl rfl⟩
  · rename_i hnotNe
    have hregEq : a.key.registryId = registryId := Decidable.of_not_not hnotNe
    split
    · split
      · refine ⟨rfl, rfl, fun _ => Nat.succ_pos _, fun _ => ?_, Or.inr ⟨rfl, hregEq⟩⟩
        simp [AlertStateValid]
      · refine ⟨rfl, rfl, fun h => h, fun hv => ?_, Or.inr ⟨rfl, hregEq⟩⟩
        cases hs : a.state <;> simp [AlertStateValid, hs] at hv ⊢ <;> exact hv
    · split
      · refine ⟨rfl, rfl, fun _ => Nat.succ_pos _, fun _ => ?_, Or.inr ⟨rfl, hregEq⟩⟩
        simp [AlertStateValid]
      · exact ⟨rfl, rfl, fun h => h, fun hv => hv, Or.inl rfl⟩

/-- Every allowed step preserves `Inv`. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | admitInventory registryId digest subjectCount now =>
    simp only [apply]
    cases hfind : s.findInventoryByDigest registryId digest with
    | some _ => exact inv
    | none =>
      have hnone : ∀ i ∈ s.inventories, (i.registryId, i.digest) ≠ (registryId, digest) := by
        intro i hi heq
        have hf := List.find?_eq_none.mp hfind i hi
        cases heq
        simp at hf
      let newInv : Inventory :=
        { id := s.nextInventoryId
          registryId := registryId
          digest := digest
          revision := nextInventoryRevision s registryId
          subjectCount := subjectCount
          admittedAt := now }
      refine
        { next_inv_id_pos := Nat.succ_pos _
          inv_id_bounds := by
            intro i hi
            rcases List.mem_append.mp hi with hi | hi
            · have hb := inv.inv_id_bounds i hi
              exact ⟨hb.1, Nat.lt_succ_of_lt hb.2⟩
            · simp only [List.mem_singleton] at hi
              subst hi
              exact ⟨inv.next_inv_id_pos, Nat.lt_succ_self _⟩
          inv_ids_unique := pairwise_snoc inv.inv_ids_unique fun i hi => by
            have hb := inv.inv_id_bounds i hi
            exact Nat.ne_of_lt hb.2
          inv_digests_unique := pairwise_snoc inv.inv_digests_unique hnone
          inv_revs_unique := pairwise_snoc inv.inv_revs_unique fun i hi heq => by
            have hreg : i.registryId = registryId := congrArg Prod.fst heq
            have hrev : i.revision = nextInventoryRevision s registryId := congrArg Prod.snd heq
            have hle := maxInventoryRevision_ge hi hreg
            unfold nextInventoryRevision at hrev
            omega
          inv_rev_pos := by
            intro i hi
            rcases List.mem_append.mp hi with hi | hi
            · exact inv.inv_rev_pos i hi
            · simp only [List.mem_singleton] at hi
              subst hi
              exact Nat.succ_pos _
          scan_ids_unique := inv.scan_ids_unique
          scan_keys_unique := inv.scan_keys_unique
          scan_profiles_nonempty := inv.scan_profiles_nonempty
          scan_inv_fk := by
            intro sc hsc
            obtain ⟨i, hi, rest⟩ := inv.scan_inv_fk sc hsc
            exact ⟨i, List.mem_append_left _ hi, rest⟩
          head_keys_unique := inv.head_keys_unique
          head_scan_completed := inv.head_scan_completed
          head_expiry_gt := inv.head_expiry_gt
          alert_ids_unique := inv.alert_ids_unique
          alert_keys_unique := inv.alert_keys_unique
          alert_rev_pos := inv.alert_rev_pos
          alert_scan_completed := inv.alert_scan_completed
          alert_state_fields := inv.alert_state_fields
          schedule_ids_unique := inv.schedule_ids_unique
          schedule_names_unique := inv.schedule_names_unique
          schedule_rev_pos := inv.schedule_rev_pos
          schedule_interval_bounds := inv.schedule_interval_bounds
          schedule_profiles_nonempty := inv.schedule_profiles_nonempty
          disposition_ids_unique := inv.disposition_ids_unique
          disposition_expiry_gt := inv.disposition_expiry_gt }
  | createScan scanId registryId inventoryId profiles idempotencyKey now =>
    obtain ⟨hprof, ⟨invRec, hfindInv, hinvReg⟩, hkeyGuard⟩ := allowed
    have hinvMem : invRec ∈ s.inventories ∧ invRec.id = inventoryId := by
      have hm := mem_of_find?_some hfindInv
      exact ⟨hm.1, by simpa using hm.2⟩
    have hprofDedup : dedupProfiles profiles ≠ [] := dedupProfiles_nonempty hprof
    cases idempotencyKey with
    | none =>
      simp only [apply]
      have hfreshId : ∀ x ∈ s.scans, x.scanId ≠ scanId := fun x hx heq => by
        have hf := List.find?_eq_none.mp hkeyGuard x hx
        simp [heq] at hf
      exact inv.appendScan hfreshId (fun _ _ _ _ hk => by cases hk) hprofDedup
        ⟨invRec, hinvMem.1, hinvMem.2, hinvReg⟩
    | some key =>
      simp only [apply]
      cases hfindKey : s.findScanByKey registryId key with
      | some _ => exact inv
      | none =>
        have hfreshScan : s.findScan scanId = none := by
          rcases hkeyGuard with hsome | hnone
          · simp [hfindKey] at hsome
          · exact hnone
        have hfreshId : ∀ x ∈ s.scans, x.scanId ≠ scanId := fun x hx heq => by
          have hf := List.find?_eq_none.mp hfreshScan x hx
          simp [heq] at hf
        have hfreshKey : ∀ x ∈ s.scans, ∀ k, x.idempotencyKey = some k →
            some key = some k → x.registryId ≠ registryId := by
          intro x hx k hxk hkk hreg
          cases hkk
          have hf := List.find?_eq_none.mp hfindKey x hx
          simp [hreg, hxk] at hf
        exact inv.appendScan hfreshId hfreshKey hprofDedup
          ⟨invRec, hinvMem.1, hinvMem.2, hinvReg⟩
  | claimScan registryId scanId now =>
    obtain ⟨sc, hfind, _, hqueued⟩ := allowed
    have hsc := mem_of_find?_some hfind
    have hsid : sc.scanId = scanId := by simpa using hsc.2
    refine inv.mapScans
      (fun x => if x.scanId = scanId then { x with state := .running, startedAt := some now } else x)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x hx hcomp => by
        split
        · rename_i heq
          have hsame := unique_of_pairwise inv.scan_ids_unique hx hsc.1 (heq.trans hsid.symm)
          rw [hsame, hqueued] at hcomp
          cases hcomp
        · exact hcomp)
  | failScan registryId scanId now =>
    obtain ⟨sc, hfind, _, hactive⟩ := allowed
    have hsc := mem_of_find?_some hfind
    have hsid : sc.scanId = scanId := by simpa using hsc.2
    refine inv.mapScans
      (fun x => if x.scanId = scanId then { x with state := .failed, completedAt := some now } else x)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x hx hcomp => by
        split
        · rename_i heq
          have hsame := unique_of_pairwise inv.scan_ids_unique hx hsc.1 (heq.trans hsid.symm)
          rw [hsame] at hcomp
          rcases hactive with hq | hr
          · simp [hq] at hcomp
          · simp [hr] at hcomp
        · exact hcomp)
  | cancelScan registryId scanId now =>
    obtain ⟨sc, hfind, _, hactive⟩ := allowed
    have hsc := mem_of_find?_some hfind
    have hsid : sc.scanId = scanId := by simpa using hsc.2
    refine inv.mapScans
      (fun x => if x.scanId = scanId then { x with state := .cancelled, completedAt := some now } else x)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x _ => by split <;> rfl)
      (fun x hx hcomp => by
        split
        · rename_i heq
          have hsame := unique_of_pairwise inv.scan_ids_unique hx hsc.1 (heq.trans hsid.symm)
          rw [hsame] at hcomp
          rcases hactive with hq | hr
          · simp [hq] at hcomp
          · simp [hr] at hcomp
        · exact hcomp)
  | completeScan registryId scanId digest freshnessTtl heads findings now =>
    obtain ⟨sc, hfind, hscReg, _, _, hheadsUniq, _, hfindUniq, halertFresh⟩ := allowed
    have hsc := mem_of_find?_some hfind
    have hsid : sc.scanId = scanId := by simpa using hsc.2
    let scanFn : Scan → Scan := fun x =>
      if x.scanId = scanId then
        { x with state := .completed, digest := some digest, completedAt := some now }
      else x
    have invScans : Inv { s with scans := s.scans.map scanFn } :=
      inv.mapScans scanFn
        (fun x _ => by simp only [scanFn]; split <;> rfl)
        (fun x _ => by simp only [scanFn]; split <;> rfl)
        (fun x _ => by simp only [scanFn]; split <;> rfl)
        (fun x _ => by simp only [scanFn]; split <;> rfl)
        (fun x _ => by simp only [scanFn]; split <;> rfl)
        (fun x _ hcomp => by simp only [scanFn]; split <;> simp [hcomp])
    have hscCompleted : scanFn sc ∈ s.scans.map scanFn ∧
        (scanFn sc).scanId = scanId ∧ (scanFn sc).registryId = registryId ∧
        (scanFn sc).state = .completed := by
      refine ⟨List.mem_map_of_mem hsc.1, ?_, ?_, ?_⟩ <;> simp [scanFn, hsid, hscReg]
    have hexpGt : now < headExpiresAt now freshnessTtl := by
      unfold headExpiresAt minFreshnessTtl
      exact Nat.lt_add_of_pos_right (Nat.lt_of_lt_of_le (by decide : 0 < 60) (Nat.le_max_right _ _))
    -- Head properties
    have hheadKeysUniq : (upsertHeads s.heads registryId scanId digest now
        (headExpiresAt now freshnessTtl) heads).Pairwise fun a b => a.key ≠ b.key := by
      unfold upsertHeads
      refine pairwise_append (inv.head_keys_unique.sublist List.filter_sublist) ?_ ?_
      · refine List.pairwise_map.mpr ((distinctBy_pairwise hheadsUniq).imp ?_)
        intro u v hne heq
        apply hne
        have h1 : u.subjectRef = v.subjectRef := congrArg HeadKey.subjectRef heq
        have h2 : u.profile = v.profile := congrArg HeadKey.profile heq
        exact Prod.ext h1 h2
      · intro a ha b hb heq
        have haF := (List.mem_filter.mp ha).2
        obtain ⟨u, hu, rfl⟩ := List.mem_map.mp hb
        simp at haF
        exact haF u hu heq.symm
    -- Alert properties
    let actKeys := (activeFindings s registryId now findings).map fun f =>
      (⟨registryId, f.subjectRef, f.profile, f.findingKey⟩ : AlertKey)
    have hfreshParts : (newFindings s registryId now findings).all
        (fun f => (s.findAlert f.alertId).isNone) = true ∧
        distinctBy (·.alertId) (newFindings s registryId now findings) = true := by
      simpa [newAlertIdsFresh] using halertFresh
    have hnewPairwiseKey : (newFindings s registryId now findings).Pairwise fun f g =>
        (⟨registryId, f.subjectRef, f.profile, f.findingKey⟩ : AlertKey) ≠
        ⟨registryId, g.subjectRef, g.profile, g.findingKey⟩ := by
      have hactSub : (activeFindings s registryId now findings).Pairwise fun f g =>
          (f.subjectRef, f.profile, f.findingKey) ≠ (g.subjectRef, g.profile, g.findingKey) :=
        (distinctBy_pairwise hfindUniq).sublist List.filter_sublist
      have hsub : (newFindings s registryId now findings).Pairwise fun f g =>
          (f.subjectRef, f.profile, f.findingKey) ≠ (g.subjectRef, g.profile, g.findingKey) :=
        hactSub.sublist List.filter_sublist
      refine hsub.imp ?_
      intro f g hne heq
      apply hne
      have h1 : f.subjectRef = g.subjectRef := congrArg AlertKey.subjectRef heq
      have h2 : f.profile = g.profile := congrArg AlertKey.profile heq
      have h3 : f.findingKey = g.findingKey := congrArg AlertKey.findingKey heq
      exact Prod.ext h1 (Prod.ext h2 h3)
    simp only [apply]
    refine
      { next_inv_id_pos := invScans.next_inv_id_pos
        inv_id_bounds := invScans.inv_id_bounds
        inv_ids_unique := invScans.inv_ids_unique
        inv_digests_unique := invScans.inv_digests_unique
        inv_revs_unique := invScans.inv_revs_unique
        inv_rev_pos := invScans.inv_rev_pos
        scan_ids_unique := invScans.scan_ids_unique
        scan_keys_unique := invScans.scan_keys_unique
        scan_profiles_nonempty := invScans.scan_profiles_nonempty
        scan_inv_fk := invScans.scan_inv_fk
        head_keys_unique := hheadKeysUniq
        head_scan_completed := by
          intro h hh
          unfold upsertHeads at hh
          rcases List.mem_append.mp hh with hh | hh
          · exact invScans.head_scan_completed h (List.mem_filter.mp hh).1
          · obtain ⟨u, _, rfl⟩ := List.mem_map.mp hh
            exact ⟨scanFn sc, hscCompleted.1, hscCompleted.2.1, hscCompleted.2.2.1,
              hscCompleted.2.2.2⟩
        head_expiry_gt := by
          intro h hh
          unfold upsertHeads at hh
          rcases List.mem_append.mp hh with hh | hh
          · exact inv.head_expiry_gt h (List.mem_filter.mp hh).1
          · obtain ⟨u, _, rfl⟩ := List.mem_map.mp hh
            exact hexpGt
        alert_ids_unique := by
          unfold reconcileAlerts
          refine pairwise_append ?_ ?_ ?_
          · refine List.pairwise_map.mpr (inv.alert_ids_unique.imp ?_)
            intro a b hne
            have pa := (reconcileExistingAlert_props registryId scanId now heads actKeys a).1
            have pb := (reconcileExistingAlert_props registryId scanId now heads actKeys b).1
            rw [pa, pb]
            exact hne
          · refine List.pairwise_map.mpr ((distinctBy_pairwise hfreshParts.2).imp ?_)
            intro f g hne
            exact hne
          · intro a' ha' b' hb' heq
            obtain ⟨a, ha, rfl⟩ := List.mem_map.mp ha'
            obtain ⟨f, hf, rfl⟩ := List.mem_map.mp hb'
            have pa := (reconcileExistingAlert_props registryId scanId now heads actKeys a).1
            have hall := List.all_eq_true.mp hfreshParts.1 f hf
            have hnone : s.findAlert f.alertId = none := Option.isNone_iff_eq_none.mp hall
            have hnot := List.find?_eq_none.mp hnone a ha
            have haId : a.alertId = f.alertId := pa.symm.trans heq
            simp [haId] at hnot
        alert_keys_unique := by
          unfold reconcileAlerts
          refine pairwise_append ?_ ?_ ?_
          · refine List.pairwise_map.mpr (inv.alert_keys_unique.imp ?_)
            intro a b hne
            have pa := (reconcileExistingAlert_props registryId scanId now heads actKeys a).2.1
            have pb := (reconcileExistingAlert_props registryId scanId now heads actKeys b).2.1
            rw [pa, pb]
            exact hne
          · refine List.pairwise_map.mpr (hnewPairwiseKey.imp ?_)
            intro f g hne
            exact hne
          · intro a' ha' b' hb' heq
            obtain ⟨a, ha, rfl⟩ := List.mem_map.mp ha'
            obtain ⟨f, hf, rfl⟩ := List.mem_map.mp hb'
            have pa := (reconcileExistingAlert_props registryId scanId now heads actKeys a).2.1
            have hnewF := (List.mem_filter.mp hf).2
            have hnone : s.findAlertByKey ⟨registryId, f.subjectRef, f.profile, f.findingKey⟩ = none :=
              Option.isNone_iff_eq_none.mp hnewF
            have hnot := List.find?_eq_none.mp hnone a ha
            have haKey : a.key = ⟨registryId, f.subjectRef, f.profile, f.findingKey⟩ :=
              pa.symm.trans heq
            simp [haKey] at hnot
        alert_rev_pos := by
          intro a' ha'
          unfold reconcileAlerts at ha'
          rcases List.mem_append.mp ha' with ha' | ha'
          · obtain ⟨a, ha, rfl⟩ := List.mem_map.mp ha'
            exact (reconcileExistingAlert_props registryId scanId now heads actKeys a).2.2.1
              (inv.alert_rev_pos a ha)
          · obtain ⟨f, _, rfl⟩ := List.mem_map.mp ha'
            exact Nat.zero_lt_one
        alert_scan_completed := by
          intro a' ha'
          unfold reconcileAlerts at ha'
          rcases List.mem_append.mp ha' with ha' | ha'
          · obtain ⟨a, ha, rfl⟩ := List.mem_map.mp ha'
            have hp := reconcileExistingAlert_props registryId scanId now heads actKeys a
            rcases hp.2.2.2.2 with hsame | ⟨hnewSid, hregEq⟩
            · obtain ⟨x, hx, hxsid, hxreg, hxst⟩ := invScans.alert_scan_completed a ha
              exact ⟨x, hx, hxsid.trans hsame.symm,
                hxreg.trans (congrArg AlertKey.registryId hp.2.1.symm), hxst⟩
            · refine ⟨scanFn sc, hscCompleted.1, hscCompleted.2.1.trans hnewSid.symm, ?_,
                hscCompleted.2.2.2⟩
              rw [hp.2.1, hregEq]
              exact hscCompleted.2.2.1
          · obtain ⟨f, _, rfl⟩ := List.mem_map.mp ha'
            exact ⟨scanFn sc, hscCompleted.1, hscCompleted.2.1, hscCompleted.2.2.1,
              hscCompleted.2.2.2⟩
        alert_state_fields := by
          intro a' ha'
          unfold reconcileAlerts at ha'
          rcases List.mem_append.mp ha' with ha' | ha'
          · obtain ⟨a, ha, rfl⟩ := List.mem_map.mp ha'
            exact (reconcileExistingAlert_props registryId scanId now heads actKeys a).2.2.2.1
              (inv.alert_state_fields a ha)
          · obtain ⟨f, _, rfl⟩ := List.mem_map.mp ha'
            simp [AlertStateValid]
        schedule_ids_unique := inv.schedule_ids_unique
        schedule_names_unique := inv.schedule_names_unique
        schedule_rev_pos := inv.schedule_rev_pos
        schedule_interval_bounds := inv.schedule_interval_bounds
        schedule_profiles_nonempty := inv.schedule_profiles_nonempty
        disposition_ids_unique := inv.disposition_ids_unique
        disposition_expiry_gt := inv.disposition_expiry_gt }
  | acknowledgeAlert registryId alertId expectedRevision actor now =>
    simp only [apply]
    let ackFn : Alert → Alert := fun a =>
      if a.alertId = alertId then
        { a with
          state := .acknowledged
          acknowledgedBy := some actor
          acknowledgedAt := some now
          revision := a.revision + 1 }
      else a
    refine
      { next_inv_id_pos := inv.next_inv_id_pos
        inv_id_bounds := inv.inv_id_bounds
        inv_ids_unique := inv.inv_ids_unique
        inv_digests_unique := inv.inv_digests_unique
        inv_revs_unique := inv.inv_revs_unique
        inv_rev_pos := inv.inv_rev_pos
        scan_ids_unique := inv.scan_ids_unique
        scan_keys_unique := inv.scan_keys_unique
        scan_profiles_nonempty := inv.scan_profiles_nonempty
        scan_inv_fk := inv.scan_inv_fk
        head_keys_unique := inv.head_keys_unique
        head_scan_completed := inv.head_scan_completed
        head_expiry_gt := inv.head_expiry_gt
        alert_ids_unique := by
          refine List.pairwise_map.mpr (inv.alert_ids_unique.imp ?_)
          intro a b hne
          have ha : (ackFn a).alertId = a.alertId := by simp only [ackFn]; split <;> rfl
          have hb : (ackFn b).alertId = b.alertId := by simp only [ackFn]; split <;> rfl
          rw [ha, hb]
          exact hne
        alert_keys_unique := by
          refine List.pairwise_map.mpr (inv.alert_keys_unique.imp ?_)
          intro a b hne
          have ha : (ackFn a).key = a.key := by simp only [ackFn]; split <;> rfl
          have hb : (ackFn b).key = b.key := by simp only [ackFn]; split <;> rfl
          rw [ha, hb]
          exact hne
        alert_rev_pos := by
          intro a' ha'
          obtain ⟨a, ha, rfl⟩ := List.mem_map.mp ha'
          split
          · exact Nat.succ_pos _
          · exact inv.alert_rev_pos a ha
        alert_scan_completed := by
          intro a' ha'
          obtain ⟨a, ha, rfl⟩ := List.mem_map.mp ha'
          have hsid : (ackFn a).lastScanId = a.lastScanId := by simp only [ackFn]; split <;> rfl
          have hkey : (ackFn a).key = a.key := by simp only [ackFn]; split <;> rfl
          rw [hsid, hkey]
          exact inv.alert_scan_completed a ha
        alert_state_fields := by
          intro a' ha'
          obtain ⟨a, ha, rfl⟩ := List.mem_map.mp ha'
          split
          · rename_i heq
            simp [AlertStateValid]
            have hvalid := inv.alert_state_fields a ha
            obtain ⟨a₀, hfind, _, hnotRes, _⟩ := allowed
            have hmem₀ := mem_of_find?_some hfind
            have hid₀ : a₀.alertId = alertId := by simpa using hmem₀.2
            have hsame := unique_of_pairwise inv.alert_ids_unique ha hmem₀.1 (heq.trans hid₀.symm)
            rw [hsame] at hvalid ⊢
            cases hs : a₀.state with
            | open_ => simp [AlertStateValid, hs] at hvalid; exact hvalid.1
            | acknowledged => simp [AlertStateValid, hs] at hvalid; exact hvalid.1
            | resolved => exact absurd hs hnotRes
          · exact inv.alert_state_fields a ha
        schedule_ids_unique := inv.schedule_ids_unique
        schedule_names_unique := inv.schedule_names_unique
        schedule_rev_pos := inv.schedule_rev_pos
        schedule_interval_bounds := inv.schedule_interval_bounds
        schedule_profiles_nonempty := inv.schedule_profiles_nonempty
        disposition_ids_unique := inv.disposition_ids_unique
        disposition_expiry_gt := inv.disposition_expiry_gt }
  | upsertSchedule scheduleId registryId name profiles intervalSeconds enabled now =>
    obtain ⟨hprof, hlo, hhi, hidGuard⟩ := allowed
    have hprofDedup : dedupProfiles profiles ≠ [] := dedupProfiles_nonempty hprof
    simp only [apply]
    cases hfindName : s.findScheduleByName registryId name with
    | some existing =>
      let updFn : Schedule → Schedule := fun sc =>
        if sc.scheduleId = existing.scheduleId then
          { sc with
            profiles := dedupProfiles profiles
            intervalSeconds := intervalSeconds
            enabled := enabled
            nextDueAt := now + intervalSeconds
            revision := sc.revision + 1
            updatedAt := now }
        else sc
      refine
        { next_inv_id_pos := inv.next_inv_id_pos
          inv_id_bounds := inv.inv_id_bounds
          inv_ids_unique := inv.inv_ids_unique
          inv_digests_unique := inv.inv_digests_unique
          inv_revs_unique := inv.inv_revs_unique
          inv_rev_pos := inv.inv_rev_pos
          scan_ids_unique := inv.scan_ids_unique
          scan_keys_unique := inv.scan_keys_unique
          scan_profiles_nonempty := inv.scan_profiles_nonempty
          scan_inv_fk := inv.scan_inv_fk
          head_keys_unique := inv.head_keys_unique
          head_scan_completed := inv.head_scan_completed
          head_expiry_gt := inv.head_expiry_gt
          alert_ids_unique := inv.alert_ids_unique
          alert_keys_unique := inv.alert_keys_unique
          alert_rev_pos := inv.alert_rev_pos
          alert_scan_completed := inv.alert_scan_completed
          alert_state_fields := inv.alert_state_fields
          schedule_ids_unique := by
            refine List.pairwise_map.mpr (inv.schedule_ids_unique.imp ?_)
            intro a b hne
            have ha : (updFn a).scheduleId = a.scheduleId := by simp only [updFn]; split <;> rfl
            have hb : (updFn b).scheduleId = b.scheduleId := by simp only [updFn]; split <;> rfl
            rw [ha, hb]
            exact hne
          schedule_names_unique := by
            refine List.pairwise_map.mpr (inv.schedule_names_unique.imp ?_)
            intro a b hne
            have ha : ((updFn a).registryId, (updFn a).name) = (a.registryId, a.name) := by
              simp only [updFn]; split <;> rfl
            have hb : ((updFn b).registryId, (updFn b).name) = (b.registryId, b.name) := by
              simp only [updFn]; split <;> rfl
            rw [ha, hb]
            exact hne
          schedule_rev_pos := by
            intro sc' hsc'
            obtain ⟨sc, hsc, rfl⟩ := List.mem_map.mp hsc'
            split
            · exact Nat.succ_pos _
            · exact inv.schedule_rev_pos sc hsc
          schedule_interval_bounds := by
            intro sc' hsc'
            obtain ⟨sc, hsc, rfl⟩ := List.mem_map.mp hsc'
            split
            · exact ⟨hlo, hhi⟩
            · exact inv.schedule_interval_bounds sc hsc
          schedule_profiles_nonempty := by
            intro sc' hsc'
            obtain ⟨sc, hsc, rfl⟩ := List.mem_map.mp hsc'
            split
            · exact hprofDedup
            · exact inv.schedule_profiles_nonempty sc hsc
          disposition_ids_unique := inv.disposition_ids_unique
          disposition_expiry_gt := inv.disposition_expiry_gt }
    | none =>
      have hfreshId : s.findSchedule scheduleId = none := by
        rcases hidGuard with hsome | hnone
        · simp [hfindName] at hsome
        · exact hnone
      refine
        { next_inv_id_pos := inv.next_inv_id_pos
          inv_id_bounds := inv.inv_id_bounds
          inv_ids_unique := inv.inv_ids_unique
          inv_digests_unique := inv.inv_digests_unique
          inv_revs_unique := inv.inv_revs_unique
          inv_rev_pos := inv.inv_rev_pos
          scan_ids_unique := inv.scan_ids_unique
          scan_keys_unique := inv.scan_keys_unique
          scan_profiles_nonempty := inv.scan_profiles_nonempty
          scan_inv_fk := inv.scan_inv_fk
          head_keys_unique := inv.head_keys_unique
          head_scan_completed := inv.head_scan_completed
          head_expiry_gt := inv.head_expiry_gt
          alert_ids_unique := inv.alert_ids_unique
          alert_keys_unique := inv.alert_keys_unique
          alert_rev_pos := inv.alert_rev_pos
          alert_scan_completed := inv.alert_scan_completed
          alert_state_fields := inv.alert_state_fields
          schedule_ids_unique := pairwise_snoc inv.schedule_ids_unique fun sc hsc heq => by
            have hf := List.find?_eq_none.mp hfreshId sc hsc
            simp [heq] at hf
          schedule_names_unique := pairwise_snoc inv.schedule_names_unique fun sc hsc heq => by
            have hf := List.find?_eq_none.mp hfindName sc hsc
            cases heq
            simp at hf
          schedule_rev_pos := by
            intro sc hsc
            rcases List.mem_append.mp hsc with hsc | hsc
            · exact inv.schedule_rev_pos sc hsc
            · simp only [List.mem_singleton] at hsc
              subst hsc
              exact Nat.zero_lt_one
          schedule_interval_bounds := by
            intro sc hsc
            rcases List.mem_append.mp hsc with hsc | hsc
            · exact inv.schedule_interval_bounds sc hsc
            · simp only [List.mem_singleton] at hsc
              subst hsc
              exact ⟨hlo, hhi⟩
          schedule_profiles_nonempty := by
            intro sc hsc
            rcases List.mem_append.mp hsc with hsc | hsc
            · exact inv.schedule_profiles_nonempty sc hsc
            · simp only [List.mem_singleton] at hsc
              subst hsc
              exact hprofDedup
          disposition_ids_unique := inv.disposition_ids_unique
          disposition_expiry_gt := inv.disposition_expiry_gt }
  | advanceSchedule _ scheduleId _ scanId now =>
    simp only [apply]
    let advFn : Schedule → Schedule := fun sc =>
      if sc.scheduleId = scheduleId then
        { sc with
          nextDueAt := now + sc.intervalSeconds
          lastRunAt := some now
          lastScanId := scanId
          revision := sc.revision + 1
          updatedAt := now }
      else sc
    refine
      { next_inv_id_pos := inv.next_inv_id_pos
        inv_id_bounds := inv.inv_id_bounds
        inv_ids_unique := inv.inv_ids_unique
        inv_digests_unique := inv.inv_digests_unique
        inv_revs_unique := inv.inv_revs_unique
        inv_rev_pos := inv.inv_rev_pos
        scan_ids_unique := inv.scan_ids_unique
        scan_keys_unique := inv.scan_keys_unique
        scan_profiles_nonempty := inv.scan_profiles_nonempty
        scan_inv_fk := inv.scan_inv_fk
        head_keys_unique := inv.head_keys_unique
        head_scan_completed := inv.head_scan_completed
        head_expiry_gt := inv.head_expiry_gt
        alert_ids_unique := inv.alert_ids_unique
        alert_keys_unique := inv.alert_keys_unique
        alert_rev_pos := inv.alert_rev_pos
        alert_scan_completed := inv.alert_scan_completed
        alert_state_fields := inv.alert_state_fields
        schedule_ids_unique := by
          refine List.pairwise_map.mpr (inv.schedule_ids_unique.imp ?_)
          intro a b hne
          have ha : (advFn a).scheduleId = a.scheduleId := by simp only [advFn]; split <;> rfl
          have hb : (advFn b).scheduleId = b.scheduleId := by simp only [advFn]; split <;> rfl
          rw [ha, hb]
          exact hne
        schedule_names_unique := by
          refine List.pairwise_map.mpr (inv.schedule_names_unique.imp ?_)
          intro a b hne
          have ha : ((advFn a).registryId, (advFn a).name) = (a.registryId, a.name) := by
            simp only [advFn]; split <;> rfl
          have hb : ((advFn b).registryId, (advFn b).name) = (b.registryId, b.name) := by
            simp only [advFn]; split <;> rfl
          rw [ha, hb]
          exact hne
        schedule_rev_pos := by
          intro sc' hsc'
          obtain ⟨sc, hsc, rfl⟩ := List.mem_map.mp hsc'
          split
          · exact Nat.succ_pos _
          · exact inv.schedule_rev_pos sc hsc
        schedule_interval_bounds := by
          intro sc' hsc'
          obtain ⟨sc, hsc, rfl⟩ := List.mem_map.mp hsc'
          have hint : (advFn sc).intervalSeconds = sc.intervalSeconds := by
            simp only [advFn]; split <;> rfl
          rw [hint]
          exact inv.schedule_interval_bounds sc hsc
        schedule_profiles_nonempty := by
          intro sc' hsc'
          obtain ⟨sc, hsc, rfl⟩ := List.mem_map.mp hsc'
          have hpr : (advFn sc).profiles = sc.profiles := by simp only [advFn]; split <;> rfl
          rw [hpr]
          exact inv.schedule_profiles_nonempty sc hsc
        disposition_ids_unique := inv.disposition_ids_unique
        disposition_expiry_gt := inv.disposition_expiry_gt }
  | deleteSchedule _ scheduleId =>
    refine
      { next_inv_id_pos := inv.next_inv_id_pos
        inv_id_bounds := inv.inv_id_bounds
        inv_ids_unique := inv.inv_ids_unique
        inv_digests_unique := inv.inv_digests_unique
        inv_revs_unique := inv.inv_revs_unique
        inv_rev_pos := inv.inv_rev_pos
        scan_ids_unique := inv.scan_ids_unique
        scan_keys_unique := inv.scan_keys_unique
        scan_profiles_nonempty := inv.scan_profiles_nonempty
        scan_inv_fk := inv.scan_inv_fk
        head_keys_unique := inv.head_keys_unique
        head_scan_completed := inv.head_scan_completed
        head_expiry_gt := inv.head_expiry_gt
        alert_ids_unique := inv.alert_ids_unique
        alert_keys_unique := inv.alert_keys_unique
        alert_rev_pos := inv.alert_rev_pos
        alert_scan_completed := inv.alert_scan_completed
        alert_state_fields := inv.alert_state_fields
        schedule_ids_unique := inv.schedule_ids_unique.sublist List.filter_sublist
        schedule_names_unique := inv.schedule_names_unique.sublist List.filter_sublist
        schedule_rev_pos := fun sc hsc => inv.schedule_rev_pos sc (List.mem_filter.mp hsc).1
        schedule_interval_bounds := fun sc hsc =>
          inv.schedule_interval_bounds sc (List.mem_filter.mp hsc).1
        schedule_profiles_nonempty := fun sc hsc =>
          inv.schedule_profiles_nonempty sc (List.mem_filter.mp hsc).1
        disposition_ids_unique := inv.disposition_ids_unique
        disposition_expiry_gt := inv.disposition_expiry_gt }
  | createDisposition dispositionId _ _ _ _ expiresAt now =>
    obtain ⟨hfresh, hlt⟩ := allowed
    refine
      { next_inv_id_pos := inv.next_inv_id_pos
        inv_id_bounds := inv.inv_id_bounds
        inv_ids_unique := inv.inv_ids_unique
        inv_digests_unique := inv.inv_digests_unique
        inv_revs_unique := inv.inv_revs_unique
        inv_rev_pos := inv.inv_rev_pos
        scan_ids_unique := inv.scan_ids_unique
        scan_keys_unique := inv.scan_keys_unique
        scan_profiles_nonempty := inv.scan_profiles_nonempty
        scan_inv_fk := inv.scan_inv_fk
        head_keys_unique := inv.head_keys_unique
        head_scan_completed := inv.head_scan_completed
        head_expiry_gt := inv.head_expiry_gt
        alert_ids_unique := inv.alert_ids_unique
        alert_keys_unique := inv.alert_keys_unique
        alert_rev_pos := inv.alert_rev_pos
        alert_scan_completed := inv.alert_scan_completed
        alert_state_fields := inv.alert_state_fields
        schedule_ids_unique := inv.schedule_ids_unique
        schedule_names_unique := inv.schedule_names_unique
        schedule_rev_pos := inv.schedule_rev_pos
        schedule_interval_bounds := inv.schedule_interval_bounds
        schedule_profiles_nonempty := inv.schedule_profiles_nonempty
        disposition_ids_unique := pairwise_snoc inv.disposition_ids_unique fun d hd heq => by
          have hf := List.find?_eq_none.mp hfresh d hd
          simp [heq] at hf
        disposition_expiry_gt := by
          intro d hd
          rcases List.mem_append.mp hd with hd | hd
          · exact inv.disposition_expiry_gt d hd
          · simp only [List.mem_singleton] at hd
            subst hd
            exact hlt }
  | revokeDisposition _ dispositionId now =>
    simp only [apply]
    let revFn : Disposition → Disposition := fun d =>
      if d.dispositionId = dispositionId then { d with revokedAt := some now } else d
    refine
      { next_inv_id_pos := inv.next_inv_id_pos
        inv_id_bounds := inv.inv_id_bounds
        inv_ids_unique := inv.inv_ids_unique
        inv_digests_unique := inv.inv_digests_unique
        inv_revs_unique := inv.inv_revs_unique
        inv_rev_pos := inv.inv_rev_pos
        scan_ids_unique := inv.scan_ids_unique
        scan_keys_unique := inv.scan_keys_unique
        scan_profiles_nonempty := inv.scan_profiles_nonempty
        scan_inv_fk := inv.scan_inv_fk
        head_keys_unique := inv.head_keys_unique
        head_scan_completed := inv.head_scan_completed
        head_expiry_gt := inv.head_expiry_gt
        alert_ids_unique := inv.alert_ids_unique
        alert_keys_unique := inv.alert_keys_unique
        alert_rev_pos := inv.alert_rev_pos
        alert_scan_completed := inv.alert_scan_completed
        alert_state_fields := inv.alert_state_fields
        schedule_ids_unique := inv.schedule_ids_unique
        schedule_names_unique := inv.schedule_names_unique
        schedule_rev_pos := inv.schedule_rev_pos
        schedule_interval_bounds := inv.schedule_interval_bounds
        schedule_profiles_nonempty := inv.schedule_profiles_nonempty
        disposition_ids_unique := by
          refine List.pairwise_map.mpr (inv.disposition_ids_unique.imp ?_)
          intro a b hne
          have ha : (revFn a).dispositionId = a.dispositionId := by
            simp only [revFn]; split <;> rfl
          have hb : (revFn b).dispositionId = b.dispositionId := by
            simp only [revFn]; split <;> rfl
          rw [ha, hb]
          exact hne
        disposition_expiry_gt := by
          intro d' hd'
          obtain ⟨d, hd, rfl⟩ := List.mem_map.mp hd'
          have hr : (revFn d).reviewedAt = d.reviewedAt := by simp only [revFn]; split <;> rfl
          have he : (revFn d).expiresAt = d.expiresAt := by simp only [revFn]; split <;> rfl
          rw [hr, he]
          exact inv.disposition_expiry_gt d hd }

/-- `Inv` holds in every state reachable from one satisfying `Inv`. -/
theorem Inv.reach {s t : State} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (fun _ _ i st => i.step st) run inv

/-! ## Headline safety theorems -/

/-- Admitting a brand-new inventory digest for `registryId` inserts an inventory
whose revision strictly exceeds every previously admitted inventory revision in
that registry; re-admitting an already-known digest is an idempotent no-op. -/
theorem inventory_revision_monotonic {s : State} (registryId : Nat) (digest : String)
    (subjectCount : Nat) (now : Time) :
    (s.findInventoryByDigest registryId digest = none →
      ∃ added ∈ (apply s (.admitInventory registryId digest subjectCount now)).inventories,
        added.registryId = registryId ∧ added.digest = digest ∧
        0 < added.revision ∧
        ∀ prev ∈ s.inventories, prev.registryId = registryId → prev.revision < added.revision) ∧
    ((s.findInventoryByDigest registryId digest).isSome = true →
      apply s (.admitInventory registryId digest subjectCount now) = s) := by
  constructor
  · intro hnone
    simp only [apply, hnone]
    refine ⟨_, List.mem_append_right _ (List.mem_singleton_self _), rfl, rfl, Nat.succ_pos _, ?_⟩
    intro prev hprev hreg
    have hle := maxInventoryRevision_ge hprev hreg
    exact Nat.lt_succ_of_le hle
  · intro hsome
    obtain ⟨existing, hfind⟩ := Option.isSome_iff_exists.mp hsome
    simp [apply, hfind]

/-- Creating a scan with an `(registryId, some key)` already present in `s` is an
idempotent no-op, and in any `Inv` state at most one scan exists for any
`(registryId, some key)`. -/
theorem scan_idempotent_per_registry_key {s : State} (inv : Inv s)
    (registryId : Nat) (key : String) :
    (∀ scanId invId profiles now,
      (s.findScanByKey registryId key).isSome = true →
      apply s (.createScan scanId registryId invId profiles (some key) now) = s) ∧
    (∀ a ∈ s.scans, ∀ b ∈ s.scans,
      a.registryId = registryId → b.registryId = registryId →
      a.idempotencyKey = some key → b.idempotencyKey = some key → a = b) := by
  constructor
  · intro scanId invId profiles now hsome
    obtain ⟨sc, hfind⟩ := Option.isSome_iff_exists.mp hsome
    simp [apply, hfind]
  · intro a ha b hb hrega hregb hka hkb
    have huniq := inv.scan_keys_unique
    generalize s.scans = l at ha hb huniq
    induction l with
    | nil => cases ha
    | cons x xs ih =>
      obtain ⟨hhead, htail⟩ := List.pairwise_cons.mp huniq
      rcases List.mem_cons.mp ha with rfl | ha' <;> rcases List.mem_cons.mp hb with rfl | hb'
      · rfl
      · exact absurd (hrega.trans hregb.symm) (hhead b hb' key hka hkb)
      · exact absurd (hregb.trans hrega.symm) (hhead a ha' key hkb hka)
      · exact ih ha' hb' htail

/-- Once a scan reaches a terminal state (`completed`, `failed`, or `cancelled`),
every lifecycle transition on it is refused and its state remains unchanged along
every reachable continuation. -/
theorem scan_terminal_final {s t : State} (inv : Inv s) (run : Star Step s t) {sc : Scan}
    (hsc : sc ∈ s.scans) (hterm : sc.state.isTerminal = true) :
    (∀ reg now, ¬ Allowed s (.claimScan reg sc.scanId now)) ∧
    (∀ reg now, ¬ Allowed s (.failScan reg sc.scanId now)) ∧
    (∀ reg now, ¬ Allowed s (.cancelScan reg sc.scanId now)) ∧
    (∀ reg dig ttl hs fs now, ¬ Allowed s (.completeScan reg sc.scanId dig ttl hs fs now)) ∧
    (∃ sc' ∈ t.scans, sc'.scanId = sc.scanId ∧ sc'.state = sc.state) := by
  have hfind : s.findScan sc.scanId = some sc :=
    find?_eq_some_of_mem (keyOf := Scan.scanId) inv.scan_ids_unique hsc
  have hnotQ : sc.state ≠ .queued := by cases hs : sc.state <;> simp [hs, ScanState.isTerminal] at hterm ⊢
  have hnotR : sc.state ≠ .running := by cases hs : sc.state <;> simp [hs, ScanState.isTerminal] at hterm ⊢
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro reg now h
    rcases h with ⟨sc', hf, _, hq⟩
    rw [hfind] at hf; cases hf; exact hnotQ hq
  · intro reg now h
    rcases h with ⟨sc', hf, _, hqr⟩
    rw [hfind] at hf; cases hf
    rcases hqr with hq | hr
    · exact hnotQ hq
    · exact hnotR hr
  · intro reg now h
    rcases h with ⟨sc', hf, _, hqr⟩
    rw [hfind] at hf; cases hf
    rcases hqr with hq | hr
    · exact hnotQ hq
    · exact hnotR hr
  · intro reg dig ttl hs fs now h
    rcases h with ⟨sc', hf, _, hr, _⟩
    rw [hfind] at hf; cases hf; exact hnotR hr
  · induction run with
    | refl => exact ⟨sc, hsc, rfl, rfl⟩
    | @tail mid _ prev step ih =>
      have invMid := inv.reach prev
      obtain ⟨scMid, hscMid, hidMid, hstMid⟩ := ih
      have htermMid : scMid.state.isTerminal = true := hstMid ▸ hterm
      obtain ⟨e, allowed, rfl⟩ := step
      cases e with
      | admitInventory _ _ _ _ =>
        simp only [apply]
        split <;> exact ⟨scMid, hscMid, hidMid, hstMid⟩
      | createScan _ regId _ _ key _ =>
        simp only [apply]
        cases key with
        | none => exact ⟨scMid, List.mem_append_left _ hscMid, hidMid, hstMid⟩
        | some k =>
          cases hfk : mid.findScanByKey regId k with
          | some _ => exact ⟨scMid, by simpa [hfk] using hscMid, hidMid, hstMid⟩
          | none => exact ⟨scMid, by simp [hfk, hscMid], hidMid, hstMid⟩
      | claimScan _ sid now =>
        obtain ⟨scTarget, hft, _, hqt⟩ := allowed
        have hmt := mem_of_find?_some hft
        have hsidt : scTarget.scanId = sid := by simpa using hmt.2
        have hne : scMid.scanId ≠ sid := by
          intro heq
          have hsame := unique_of_pairwise invMid.scan_ids_unique hscMid hmt.1 (heq.trans hsidt.symm)
          rw [hsame, hqt] at htermMid
          cases htermMid
        refine ⟨scMid, ?_, hidMid, hstMid⟩
        have hm := List.mem_map_of_mem (f := fun x : Scan =>
          if x.scanId = sid then { x with state := .running, startedAt := some now } else x) hscMid
        simpa [apply, hne] using hm
      | failScan _ sid now =>
        obtain ⟨scTarget, hft, _, hqrt⟩ := allowed
        have hmt := mem_of_find?_some hft
        have hsidt : scTarget.scanId = sid := by simpa using hmt.2
        have hne : scMid.scanId ≠ sid := by
          intro heq
          have hsame := unique_of_pairwise invMid.scan_ids_unique hscMid hmt.1 (heq.trans hsidt.symm)
          rw [hsame] at htermMid
          rcases hqrt with hq | hr
          · simp [hq, ScanState.isTerminal] at htermMid
          · simp [hr, ScanState.isTerminal] at htermMid
        refine ⟨scMid, ?_, hidMid, hstMid⟩
        have hm := List.mem_map_of_mem (f := fun x : Scan =>
          if x.scanId = sid then { x with state := .failed, completedAt := some now } else x) hscMid
        simpa [apply, hne] using hm
      | cancelScan _ sid now =>
        obtain ⟨scTarget, hft, _, hqrt⟩ := allowed
        have hmt := mem_of_find?_some hft
        have hsidt : scTarget.scanId = sid := by simpa using hmt.2
        have hne : scMid.scanId ≠ sid := by
          intro heq
          have hsame := unique_of_pairwise invMid.scan_ids_unique hscMid hmt.1 (heq.trans hsidt.symm)
          rw [hsame] at htermMid
          rcases hqrt with hq | hr
          · simp [hq, ScanState.isTerminal] at htermMid
          · simp [hr, ScanState.isTerminal] at htermMid
        refine ⟨scMid, ?_, hidMid, hstMid⟩
        have hm := List.mem_map_of_mem (f := fun x : Scan =>
          if x.scanId = sid then { x with state := .cancelled, completedAt := some now } else x) hscMid
        simpa [apply, hne] using hm
      | completeScan _ sid dig _ _ _ now =>
        obtain ⟨scTarget, hft, _, hrt, _⟩ := allowed
        have hmt := mem_of_find?_some hft
        have hsidt : scTarget.scanId = sid := by simpa using hmt.2
        have hne : scMid.scanId ≠ sid := by
          intro heq
          have hsame := unique_of_pairwise invMid.scan_ids_unique hscMid hmt.1 (heq.trans hsidt.symm)
          rw [hsame, hrt] at htermMid
          cases htermMid
        refine ⟨scMid, ?_, hidMid, hstMid⟩
        have hm := List.mem_map_of_mem (f := fun x : Scan =>
          if x.scanId = sid then
            { x with state := .completed, digest := some dig, completedAt := some now }
          else x) hscMid
        simpa [apply, hne] using hm
      | acknowledgeAlert _ _ _ _ _ => exact ⟨scMid, hscMid, hidMid, hstMid⟩
      | upsertSchedule _ _ _ _ _ _ _ =>
        simp only [apply]
        split <;> exact ⟨scMid, hscMid, hidMid, hstMid⟩
      | advanceSchedule _ _ _ _ _ => exact ⟨scMid, hscMid, hidMid, hstMid⟩
      | deleteSchedule _ _ => exact ⟨scMid, hscMid, hidMid, hstMid⟩
      | createDisposition _ _ _ _ _ _ _ => exact ⟨scMid, hscMid, hidMid, hstMid⟩
      | revokeDisposition _ _ _ => exact ⟨scMid, hscMid, hidMid, hstMid⟩

/-- Every materialized head references a completed scan of the same registry and
has a strictly future expiry relative to its evaluation timestamp. -/
theorem heads_only_from_completed_scans {s : State} (inv : Inv s) {h : Head} (hh : h ∈ s.heads) :
    (∃ sc ∈ s.scans, sc.scanId = h.scanId ∧ sc.registryId = h.key.registryId ∧
      sc.state = .completed) ∧
    h.evaluatedAt < h.expiresAt :=
  ⟨inv.head_scan_completed h hh, inv.head_expiry_gt h hh⟩

/-- A `completeScan` that does not report `complete` coverage for an alert's
`(subjectRef, profile)` never auto-resolves that alert, even when `findings` is
empty. -/
theorem partial_coverage_never_resolves_alert {s : State} {a : Alert} (ha : a ∈ s.alerts)
    (hactive : a.state ≠ .resolved) {registryId : Nat} {scanId digest : String}
    {freshnessTtl : Nat} {heads : List HeadUpdate} {findings : List Finding} {now : Time}
    (hnoComplete : hasCompleteCoverage heads a.key.subjectRef a.key.profile = false) :
    ∃ a' ∈ (apply s (.completeScan registryId scanId digest freshnessTtl heads findings now)).alerts,
      a'.alertId = a.alertId ∧ a'.key = a.key ∧ a'.state ≠ .resolved := by
  let actKeys := (activeFindings s registryId now findings).map fun f =>
    (⟨registryId, f.subjectRef, f.profile, f.findingKey⟩ : AlertKey)
  refine ⟨reconcileExistingAlert registryId scanId now heads actKeys a,
    List.mem_append_left _ (List.mem_map_of_mem ha), ?_, ?_, ?_⟩
  · exact (reconcileExistingAlert_props registryId scanId now heads actKeys a).1
  · exact (reconcileExistingAlert_props registryId scanId now heads actKeys a).2.1
  · unfold reconcileExistingAlert
    by_cases hreg : a.key.registryId ≠ registryId
    · simp [hreg, hactive]
    · simp only [hreg, ↓reduceIte]
      by_cases hact : actKeys.contains a.key = true
      · simp only [hact, ↓reduceIte, hactive]
        exact hactive
      · simp only [hact, ↓reduceIte, hnoComplete, Bool.false_eq_true, and_false]
        exact hactive

/-- When an open or acknowledged vulnerability alert is covered by an active
disposition at `now`, completing a scan with `complete` coverage for that
`(subjectRef, vulnerabilities)` resolves the alert even if the finding is still
reported in `findings`. -/
theorem active_disposition_resolves_alert {s : State} {a : Alert} (ha : a ∈ s.alerts)
    (hactive : a.state ≠ .resolved) (hprof : a.key.profile = .vulnerabilities)
    {d : Disposition} (hd : d ∈ s.dispositions)
    (hdReg : d.registryId = a.key.registryId) (hdSubj : d.subjectRef = a.key.subjectRef)
    (hdAdv : d.advisoryId = a.key.findingKey)
    {scanId digest : String} {freshnessTtl : Nat} {heads : List HeadUpdate}
    {findings : List Finding} {now : Time}
    (hdActive : d.activeAt now = true)
    (hcomplete : hasCompleteCoverage heads a.key.subjectRef .vulnerabilities = true) :
    ∃ a' ∈ (apply s (.completeScan a.key.registryId scanId digest freshnessTtl heads findings now)).alerts,
      a'.alertId = a.alertId ∧ a'.key = a.key ∧ a'.state = .resolved ∧
      a'.resolvedAt = some now := by
  let actKeys := (activeFindings s a.key.registryId now findings).map fun f =>
    (⟨a.key.registryId, f.subjectRef, f.profile, f.findingKey⟩ : AlertKey)
  have hdisp : hasActiveDisposition s.dispositions a.key.registryId a.key.subjectRef
      a.key.findingKey now = true := by
    unfold hasActiveDisposition
    exact List.any_eq_true.mpr ⟨d, hd, by simp [hdReg, hdSubj, hdAdv, hdActive]⟩
  have hnotActive : actKeys.contains a.key = false := by
    cases hc : actKeys.contains a.key with
    | false => rfl
    | true =>
      exfalso
      have hmem : a.key ∈ actKeys := List.contains_iff_mem.mp hc
      obtain ⟨f, hf, hkey⟩ := List.mem_map.mp hmem
      have hfAct := (List.mem_filter.mp hf).2
      have hfp : f.profile = .vulnerabilities := (congrArg AlertKey.profile hkey).trans hprof
      have hfs : f.subjectRef = a.key.subjectRef := congrArg AlertKey.subjectRef hkey
      have hfk : f.findingKey = a.key.findingKey := congrArg AlertKey.findingKey hkey
      simp [findingActive, hfp, hfs, hfk, hdisp] at hfAct
  refine ⟨reconcileExistingAlert a.key.registryId scanId now heads actKeys a,
    List.mem_append_left _ (List.mem_map_of_mem ha), ?_, ?_, ?_, ?_⟩
  · exact (reconcileExistingAlert_props a.key.registryId scanId now heads actKeys a).1
  · exact (reconcileExistingAlert_props a.key.registryId scanId now heads actKeys a).2.1
  · unfold reconcileExistingAlert
    simp only [ne_eq, not_true_eq_false, ↓reduceIte, hnotActive, Bool.false_eq_true, hactive,
      not_false_eq_true, hprof, hcomplete, and_self]
  · unfold reconcileExistingAlert
    simp only [ne_eq, not_true_eq_false, ↓reduceIte, hnotActive, Bool.false_eq_true, hactive,
      not_false_eq_true, hprof, hcomplete, and_self]

/-- An expired or revoked disposition is inactive at `now`; when every matching
disposition is expired or revoked, vulnerability findings are not suppressed. -/
theorem expired_or_revoked_disposition_inactive {d : Disposition} {now : Time}
    (hdead : d.revokedAt.isSome = true ∨ d.expiresAt ≤ now) :
    d.activeAt now = false := by
  unfold Disposition.activeAt
  rcases hdead with hrev | hexp
  · cases h : d.revokedAt with
    | none => simp [h] at hrev
    | some _ => simp
  · have hnotlt : ¬ (now < d.expiresAt) := Nat.not_lt.mpr hexp
    simp [hnotlt]

/-- Acknowledging an alert is refused when the alert is already `resolved` or
when `expectedRevision` does not match its current revision. -/
theorem acknowledge_refused_when_resolved_or_stale {s : State} (inv : Inv s) {a : Alert}
    (ha : a ∈ s.alerts) (reg : Nat) (expectedRevision : Nat) (actor : String) (now : Time)
    (hbad : a.state = .resolved ∨ a.revision ≠ expectedRevision) :
    ¬ Allowed s (.acknowledgeAlert reg a.alertId expectedRevision actor now) := by
  have hfind : s.findAlert a.alertId = some a :=
    find?_eq_some_of_mem (keyOf := Alert.alertId) inv.alert_ids_unique ha
  rintro ⟨a', hf, _, hnotRes, hrevEq⟩
  rw [hfind] at hf
  cases hf
  rcases hbad with hres | hstale
  · exact hnotRes hres
  · exact hstale hrevEq

/-- Every schedule in an `Inv` state obeys `[300, 2592000]`, positive revision,
and non-empty profiles; advancing a schedule increments its revision so a
duplicate dispatcher using the old revision is refused. -/
theorem schedule_interval_and_rev_preserved {s : State} (inv : Inv s) {sc : Schedule}
    (hsc : sc ∈ s.schedules) :
    (minScheduleInterval ≤ sc.intervalSeconds ∧ sc.intervalSeconds ≤ maxScheduleInterval ∧
      0 < sc.revision ∧ sc.profiles ≠ []) ∧
    (∀ scanId₁ scanId₂ now₁ now₂,
      Allowed s (.advanceSchedule sc.registryId sc.scheduleId sc.revision scanId₁ now₁) →
      ¬ Allowed (apply s (.advanceSchedule sc.registryId sc.scheduleId sc.revision scanId₁ now₁))
          (.advanceSchedule sc.registryId sc.scheduleId sc.revision scanId₂ now₂)) := by
  refine ⟨⟨(inv.schedule_interval_bounds sc hsc).1, (inv.schedule_interval_bounds sc hsc).2,
    inv.schedule_rev_pos sc hsc, inv.schedule_profiles_nonempty sc hsc⟩, ?_⟩
  intro scanId₁ scanId₂ now₁ now₂ hallow
  let s' := apply s (.advanceSchedule sc.registryId sc.scheduleId sc.revision scanId₁ now₁)
  have inv' : Inv s' := inv.step ⟨_, hallow, rfl⟩
  let adv : Schedule :=
    { sc with
      nextDueAt := now₁ + sc.intervalSeconds
      lastRunAt := some now₁
      lastScanId := scanId₁
      revision := sc.revision + 1
      updatedAt := now₁ }
  have hadvMem : adv ∈ s'.schedules := by
    have hm := List.mem_map_of_mem (f := fun x : Schedule =>
      if x.scheduleId = sc.scheduleId then
        { x with
          nextDueAt := now₁ + x.intervalSeconds
          lastRunAt := some now₁
          lastScanId := scanId₁
          revision := x.revision + 1
          updatedAt := now₁ }
      else x) hsc
    simpa [s', apply, adv] using hm
  have hfind' : s'.findSchedule sc.scheduleId = some adv :=
    find?_eq_some_of_mem (keyOf := Schedule.scheduleId) inv'.schedule_ids_unique hadvMem
  rintro ⟨sc', hf', _, _, _, hrevEq⟩
  rw [hfind'] at hf'
  cases hf'
  simp [adv] at hrevEq

/-! ## Reachable exits (`CanReach`) -/

/-- Builds a string strictly longer than every string in `used`, hence absent
from `used`. -/
private def freshString (used : List String) : String :=
  String.ofList (List.replicate (used.foldl (fun acc x => max acc x.length) 0 + 1) 'x')

private theorem foldl_max_ge {l : List String} {x : String} (hx : x ∈ l) :
    ∀ acc, x.length ≤ l.foldl (fun a s => max a s.length) acc := by
  induction l with
  | nil => cases hx
  | cons y ys ih =>
    intro acc
    simp only [List.foldl_cons]
    rcases List.mem_cons.mp hx with rfl | hys
    · have mono : ∀ (zs : List String) (a : Nat),
          a ≤ zs.foldl (fun b s => max b s.length) a := by
        intro zs
        induction zs with
        | nil => intro a; exact Nat.le_refl a
        | cons z zs' ihz =>
          intro a
          simp only [List.foldl_cons]
          exact Nat.le_trans (Nat.le_max_left a z.length) (ihz _)
      exact Nat.le_trans (Nat.le_max_right acc x.length) (mono ys _)
    · exact ih hys _

private theorem freshString_not_mem (used : List String) : freshString used ∉ used := by
  intro hmem
  have hle := foldl_max_ge hmem 0
  have hlen : (freshString used).length = used.foldl (fun acc x => max acc x.length) 0 + 1 := by
    simp [freshString]
  omega

/-- Every scan can reach a terminal state (immediately if already terminal, or
in one `cancelScan` step if `queued` or `running`). -/
theorem scan_can_terminate {s : State} (inv : Inv s) {sc : Scan} (hsc : sc ∈ s.scans) :
    CanReach Step (fun t => ∃ sc' ∈ t.scans, sc'.scanId = sc.scanId ∧ sc'.state.isTerminal = true)
      s := by
  cases hst : sc.state with
  | completed => exact CanReach.now ⟨sc, hsc, rfl, by simp [hst, ScanState.isTerminal]⟩
  | failed => exact CanReach.now ⟨sc, hsc, rfl, by simp [hst, ScanState.isTerminal]⟩
  | cancelled => exact CanReach.now ⟨sc, hsc, rfl, by simp [hst, ScanState.isTerminal]⟩
  | queued =>
    have hfind : s.findScan sc.scanId = some sc :=
      find?_eq_some_of_mem (keyOf := Scan.scanId) inv.scan_ids_unique hsc
    have hstep : Step s (apply s (.cancelScan sc.registryId sc.scanId 0)) :=
      ⟨.cancelScan sc.registryId sc.scanId 0, ⟨sc, hfind, rfl, Or.inl hst⟩, rfl⟩
    refine CanReach.after hstep (CanReach.now ?_)
    refine ⟨{ sc with state := .cancelled, completedAt := some 0 }, ?_, rfl, rfl⟩
    have hm := List.mem_map_of_mem (f := fun x : Scan =>
      if x.scanId = sc.scanId then { x with state := .cancelled, completedAt := some 0 } else x) hsc
    simpa [apply] using hm
  | running =>
    have hfind : s.findScan sc.scanId = some sc :=
      find?_eq_some_of_mem (keyOf := Scan.scanId) inv.scan_ids_unique hsc
    have hstep : Step s (apply s (.cancelScan sc.registryId sc.scanId 0)) :=
      ⟨.cancelScan sc.registryId sc.scanId 0, ⟨sc, hfind, rfl, Or.inr hst⟩, rfl⟩
    refine CanReach.after hstep (CanReach.now ?_)
    refine ⟨{ sc with state := .cancelled, completedAt := some 0 }, ?_, rfl, rfl⟩
    have hm := List.mem_map_of_mem (f := fun x : Scan =>
      if x.scanId = sc.scanId then { x with state := .cancelled, completedAt := some 0 } else x) hsc
    simpa [apply] using hm

/-- Every alert in an `Inv` state can reach `.resolved` (immediately if already
resolved, or via a fresh `createScan`, `claimScan`, and `completeScan` with
`complete` coverage and no findings). -/
theorem alert_can_resolve {s : State} (inv : Inv s) {a : Alert} (ha : a ∈ s.alerts) :
    CanReach Step (fun t => ∃ a' ∈ t.alerts, a'.alertId = a.alertId ∧ a'.state = .resolved) s := by
  by_cases hres : a.state = .resolved
  · exact CanReach.now ⟨a, ha, rfl, hres⟩
  · obtain ⟨scPrev, hscPrev, _, hscPrevReg, _⟩ := inv.alert_scan_completed a ha
    obtain ⟨invRec, hinvMem, _, hinvReg⟩ := inv.scan_inv_fk scPrev hscPrev
    have hinvSameReg : invRec.registryId = a.key.registryId := hinvReg.trans hscPrevReg
    have hfindInv : s.findInventoryById invRec.id = some invRec :=
      find?_eq_some_of_mem (keyOf := Inventory.id) inv.inv_ids_unique hinvMem
    let sid := freshString (s.scans.map Scan.scanId)
    have hsidFresh : s.findScan sid = none := by
      refine List.find?_eq_none.mpr fun x hx => ?_
      simp only [decide_eq_true_eq]
      intro heq
      have hmem : sid ∈ s.scans.map Scan.scanId := heq ▸ List.mem_map_of_mem hx
      exact freshString_not_mem _ hmem
    let e₁ : Event := .createScan sid a.key.registryId invRec.id [a.key.profile] none 0
    let s₁ := apply s e₁
    have hallow₁ : Allowed s e₁ :=
      ⟨by simp, ⟨invRec, hfindInv, hinvSameReg⟩, hsidFresh⟩
    have hstep₁ : Step s s₁ := ⟨e₁, hallow₁, rfl⟩
    have inv₁ : Inv s₁ := inv.step hstep₁
    let newSc : Scan :=
      { scanId := sid
        registryId := a.key.registryId
        inventoryId := invRec.id
        profiles := [a.key.profile]
        state := .queued
        idempotencyKey := none
        digest := none
        createdAt := 0
        startedAt := none
        completedAt := none }
    have hnewScMem : newSc ∈ s₁.scans := by
      simp [s₁, apply, e₁, newSc, dedupProfiles]
    have hfindSc₁ : s₁.findScan sid = some newSc :=
      find?_eq_some_of_mem (keyOf := Scan.scanId) inv₁.scan_ids_unique hnewScMem
    let e₂ : Event := .claimScan a.key.registryId sid 0
    let s₂ := apply s₁ e₂
    have hallow₂ : Allowed s₁ e₂ := ⟨newSc, hfindSc₁, rfl, rfl⟩
    have hstep₂ : Step s₁ s₂ := ⟨e₂, hallow₂, rfl⟩
    have inv₂ : Inv s₂ := inv₁.step hstep₂
    let runSc : Scan := { newSc with state := .running, startedAt := some 0 }
    have hrunScMem : runSc ∈ s₂.scans := by
      have hm := List.mem_map_of_mem (f := fun x : Scan =>
        if x.scanId = sid then { x with state := .running, startedAt := some 0 } else x) hnewScMem
      simpa [s₂, apply, e₂, runSc, newSc] using hm
    have hfindSc₂ : s₂.findScan sid = some runSc :=
      find?_eq_some_of_mem (keyOf := Scan.scanId) inv₂.scan_ids_unique hrunScMem
    let headUpd : HeadUpdate := ⟨a.key.subjectRef, a.key.profile, .complete, 0, 0⟩
    let e₃ : Event := .completeScan a.key.registryId sid "resolved" defaultFreshnessTtl [headUpd] [] 0
    let s₃ := apply s₂ e₃
    have hallow₃ : Allowed s₂ e₃ := by
      refine ⟨runSc, hfindSc₂, rfl, rfl, ?_, ?_, ?_, ?_, ?_⟩
      · simp [runSc, newSc, headUpd]
      · simp [distinctBy]
      · simp
      · simp [distinctBy]
      · simp [newAlertIdsFresh, newFindings, activeFindings, distinctBy]
    have hstep₃ : Step s₂ s₃ := ⟨e₃, hallow₃, rfl⟩
    refine CanReach.after hstep₁ (CanReach.after hstep₂ (CanReach.after hstep₃ (CanReach.now ?_)))
    have ha₂ : a ∈ s₂.alerts := ha
    refine ⟨reconcileExistingAlert a.key.registryId sid 0 [headUpd] [] a, ?_, ?_, ?_⟩
    · have hm : reconcileExistingAlert a.key.registryId sid 0 [headUpd] [] a ∈
          s₂.alerts.map (reconcileExistingAlert a.key.registryId sid 0 [headUpd] []) :=
        List.mem_map_of_mem ha₂
      simpa [s₃, apply, e₃, reconcileAlerts, activeFindings, newFindings] using hm
    · exact (reconcileExistingAlert_props a.key.registryId sid 0 [headUpd] [] a).1
    · unfold reconcileExistingAlert
      simp [hres, hasCompleteCoverage, headUpd]

/-- Every disposition can reach a revoked state (immediately if already revoked,
or in one `revokeDisposition` step). -/
theorem disposition_can_revoke {s : State} (inv : Inv s) {d : Disposition}
    (hd : d ∈ s.dispositions) :
    CanReach Step
      (fun t => ∃ d' ∈ t.dispositions, d'.dispositionId = d.dispositionId ∧ d'.revokedAt.isSome = true)
      s := by
  cases hrev : d.revokedAt with
  | some _ => exact CanReach.now ⟨d, hd, rfl, by simp [hrev]⟩
  | none =>
    have hfind : s.findDisposition d.dispositionId = some d :=
      find?_eq_some_of_mem (keyOf := Disposition.dispositionId) inv.disposition_ids_unique hd
    have hstep : Step s (apply s (.revokeDisposition d.registryId d.dispositionId 0)) :=
      ⟨.revokeDisposition d.registryId d.dispositionId 0, ⟨d, hfind, rfl, hrev⟩, rfl⟩
    refine CanReach.after hstep (CanReach.now ?_)
    refine ⟨{ d with revokedAt := some 0 }, ?_, rfl, rfl⟩
    have hm := List.mem_map_of_mem (f := fun x : Disposition =>
      if x.dispositionId = d.dispositionId then { x with revokedAt := some 0 } else x) hd
    simpa [apply] using hm

/-- Every recurring schedule can be deleted in one step. -/
theorem schedule_can_delete {s : State} (inv : Inv s) {sc : Schedule} (hsc : sc ∈ s.schedules) :
    CanReach Step (fun t => t.findSchedule sc.scheduleId = none) s := by
  have hfind : s.findSchedule sc.scheduleId = some sc :=
    find?_eq_some_of_mem (keyOf := Schedule.scheduleId) inv.schedule_ids_unique hsc
  have hstep : Step s (apply s (.deleteSchedule sc.registryId sc.scheduleId)) :=
    ⟨.deleteSchedule sc.registryId sc.scheduleId, ⟨sc, hfind, rfl⟩, rfl⟩
  refine CanReach.after hstep (CanReach.now ?_)
  simp only [apply, State.findSchedule, List.find?_eq_none, List.mem_filter]
  rintro x ⟨_, hne⟩
  simpa using hne

/-! ## Necessity counterexamples

Each section drops one guard from the protocol and exhibits a concrete `Star`
run (verified by `decide`) reaching the safety violation that guard prevents. -/

/-! ### Counterexample 1: ResolveOnPartialCoverage -/

namespace ResolveOnPartialCoverage

/-- Weakened alert reconciler that resolves absent alerts even under partial
coverage. -/
def reconcileWeak (registryId : Nat) (scanId : String) (now : Time)
    (activeKeys : List AlertKey) (a : Alert) : Alert :=
  if a.key.registryId ≠ registryId then a
  else if activeKeys.contains a.key then
    { a with lastSeenAt := now, lastScanId := scanId }
  else if a.state ≠ .resolved then
    { a with
      state := .resolved
      resolvedAt := some now
      revision := a.revision + 1
      lastScanId := scanId }
  else a

/-- Weakened transition function using `reconcileWeak` on `completeScan`. -/
def applyWeak (s : State) : Event → State
  | .completeScan registryId scanId digest freshnessTtl heads findings now =>
    let active := activeFindings s registryId now findings
    let activeKeys := active.map fun f =>
      (⟨registryId, f.subjectRef, f.profile, f.findingKey⟩ : AlertKey)
    let updated := s.alerts.map (reconcileWeak registryId scanId now activeKeys)
    let opened := (newFindings s registryId now findings).map fun f =>
      { alertId := f.alertId
        key := ⟨registryId, f.subjectRef, f.profile, f.findingKey⟩
        state := .open_
        firstSeenAt := now
        lastSeenAt := now
        resolvedAt := none
        acknowledgedBy := none
        acknowledgedAt := none
        revision := 1
        lastScanId := scanId }
    { s with
      scans := s.scans.map fun sc =>
        if sc.scanId = scanId then
          { sc with state := .completed, digest := some digest, completedAt := some now }
        else sc
      heads := upsertHeads s.heads registryId scanId digest now
        (headExpiresAt now freshnessTtl) heads
      alerts := updated ++ opened }
  | e => apply s e

/-- Weakened step relation. -/
abbrev StepWeak : State → State → Prop :=
  StepOf Allowed applyWeak

/-- Concrete trace: open an alert on a complete scan, then run a partial scan
with no findings. -/
def schedule : List Event :=
  [ .admitInventory 1 "inv-1" 1 10,
    .createScan "scan-1" 1 1 [.vulnerabilities] none 10,
    .claimScan 1 "scan-1" 11,
    .completeScan 1 "scan-1" "dig-1" 86400
      [⟨"pkg:zlib", .vulnerabilities, .complete, 0, 1⟩]
      [⟨"pkg:zlib", .vulnerabilities, "CVE-1", "alert-1"⟩] 12,
    .createScan "scan-2" 1 1 [.vulnerabilities] none 20,
    .claimScan 1 "scan-2" 21,
    .completeScan 1 "scan-2" "dig-2" 86400
      [⟨"pkg:zlib", .vulnerabilities, .partial_, 0, 0⟩]
      [] 22 ]

/-- Without the `coverage = .complete` guard, a partial scan wrongly resolves
`alert-1` while the head coverage is `.partial_`. -/
theorem partial_scan_resolves_alert :
    ∃ s, Star StepWeak State.initial s ∧
      (s.findHead ⟨1, "pkg:zlib", .vulnerabilities⟩).map (·.coverage) = some .partial_ ∧
      (s.findAlert "alert-1").map (·.state) = some .resolved :=
  ⟨run applyWeak State.initial schedule, star_run (allowed := Allowed) (by decide),
    by decide, by decide⟩

end ResolveOnPartialCoverage

/-! ### Counterexample 2: UncheckedAlertAckRevision -/

namespace UncheckedAlertAckRevision

/-- Weakened guard that drops `a.revision = expectedRevision`. -/
def AllowedWeak (s : State) : Event → Prop
  | .acknowledgeAlert registryId alertId _ _ _ =>
    ∃ a, s.findAlert alertId = some a ∧ a.key.registryId = registryId ∧ a.state ≠ .resolved
  | e => Allowed s e

instance (s : State) (e : Event) : Decidable (AllowedWeak s e) := by
  cases e with
  | acknowledgeAlert registryId alertId _ _ _ =>
    exact decOptExists (s.findAlert alertId) fun a =>
      a.key.registryId = registryId ∧ a.state ≠ .resolved
  | _ => unfold AllowedWeak; infer_instance

/-- Weakened step relation. -/
abbrev StepWeak : State → State → Prop :=
  StepOf AllowedWeak apply

/-- Concrete trace: open `alert-1` (rev 1), `alice` acknowledges with rev 1,
then `bob` overwrites using stale rev 1. -/
def schedule : List Event :=
  [ .admitInventory 1 "inv-1" 1 10,
    .createScan "scan-1" 1 1 [.vulnerabilities] none 10,
    .claimScan 1 "scan-1" 11,
    .completeScan 1 "scan-1" "dig-1" 86400
      [⟨"pkg:zlib", .vulnerabilities, .complete, 0, 1⟩]
      [⟨"pkg:zlib", .vulnerabilities, "CVE-1", "alert-1"⟩] 12,
    .acknowledgeAlert 1 "alert-1" 1 "alice" 15,
    .acknowledgeAlert 1 "alert-1" 1 "bob" 16 ]

/-- Without the revision CAS check, `bob`'s stale rev-1 ack overwrites `alice`. -/
theorem stale_ack_overwrites :
    ∃ s, Star StepWeak State.initial s ∧
      (s.findAlert "alert-1").bind (·.acknowledgedBy) = some "bob" ∧
      (s.findAlert "alert-1").map (·.revision) = some 3 :=
  ⟨run apply State.initial schedule, star_run (allowed := AllowedWeak) (by decide),
    by decide, by decide⟩

end UncheckedAlertAckRevision

/-! ### Counterexample 3: CompleteWithoutRunning -/

namespace CompleteWithoutRunning

/-- Weakened guard that allows completing a scan in any state. -/
def AllowedWeak (s : State) : Event → Prop
  | .completeScan registryId scanId _ _ heads findings now =>
    ∃ sc, s.findScan scanId = some sc ∧ sc.registryId = registryId ∧
      heads.all (fun h => sc.profiles.contains h.profile) = true ∧
      distinctBy (fun h => (h.subjectRef, h.profile)) heads = true ∧
      findings.all (fun f => sc.profiles.contains f.profile) = true ∧
      distinctBy (fun f => (f.subjectRef, f.profile, f.findingKey)) findings = true ∧
      newAlertIdsFresh s registryId now findings = true
  | e => Allowed s e

instance (s : State) (e : Event) : Decidable (AllowedWeak s e) := by
  cases e with
  | completeScan registryId scanId _ _ heads findings now =>
    exact decOptExists (s.findScan scanId) fun sc =>
      sc.registryId = registryId ∧
      heads.all (fun hd => sc.profiles.contains hd.profile) = true ∧
      distinctBy (fun hd => (hd.subjectRef, hd.profile)) heads = true ∧
      findings.all (fun f => sc.profiles.contains f.profile) = true ∧
      distinctBy (fun f => (f.subjectRef, f.profile, f.findingKey)) findings = true ∧
      newAlertIdsFresh s registryId now findings = true
  | _ => unfold AllowedWeak; infer_instance

/-- Weakened step relation. -/
abbrev StepWeak : State → State → Prop :=
  StepOf AllowedWeak apply

/-- Concrete trace: create `scan-1`, cancel it, then complete it anyway. -/
def schedule : List Event :=
  [ .admitInventory 1 "inv-1" 1 10,
    .createScan "scan-1" 1 1 [.updates] none 10,
    .cancelScan 1 "scan-1" 11,
    .completeScan 1 "scan-1" "dig-1" 86400
      [⟨"pkg:zlib", .updates, .complete, 1, 0⟩] [] 12 ]

/-- Without the `state = .running` guard, a cancelled scan is resurrected as
`completed` and commits a head without ever having been claimed (`startedAt = none`). -/
theorem cancelled_scan_commits_head :
    ∃ s, Star StepWeak State.initial s ∧
      (s.findScan "scan-1").map (·.state) = some .completed ∧
      (s.findScan "scan-1").bind (·.startedAt) = none ∧
      (s.findHead ⟨1, "pkg:zlib", .updates⟩).map (·.scanId) = some "scan-1" :=
  ⟨run apply State.initial schedule, star_run (allowed := AllowedWeak) (by decide),
    by decide, by decide, by decide⟩

end CompleteWithoutRunning

/-! ### Counterexample 4: ExpiredDispositionStillSuppresses -/

namespace ExpiredDispositionStillSuppresses

/-- Weakened disposition check that ignores expiry and checks only revocation. -/
def hasDispWeak (disps : List Disposition) (registryId : Nat)
    (subjectRef advisoryId : String) : Bool :=
  disps.any fun d =>
    decide (d.registryId = registryId) &&
    decide (d.subjectRef = subjectRef) &&
    decide (d.advisoryId = advisoryId) &&
    d.revokedAt.isNone

/-- Weakened finding filter using `hasDispWeak`. -/
def activeWeak (s : State) (registryId : Nat) (findings : List Finding) : List Finding :=
  findings.filter fun f =>
    match f.profile with
    | .vulnerabilities => !hasDispWeak s.dispositions registryId f.subjectRef f.findingKey
    | .updates => true

/-- Weakened transition function using `activeWeak` on `completeScan`. -/
def applyWeak (s : State) : Event → State
  | .completeScan registryId scanId digest freshnessTtl heads findings now =>
    let active := activeWeak s registryId findings
    let activeKeys := active.map fun f =>
      (⟨registryId, f.subjectRef, f.profile, f.findingKey⟩ : AlertKey)
    let updated := s.alerts.map (reconcileExistingAlert registryId scanId now heads activeKeys)
    let opened := (active.filter fun f =>
      (s.findAlertByKey ⟨registryId, f.subjectRef, f.profile, f.findingKey⟩).isNone).map fun f =>
      { alertId := f.alertId
        key := ⟨registryId, f.subjectRef, f.profile, f.findingKey⟩
        state := .open_
        firstSeenAt := now
        lastSeenAt := now
        resolvedAt := none
        acknowledgedBy := none
        acknowledgedAt := none
        revision := 1
        lastScanId := scanId }
    { s with
      scans := s.scans.map fun sc =>
        if sc.scanId = scanId then
          { sc with state := .completed, digest := some digest, completedAt := some now }
        else sc
      heads := upsertHeads s.heads registryId scanId digest now
        (headExpiresAt now freshnessTtl) heads
      alerts := updated ++ opened }
  | e => apply s e

/-- Weakened step relation. -/
abbrev StepWeak : State → State → Prop :=
  StepOf Allowed applyWeak

/-- Concrete trace: open `alert-1`, create a disposition expiring at `t = 50`,
then run a complete scan at `t = 100` (after expiry) still finding `CVE-1`. -/
def schedule : List Event :=
  [ .admitInventory 1 "inv-1" 1 10,
    .createScan "scan-1" 1 1 [.vulnerabilities] none 10,
    .claimScan 1 "scan-1" 11,
    .completeScan 1 "scan-1" "dig-1" 86400
      [⟨"pkg:zlib", .vulnerabilities, .complete, 0, 1⟩]
      [⟨"pkg:zlib", .vulnerabilities, "CVE-1", "alert-1"⟩] 12,
    .createDisposition "disp-1" 1 "pkg:zlib" "CVE-1" .mitigated 50 15,
    .createScan "scan-2" 1 1 [.vulnerabilities] none 100,
    .claimScan 1 "scan-2" 101,
    .completeScan 1 "scan-2" "dig-2" 86400
      [⟨"pkg:zlib", .vulnerabilities, .complete, 0, 1⟩]
      [⟨"pkg:zlib", .vulnerabilities, "CVE-1", "alert-2"⟩] 102 ]

/-- Without the `now < expiresAt` check, an expired disposition suppresses
`CVE-1` at `t = 102` and wrongly resolves `alert-1`. -/
theorem expired_disposition_resolves_alert :
    ∃ s, Star StepWeak State.initial s ∧
      (s.findDisposition "disp-1").map (·.activeAt 102) = some false ∧
      (s.findAlert "alert-1").map (·.state) = some .resolved :=
  ⟨run applyWeak State.initial schedule, star_run (allowed := Allowed) (by decide),
    by decide, by decide⟩

end ExpiredDispositionStillSuppresses

/-! ### Counterexample 5: DuplicateScanIdempotencyKey -/

namespace DuplicateScanIdempotencyKey

/-- Weakened transition function that always appends a new scan even when
`(registryId, idempotencyKey)` already exists. -/
def applyWeak (s : State) : Event → State
  | .createScan scanId registryId inventoryId profiles idempotencyKey now =>
    let sc : Scan :=
      { scanId := scanId
        registryId := registryId
        inventoryId := inventoryId
        profiles := dedupProfiles profiles
        state := .queued
        idempotencyKey := idempotencyKey
        digest := none
        createdAt := now
        startedAt := none
        completedAt := none }
    { s with scans := s.scans ++ [sc] }
  | e => apply s e

/-- Weakened step relation. -/
abbrev StepWeak : State → State → Prop :=
  StepOf Allowed applyWeak

/-- Concrete trace: create two scans in registry 1 with the same idempotency
key `"req-1"`. -/
def schedule : List Event :=
  [ .admitInventory 1 "inv-1" 1 10,
    .createScan "scan-1" 1 1 [.updates] (some "req-1") 10,
    .createScan "scan-2" 1 1 [.updates] (some "req-1") 11 ]

/-- Without per-registry idempotency deduplication, two distinct scans exist for
the same `(registryId, idempotencyKey)`. -/
theorem duplicate_key_creates_two_scans :
    ∃ s, Star StepWeak State.initial s ∧
      (s.scans.filter fun sc =>
        decide (sc.registryId = 1) && decide (sc.idempotencyKey = some "req-1")).length = 2 :=
  ⟨run applyWeak State.initial schedule, star_run (allowed := Allowed) (by decide),
    by decide⟩

end DuplicateScanIdempotencyKey

/-! ### Counterexample 6: UnboundedScheduleInterval -/

namespace UnboundedScheduleInterval

/-- Weakened guard that omits `minScheduleInterval ≤ intervalSeconds ≤ maxScheduleInterval`. -/
def AllowedWeak (s : State) : Event → Prop
  | .upsertSchedule scheduleId registryId name profiles _ _ _ =>
    profiles ≠ [] ∧
    ((s.findScheduleByName registryId name).isSome = true ∨ s.findSchedule scheduleId = none)
  | e => Allowed s e

instance (s : State) (e : Event) : Decidable (AllowedWeak s e) := by
  cases e with
  | upsertSchedule _ _ _ _ _ _ _ => unfold AllowedWeak; infer_instance
  | _ => unfold AllowedWeak; infer_instance

/-- Weakened step relation. -/
abbrev StepWeak : State → State → Prop :=
  StepOf AllowedWeak apply

/-- Concrete trace: upsert a schedule with `intervalSeconds = 1`. -/
def schedule : List Event :=
  [ .upsertSchedule "sched-1" 1 "too-fast" [.updates] 1 true 10 ]

/-- Without interval bounds, a schedule with `intervalSeconds < 300` is admitted. -/
theorem runaway_schedule_admitted :
    ∃ s, Star StepWeak State.initial s ∧
      (s.findSchedule "sched-1").map (·.intervalSeconds) = some 1 ∧
      1 < minScheduleInterval :=
  ⟨run apply State.initial schedule, star_run (allowed := AllowedWeak) (by decide),
    by decide, by decide⟩

end UnboundedScheduleInterval

end Hub.Control.Assessment
